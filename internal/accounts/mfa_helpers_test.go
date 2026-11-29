package accounts_test

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/testutil"
)

// publicURL is the server's configured address in the passkey tests: the
// test listener's own is an IP, which can't be a WebAuthn RP ID.
const publicURL = "https://lookout.example.com"

// totpT0 is where the tests fix the clock TOTP codes are checked against.
var totpT0 = time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)

// env is a server whose TOTP clock the test moves along, one step per code,
// so every code is fresh and none falls out of the window.
type env struct {
	t  *testing.T
	s  *testutil.Server
	mu sync.Mutex
	at time.Time
}

func newEnv(t *testing.T, opts ...testutil.Option) *env {
	t.Helper()
	opts = append([]testutil.Option{testutil.BaseURL(publicURL), testutil.Env("TRUSTED_PROXIES", "127.0.0.1/32,::1/128")}, opts...)
	e := &env{t: t, s: testutil.NewServer(t, opts...), at: totpT0}
	e.s.App.Accounts().SetTOTPTime(e.at)
	return e
}

// code returns secret's code for a step no code has used yet, and moves the
// server's TOTP clock there.
func (e *env) code(secret []byte) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.at = e.at.Add(30 * time.Second)
	e.s.App.Accounts().SetTOTPTime(e.at)
	return accounts.TOTPCode(secret, e.at)
}

// wrongCode is a code secret gives for no step in the window.
func (e *env) wrongCode(secret []byte) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		ok := true
		for d := -1; d <= 1; d++ {
			if accounts.TOTPCode(secret, e.at.Add(time.Duration(d)*30*time.Second)) == c {
				ok = false
			}
		}
		if ok {
			return c
		}
	}
}

// json sends body (marshalled unless it is a string) as JSON from c, with
// c's CSRF token, and returns the status and the answer.
func (e *env) json(c *http.Client, method, path string, body any) (int, string) {
	e.t.Helper()
	var raw []byte
	switch v := body.(type) {
	case nil:
	case string:
		raw = []byte(v)
	default:
		var err error
		if raw, err = json.Marshal(v); err != nil {
			e.t.Fatal(err)
		}
	}
	req := e.s.Request(e.t, method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if tok := e.s.CSRFToken(c); tok != "" {
		req.Header.Set("X-CSRF-Token", tok)
	}
	res, out := testutil.Do(e.t, c, req)
	return res.StatusCode, out
}

// signIn signs a new browser in with the password; the user has no second
// factor yet, so that is the whole sign-in.
func (e *env) signIn(name string) *http.Client {
	e.t.Helper()
	c := e.s.Client()
	if res, _ := login(e.t, e.s, c, name, pw); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		e.t.Fatalf("login %s: %d %q", name, res.StatusCode, res.Header.Get("Location"))
	}
	return c
}

// passwordStep signs in with the password, which must lead to the second step.
func (e *env) passwordStep(c *http.Client, name string, mut ...func(*http.Request)) {
	e.t.Helper()
	res, _ := e.s.Post(e.t, c, "/login", url.Values{"username": {name}, "password": {pw}}, mut...)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login/2fa" {
		e.t.Fatalf("password step: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func (e *env) secondStep(c *http.Client, kind, code string, mut ...func(*http.Request)) (*testutil.Response, string) {
	e.t.Helper()
	return e.s.Post(e.t, c, "/login/2fa", url.Values{"kind": {kind}, "code": {code}}, mut...)
}

// loginCode signs c in with the password, then sends code of kind.
func (e *env) loginCode(c *http.Client, name, kind, code string) *testutil.Response {
	e.t.Helper()
	e.passwordStep(c, name)
	res, _ := e.secondStep(c, kind, code)
	return res
}

// homeStatus is the status of GET / for c.
func (e *env) homeStatus(c *http.Client) int {
	e.t.Helper()
	res, _ := e.s.Get(e.t, c, "/")
	return res.StatusCode
}

// in reports whether c is fully signed in (home loads).
func (e *env) in(c *http.Client) bool { return e.homeStatus(c) == http.StatusOK }

// setupTOTP turns on an authenticator app for c's user through the API: the
// current password plus proof (a factor the user has already). It returns
// the secret and the recovery codes answered (none when the user had a
// factor before).
func (e *env) setupTOTP(c *http.Client, proof map[string]string) ([]byte, []string) {
	e.t.Helper()
	in := map[string]string{"current": pw}
	for k, v := range proof {
		in[k] = v
	}
	st, body := e.json(c, "POST", "/api/me/mfa/totp", in)
	if st != http.StatusOK {
		e.t.Fatalf("begin setup: %d %s", st, body)
	}
	var setup struct{ Secret, URI, Account string }
	_ = json.Unmarshal([]byte(body), &setup)
	if !strings.HasPrefix(setup.URI, "otpauth://totp/") || !strings.Contains(setup.URI, "secret="+setup.Secret) {
		e.t.Fatalf("setup answer %s", body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil || len(secret) != 20 {
		e.t.Fatalf("secret %q: %v", setup.Secret, err)
	}
	st, body = e.json(c, "POST", "/api/me/mfa/totp/confirm", map[string]string{"code": e.code(secret)})
	if st != http.StatusOK {
		e.t.Fatalf("confirm setup: %d %s", st, body)
	}
	var out struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return secret, out.RecoveryCodes
}

func from(addr string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("X-Forwarded-For", addr) }
}

// lastLoginMethod is the method of the newest auth.login audit entry.
func lastLoginMethod(t *testing.T, s *testutil.Server) string {
	t.Helper()
	var details string
	if err := s.App.DB().R.QueryRow(`SELECT details FROM audit_log WHERE action = 'auth.login' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	var d struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal([]byte(details), &d)
	return d.Method
}

func sessionCount(t *testing.T, s *testutil.Server, uid string) int {
	t.Helper()
	var n int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = ?`, uid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func factorsOf(t *testing.T, s *testutil.Server, uid string) accounts.Factors {
	t.Helper()
	f, err := s.App.Accounts().Store().Factors(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// secretFrom is the base32 secret in a POST /api/me/mfa/totp answer, decoded.
func secretFrom(t *testing.T, body string) []byte {
	t.Helper()
	var setup struct{ Secret string }
	if err := json.Unmarshal([]byte(body), &setup); err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}
