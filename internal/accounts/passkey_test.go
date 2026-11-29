package accounts_test

// Passkeys: registration, sign-in without a password, the second step,
// proofs, and the checks the relying party owns (origin, RP ID, user
// verification, counters, single-use challenges).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts/webauthntest"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

func (e *env) authenticator() *webauthntest.Authenticator { return webauthntest.New(publicURL) }

// ceremony posts a form the way webauthn.js does and returns the raw JSON.
func (e *env) ceremony(c *http.Client, path string, form url.Values) (int, []byte) {
	e.t.Helper()
	res, body := e.s.Post(e.t, c, path, form, func(r *http.Request) { r.Header.Set("Accept", "application/json") })
	return res.StatusCode, []byte(body)
}

// finish posts a credential as JSON (sign-in and second step) and decodes the answer.
func (e *env) finish(c *http.Client, path string, cred []byte) (int, map[string]string) {
	e.t.Helper()
	st, body := e.json(c, "POST", path, string(cred))
	var out map[string]string
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		e.t.Fatalf("%s: not JSON (%d): %s", path, st, body)
	}
	return st, out
}

// addPasskey registers a passkey from a through the API, with the proof in
// proof, and returns the finish status and answer.
func (e *env) addPasskey(c *http.Client, a *webauthntest.Authenticator, proof map[string]string) (int, string) {
	e.t.Helper()
	st, opts := e.json(c, "POST", "/api/me/passkeys/begin", proof)
	if st != http.StatusOK {
		e.t.Fatalf("passkeys/begin: %d %s", st, opts)
	}
	cred, _, err := a.Create([]byte(opts))
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	return e.json(c, "POST", "/api/me/passkeys/finish", `{"credential":`+string(cred)+`}`)
}

func (e *env) mustAddPasskey(c *http.Client, a *webauthntest.Authenticator, proof map[string]string) []string {
	e.t.Helper()
	st, body := e.addPasskey(c, a, proof)
	if st != http.StatusOK {
		e.t.Fatalf("passkeys/finish: %d %s", st, body)
	}
	var out struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return out.RecoveryCodes
}

// passkeyLogin signs in with a passkey from a, as the sign-in button does.
func (e *env) passkeyLogin(c *http.Client, a *webauthntest.Authenticator, next string) (int, map[string]string) {
	e.t.Helper()
	status, opts := e.ceremony(c, "/login/passkey/begin", url.Values{"next": {next}})
	if status != http.StatusOK {
		var out map[string]string
		_ = json.Unmarshal(opts, &out)
		return status, out
	}
	cred, err := a.Get(opts)
	if err != nil {
		e.t.Fatalf("get: %v", err)
	}
	return e.finish(c, "/login/passkey/finish", cred)
}

// mfaPasskey runs the passkey second step for c's mfa_login challenge.
func (e *env) mfaPasskey(c *http.Client, a *webauthntest.Authenticator) (int, map[string]string) {
	e.t.Helper()
	status, opts := e.ceremony(c, "/login/2fa/passkey/begin", nil)
	if status != http.StatusOK {
		e.t.Fatalf("2fa/passkey/begin: %d %s", status, opts)
	}
	cred, err := a.Get(opts)
	if err != nil {
		e.t.Fatalf("get: %v", err)
	}
	return e.finish(c, "/login/2fa/passkey/finish", cred)
}

// proof makes a passkey assertion for ConfirmOwner, as the proof button does.
func (e *env) proof(c *http.Client, a *webauthntest.Authenticator) string {
	e.t.Helper()
	st, opts := e.json(c, "POST", "/api/me/mfa/reauth/passkey", nil)
	if st != http.StatusOK {
		e.t.Fatalf("reauth/passkey: %d %s", st, opts)
	}
	cred, err := a.Get([]byte(opts))
	if err != nil {
		e.t.Fatalf("get: %v", err)
	}
	return string(cred)
}

func passkeyIDs(t *testing.T, s *testutil.Server, uid string) []int64 {
	t.Helper()
	rows, err := s.App.DB().R.Query(`SELECT id FROM webauthn_credentials WHERE user_id = ? ORDER BY id`, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return ids
}

func passkeyNames(t *testing.T, s *testutil.Server) string {
	t.Helper()
	rows, err := s.App.DB().R.Query(`SELECT name FROM webauthn_credentials ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(names, ",")
}

// The RP ID is exactly BASE_URL's hostname and only its origin is accepted.
func TestRPIDIsExactHost(t *testing.T) {
	const base = "https://lookout.internal.example.com"
	e := newEnv(t, testutil.BaseURL(base))
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := webauthntest.New(base)
	e.mustAddPasskey(b, a, map[string]string{"current": pw})

	st, opts := e.ceremony(e.s.Client(), "/login/passkey/begin", nil)
	if st != http.StatusOK || !strings.Contains(string(opts), `"rpId":"lookout.internal.example.com"`) {
		t.Fatalf("options: %d %s", st, opts)
	}
	if status, out := e.passkeyLogin(e.s.Client(), a, "/"); status != http.StatusOK {
		t.Fatalf("sign-in from the right origin: %d %v", status, out)
	}
	for _, origin := range []string{"https://other.example.com", "https://example.com", "https://lookout.internal.example.com:8443", "http://lookout.internal.example.com"} {
		bad := webauthntest.New(origin)
		bad.Use = a.Credentials[0]
		c := e.s.Client()
		if status, _ := e.passkeyLogin(c, bad, "/"); status != http.StatusUnauthorized || e.in(c) {
			t.Errorf("assertion from %s: %d", origin, status)
		}
	}
}

func TestPasskeyRegisterAndSignIn(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()

	// Adding needs the password.
	if st, body := e.json(b, "POST", "/api/me/passkeys/begin", map[string]string{"current": "wrong password!"}); st != http.StatusUnprocessableEntity {
		t.Fatalf("begin with a wrong password: %d %s", st, body)
	}
	if codes := e.mustAddPasskey(b, a, map[string]string{"current": pw}); len(codes) != 10 {
		t.Fatalf("first passkey: %d recovery codes, want 10", len(codes))
	}
	if n := countAudit(t, e.s, "mfa.passkey_added"); n != 1 {
		t.Fatalf("mfa.passkey_added audited %d times", n)
	}
	var handle []byte
	_ = e.s.App.DB().R.QueryRow(`SELECT webauthn_id FROM users WHERE id = ?`, ann.ID).Scan(&handle)
	if len(handle) != 32 {
		t.Fatalf("user handle is %d bytes", len(handle))
	}
	if st, body := e.json(b, "GET", "/api/me/mfa", nil); st != http.StatusOK || !strings.Contains(body, `"name":"Passkey"`) || !strings.Contains(body, `"passkeysAvailable":true`) {
		t.Fatalf("status: %d %s", st, body)
	}

	// A second registration excludes the first credential, so the same
	// authenticator refuses (a browser's InvalidStateError).
	st, opts := e.json(b, "POST", "/api/me/passkeys/begin", map[string]string{"current": pw, "passkey": e.proof(b, a)})
	if st != http.StatusOK {
		t.Fatalf("second begin: %d %s", st, opts)
	}
	if !strings.Contains(opts, `"excludeCredentials":[{"type":"public-key","id":"`+base64.RawURLEncoding.EncodeToString(a.Credentials[0].ID)) {
		t.Fatalf("excludeCredentials doesn't list the passkey: %s", opts)
	}
	if _, _, err := a.Create([]byte(opts)); !errors.Is(err, webauthntest.ErrExcluded) {
		t.Fatalf("create with the same authenticator: %v", err)
	}

	// Signed out, the passkey alone signs in (it verified the user). Only a
	// local next is followed, and the session is a passkey one.
	other := e.s.Client()
	st2, out := e.passkeyLogin(other, a, "/password")
	if st2 != http.StatusOK || out["redirect"] != "/password" {
		t.Fatalf("passkey sign-in: %d %v", st2, out)
	}
	if !e.in(other) || lastLoginMethod(t, e.s) != "passkey" {
		t.Fatalf("after a passkey sign-in: method %q", lastLoginMethod(t, e.s))
	}
	if p := authenticate(t, e.s, e.s.Cookie(other)); p == nil || p.Method != auth.MethodPasskey {
		t.Fatalf("session %+v", p)
	}
	if _, out := e.passkeyLogin(e.s.Client(), a, "//evil.example/x"); out["redirect"] != "/" {
		t.Fatalf("next //evil.example: redirect %q", out["redirect"])
	}
}

func TestPasskeyUserVerification(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})

	if _, opts := e.ceremony(e.s.Client(), "/login/passkey/begin", nil); !strings.Contains(string(opts), `"userVerification":"required"`) {
		t.Fatalf("passkey sign-in options: %s", opts)
	}
	// An assertion without it is refused: alone, a passkey has to be two factors.
	a.UserVerified = false
	c := e.s.Client()
	if status, out := e.passkeyLogin(c, a, "/"); status != http.StatusUnauthorized {
		t.Fatalf("sign-in without user verification: %d %v", status, out)
	}
	if e.in(c) || countAudit(t, e.s, "auth.login_failed") != 1 {
		t.Fatal("signed in without user verification, or not audited")
	}
	// After the password, presence is enough (PIN-less security keys).
	e.passwordStep(c, "ann")
	if e.in(c) {
		t.Fatal("the password alone signed in")
	}
	_, opts := e.ceremony(c, "/login/2fa/passkey/begin", nil)
	if !strings.Contains(string(opts), `"userVerification":"preferred"`) || !strings.Contains(string(opts), `"allowCredentials"`) {
		t.Fatalf("second-step options: %s", opts)
	}
	if status, out := e.mfaPasskey(c, a); status != http.StatusOK || out["redirect"] != "/" {
		t.Fatalf("second step: %d %v", status, out)
	}
	if !e.in(c) || lastLoginMethod(t, e.s) != "password+passkey" {
		t.Fatalf("after the second step: %q", lastLoginMethod(t, e.s))
	}
}

func TestPasskeyOriginsAndRPID(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	good := e.authenticator()
	e.mustAddPasskey(b, good, map[string]string{"current": pw})
	for _, tc := range []struct {
		name string
		mut  func(a *webauthntest.Authenticator)
	}{
		{"another origin", func(a *webauthntest.Authenticator) { a.Origin = publicURL + ".evil.example" }},
		{"http", func(a *webauthntest.Authenticator) { a.Origin = "http://lookout.example.com" }},
		{"another RP ID", func(a *webauthntest.Authenticator) { a.RPID = "evil.example" }},
		{"a cross-origin frame", func(a *webauthntest.Authenticator) { a.CrossOrigin = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := e.authenticator()
			a.Use = good.Credentials[0]
			tc.mut(a)
			c := e.s.Client()
			if status, out := e.passkeyLogin(c, a, "/"); status != http.StatusUnauthorized {
				t.Errorf("sign-in: %d %v", status, out)
			}
			if e.in(c) {
				t.Error("signed in")
			}
			fresh := e.authenticator()
			tc.mut(fresh)
			if st, _ := e.addPasskey(b, fresh, map[string]string{"current": pw, "passkey": e.proof(b, good)}); st != http.StatusUnprocessableEntity {
				t.Errorf("registration: %d", st)
			}
		})
	}
	if n := len(passkeyIDs(t, e.s, ann.ID)); n != 1 {
		t.Fatalf("%d passkeys after refused registrations", n)
	}
	if status, _ := e.passkeyLogin(e.s.Client(), good, "/"); status != http.StatusOK {
		t.Fatalf("good sign-in: %d", status)
	}
}

func TestPasskeyCounter(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})
	cred := a.Credentials[0]
	for i := range 2 {
		if status, out := e.passkeyLogin(e.s.Client(), a, "/"); status != http.StatusOK {
			t.Fatalf("sign-in %d: %d %v", i, status, out)
		}
	}
	// A copy of the key whose counter is level with, then behind, the stored 2.
	for _, last := range []uint32{1, 0} {
		cred.SignCount = last // Get adds one
		c := e.s.Client()
		status, out := e.passkeyLogin(c, a, "/")
		if status != http.StatusUnauthorized || !strings.Contains(out["error"], "copied") || e.in(c) {
			t.Fatalf("counter %d against 2: %d %v", last+1, status, out)
		}
	}
	if n := countAudit(t, e.s, "auth.passkey_clone"); n != 2 {
		t.Fatalf("auth.passkey_clone audited %d times, want 2", n)
	}
	cred.SignCount = 5
	if status, _ := e.passkeyLogin(e.s.Client(), a, "/"); status != http.StatusOK {
		t.Fatalf("counter ahead: %d", status)
	}
	cred.SignCount = 1
	c := e.s.Client()
	e.passwordStep(c, "ann")
	if status, out := e.mfaPasskey(c, a); status != http.StatusUnprocessableEntity || !strings.Contains(out["error"], "copied") || e.in(c) {
		t.Fatalf("second step with a cloned key: %d %v", status, out)
	}
}

func TestPasskeySecondStepOwnCredentialsOnly(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	createUser(t, e.s, "bob", "", auth.RoleReader)
	ba, bb := e.signIn("ann"), e.signIn("bob")
	annKey, annKey2, bobKey := e.authenticator(), e.authenticator(), e.authenticator()
	e.mustAddPasskey(ba, annKey, map[string]string{"current": pw})
	e.mustAddPasskey(ba, annKey2, map[string]string{"current": pw, "passkey": e.proof(ba, annKey)})
	e.mustAddPasskey(bb, bobKey, map[string]string{"current": pw})

	c := e.s.Client()
	e.passwordStep(c, "ann")
	bobKey.IgnoreLists = true
	if status, out := e.mfaPasskey(c, bobKey); status != http.StatusUnprocessableEntity {
		t.Fatalf("bob's passkey for ann: %d %v", status, out)
	}
	// A passkey removed after the step began.
	_, opts := e.ceremony(c, "/login/2fa/passkey/begin", nil)
	assertion, err := annKey2.Get(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.App.DB().W.Exec(`DELETE FROM webauthn_credentials WHERE id = ?`, passkeyIDs(t, e.s, ann.ID)[1]); err != nil {
		t.Fatal(err)
	}
	if status, out := e.finish(c, "/login/2fa/passkey/finish", assertion); status != http.StatusUnprocessableEntity || e.in(c) {
		t.Fatalf("deleted passkey: %d %v", status, out)
	}
	// Failed passkeys count as attempts on the challenge, which then ends.
	for range 3 {
		if status, _ := e.mfaPasskey(c, bobKey); status != http.StatusUnprocessableEntity {
			t.Fatalf("failed passkey: %d", status)
		}
	}
	if status, body := e.ceremony(c, "/login/2fa/passkey/begin", nil); status != http.StatusUnauthorized || !strings.Contains(string(body), `"redirect":"/login"`) {
		t.Fatalf("after 5 failed passkeys: %d %s", status, body)
	}
	// They spent nothing else: the password opens the step again, and Ann's
	// own passkey finishes it.
	e.passwordStep(c, "ann")
	if status, out := e.mfaPasskey(c, annKey); status != http.StatusOK || !e.in(c) {
		t.Fatalf("ann's passkey: %d %v", status, out)
	}
}

func TestPasskeyChallengeSingleUseAndBound(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	a.Counting = false // so only the challenge can stop a replay
	e.mustAddPasskey(b, a, map[string]string{"current": pw})

	c := e.s.Client()
	_, opts := e.ceremony(c, "/login/passkey/begin", nil)
	assertion, _ := a.Get(opts)
	if status, _ := e.finish(c, "/login/passkey/finish", assertion); status != http.StatusOK {
		t.Fatalf("first finish: %d", status)
	}
	d := e.s.Client()
	_, _ = e.ceremony(d, "/login/passkey/begin", nil)
	for i, x := range []*http.Client{c, d, e.s.Client()} {
		if status, _ := e.finish(x, "/login/passkey/finish", assertion); status == http.StatusOK {
			t.Fatalf("browser %d: a sign-in assertion worked twice", i)
		}
	}
	// Registration: a finish works once, and only with the browser's challenge.
	_, regOpts := e.json(b, "POST", "/api/me/passkeys/begin", map[string]string{"current": pw, "passkey": e.proof(b, a)})
	cred, _, err := e.authenticator().Create([]byte(regOpts))
	if err != nil {
		t.Fatal(err)
	}
	body := `{"credential":` + string(cred) + `}`
	g := e.s.Client()
	e.passwordStep(g, "ann")
	e.mfaPasskey(g, a)
	if st, _ := e.json(g, "POST", "/api/me/passkeys/finish", body); st != http.StatusConflict {
		t.Fatalf("registration finished in another browser: %d", st)
	}
	if st, _ := e.json(b, "POST", "/api/me/passkeys/finish", body); st != http.StatusOK {
		t.Fatalf("registration finish: %d", st)
	}
	if st, _ := e.json(b, "POST", "/api/me/passkeys/finish", body); st != http.StatusConflict {
		t.Fatalf("registration finished twice: %d", st)
	}
	if n := len(passkeyIDs(t, e.s, ann.ID)); n != 2 {
		t.Fatalf("%d passkeys, want 2", n)
	}
}

func TestPasskeyCrossOriginRefused(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	e.mustAddPasskey(b, e.authenticator(), map[string]string{"current": pw})
	var before int
	_ = e.s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges`).Scan(&before)
	id := passkeyIDs(t, e.s, ann.ID)[0]
	for _, tc := range []struct{ method, path string }{
		{"POST", "/login/passkey/begin"}, {"POST", "/login/passkey/finish"}, {"POST", "/login/2fa"},
		{"POST", "/login/2fa/passkey/begin"}, {"POST", "/login/2fa/passkey/finish"},
		{"POST", "/api/me/passkeys/begin"}, {"POST", "/api/me/passkeys/finish"}, {"POST", "/api/me/mfa/reauth/passkey"},
		{"POST", "/api/me/mfa/totp"}, {"POST", "/api/me/mfa/totp/remove"}, {"POST", "/api/me/mfa/recovery"},
		{"PATCH", fmt.Sprintf("/api/me/passkeys/%d", id)}, {"DELETE", fmt.Sprintf("/api/me/passkeys/%d", id)},
	} {
		req := e.s.Request(t, tc.method, tc.path, strings.NewReader(`{"current":"`+pw+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-CSRF-Token", e.s.CSRFToken(b))
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example")
		if res, _ := testutil.Do(t, b, req); res.StatusCode != http.StatusForbidden {
			t.Errorf("cross-site %s %s: %d, want 403", tc.method, tc.path, res.StatusCode)
		}
	}
	var after int
	_ = e.s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges`).Scan(&after)
	if after != before || passkeyNames(t, e.s) != "Passkey" {
		t.Fatalf("cross-site requests made %d challenges; passkeys %q", after-before, passkeyNames(t, e.s))
	}
}

// Proofs: an assertion with user verification against this browser's
// reauth challenge, once.
func TestPasskeyProof(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})
	proof := e.proof(b, a)
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "passkey": proof}); st != http.StatusOK {
		t.Fatalf("with a passkey proof: %d", st)
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "passkey": proof}); st != http.StatusUnprocessableEntity {
		t.Fatalf("the same proof again: %d", st)
	}
	a.UserVerified = false
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "passkey": e.proof(b, a)}); st != http.StatusUnprocessableEntity {
		t.Fatalf("a proof without user verification: %d", st)
	}
	a.UserVerified = true
	// Another browser's reauth challenge doesn't open.
	c := e.s.Client()
	e.passwordStep(c, "ann")
	e.mfaPasskey(c, a)
	if st, _ := e.json(c, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "passkey": e.proof(b, a)}); st != http.StatusUnprocessableEntity {
		t.Fatalf("another browser's proof: %d", st)
	}
}

func TestPasskeyRenameAndRemove(t *testing.T) {
	e := newEnv(t, testutil.Env("REQUIRE_MFA", "all"))
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.s.Client()
	if res, _ := login(t, e.s, b, "ann", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatal("covered sign-in")
	}
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw}) // allowed while the policy holds the session
	id := passkeyIDs(t, e.s, ann.ID)[0]
	path := fmt.Sprintf("/api/me/passkeys/%d", id)
	if st, _ := e.json(b, "PATCH", path, map[string]string{"name": "  Laptop  "}); st != http.StatusOK || passkeyNames(t, e.s) != "Laptop" {
		t.Fatalf("rename: %d %q", st, passkeyNames(t, e.s))
	}
	for _, bad := range []string{"", strings.Repeat("x", 65), "a\u202eb"} {
		if st, _ := e.json(b, "PATCH", path, map[string]string{"name": bad}); st != http.StatusUnprocessableEntity {
			t.Errorf("rename to %q: %d", bad, st)
		}
	}
	// The policy keeps the last factor.
	if st, body := e.json(b, "DELETE", path, map[string]string{"current": pw, "passkey": e.proof(b, a)}); st != http.StatusConflict {
		t.Fatalf("removing the last factor: %d %s", st, body)
	}
	if n := len(passkeyIDs(t, e.s, ann.ID)); n != 1 {
		t.Fatalf("%d passkeys after a refused removal", n)
	}
	secret, _ := e.setupTOTP(b, map[string]string{"passkey": e.proof(b, a)})
	if st, body := e.json(b, "DELETE", path, map[string]string{"current": pw, "code": e.code(secret)}); st != http.StatusOK {
		t.Fatalf("remove with another factor: %d %s", st, body)
	}
	if n := len(passkeyIDs(t, e.s, ann.ID)); n != 0 {
		t.Fatalf("%d passkeys left", n)
	}
}

// The delete API only deletes the caller's own credential.
func TestPasskeyDeleteOwnership(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	createUser(t, e.s, "bob", "", auth.RoleReader)
	ba, bb := e.signIn("ann"), e.signIn("bob")
	annKey, bobKey := e.authenticator(), e.authenticator()
	e.mustAddPasskey(ba, annKey, map[string]string{"current": pw})
	e.mustAddPasskey(bb, bobKey, map[string]string{"current": pw})
	annID := passkeyIDs(t, e.s, ann.ID)[0]
	annPath := fmt.Sprintf("/api/me/passkeys/%d", annID)

	// Bob, with his own valid proof, can neither remove nor rename Ann's.
	if st, body := e.json(bb, "DELETE", annPath, map[string]string{"current": pw, "passkey": e.proof(bb, bobKey)}); st != http.StatusNotFound {
		t.Fatalf("bob deletes ann's passkey: %d %s", st, body)
	}
	if st, _ := e.json(bb, "PATCH", annPath, map[string]string{"name": "mine"}); st != http.StatusNotFound {
		t.Fatalf("bob renames ann's passkey: %d", st)
	}
	if passkeyNames(t, e.s) != "Passkey,Passkey" || len(passkeyIDs(t, e.s, ann.ID)) != 1 {
		t.Fatalf("ann's passkey changed: %q", passkeyNames(t, e.s))
	}
	// Garbage ids are 404s, not errors.
	for _, id := range []string{"0", "-1", "abc", "99999999"} {
		if st, _ := e.json(ba, "DELETE", "/api/me/passkeys/"+id, map[string]string{"current": pw, "passkey": e.proof(ba, annKey)}); st != http.StatusNotFound {
			t.Errorf("DELETE %s: %d", id, st)
		}
	}
	// Ann can remove her own (a passkey is a factor, not required here).
	if st, body := e.json(ba, "DELETE", annPath, map[string]string{"current": pw, "passkey": e.proof(ba, annKey)}); st != http.StatusOK {
		t.Fatalf("ann deletes her own: %d %s", st, body)
	}
	if n := countAudit(t, e.s, "mfa.passkey_removed"); n != 1 {
		t.Fatalf("removal audited %d times", n)
	}
}

// Passkeys need a domain, not an IP address.
func TestPasskeysNeedADomain(t *testing.T) {
	s := testutil.NewServer(t) // its address is an IP
	c := s.Client()
	if res, body := s.Post(t, c, "/login/passkey/begin", url.Values{}, func(r *http.Request) { r.Header.Set("Accept", "application/json") }); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("passkeys on an IP address: %d %s", res.StatusCode, body)
	}
	if _, body := s.Get(t, c, "/login"); strings.Contains(body, `data-webauthn="login"`) {
		t.Fatal("the sign-in page offers passkeys on an IP address")
	}
	e := newEnv(t)
	if _, body := e.s.Get(t, e.s.Client(), "/login"); !strings.Contains(body, `data-webauthn="login"`) {
		t.Fatal("no passkey button on the sign-in page")
	}
	// A disabled account's passkey doesn't sign in.
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})
	if _, err := e.s.App.DB().W.Exec(`UPDATE users SET status = 'disabled' WHERE username = 'ann'`); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.passkeyLogin(e.s.Client(), a, "/"); st != http.StatusForbidden {
		t.Fatalf("disabled account: %d", st)
	}
}

func TestPasskeyBackupFlags(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	synced := e.authenticator()
	synced.BackupEligible, synced.BackupState, synced.Counting = true, true, false
	e.mustAddPasskey(b, synced, map[string]string{"current": pw})

	var be, bs bool
	var count int64
	var transports string
	_ = e.s.App.DB().R.QueryRow(`SELECT backup_eligible, backup_state, sign_count, transports FROM webauthn_credentials`).Scan(&be, &bs, &count, &transports)
	if !be || !bs || count != 0 || transports != `["internal"]` {
		t.Fatalf("stored: be=%v bs=%v count=%d transports=%s", be, bs, count, transports)
	}
	if _, body := e.json(b, "GET", "/api/me/mfa", nil); !strings.Contains(body, `"synced":true`) {
		t.Fatalf("not shown as synced: %s", body)
	}
	// A synced passkey reports 0 every time: sign-ins in a row work.
	for i := range 2 {
		if status, out := e.passkeyLogin(e.s.Client(), synced, "/"); status != http.StatusOK {
			t.Fatalf("synced sign-in %d: %d %v", i, status, out)
		}
	}
	// A key that is neither discoverable nor synced is a security key.
	key := e.authenticator()
	key.ResidentKey = false
	for range 2 {
		e.mustAddPasskey(b, key, map[string]string{"current": pw, "passkey": e.proof(b, synced)})
		key.Credentials = nil // the next one is another key
	}
	if n := passkeyNames(t, e.s); n != "Passkey,Security key,Security key 2" {
		t.Fatalf("names %q", n)
	}
	// The backup state may change, and is kept.
	synced.Credentials[0].BackupState = false
	if status, _ := e.passkeyLogin(e.s.Client(), synced, "/"); status != http.StatusOK {
		t.Fatalf("after the backup state changed: %d", status)
	}
	_ = e.s.App.DB().R.QueryRow(`SELECT backup_state FROM webauthn_credentials ORDER BY id LIMIT 1`).Scan(&bs)
	if bs {
		t.Fatal("backup_state not updated")
	}
	// Backup eligibility can't.
	synced.Credentials[0].BackupEligible = false
	if status, _ := e.passkeyLogin(e.s.Client(), synced, "/"); status != http.StatusUnauthorized {
		t.Fatalf("backup eligibility flipped: %d", status)
	}
}

// The first passkey, like the first factor of any kind, signs the user out
// elsewhere; the second changes nothing.
func TestPasskeyFirstEndsOtherSessions(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	here, there := e.signIn("ann"), e.signIn("ann")
	a := e.authenticator()
	codes := e.mustAddPasskey(here, a, map[string]string{"current": pw})
	if len(codes) != 10 || !e.in(here) || e.in(there) {
		t.Fatalf("first passkey: %d codes", len(codes))
	}
	e.passwordStep(there, "ann")
	e.mfaPasskey(there, a)
	if again := e.mustAddPasskey(here, e.authenticator(), map[string]string{"current": pw, "passkey": e.proof(here, a)}); len(again) != 0 {
		t.Fatal("codes made again")
	}
	if !e.in(there) {
		t.Fatal("the second passkey ended the other session")
	}
	if f := factorsOf(t, e.s, ann.ID); f.Passkeys != 2 || f.RecoveryLeft != 10 {
		t.Fatalf("factors %+v", f)
	}
}

func TestPasskeyBeginLimit(t *testing.T) {
	e := newEnv(t)
	c := e.s.Client()
	for i := range 30 {
		if status, _ := e.ceremony(c, "/login/passkey/begin", nil); status != http.StatusOK {
			t.Fatalf("begin %d: %d", i, status)
		}
	}
	if status, _ := e.ceremony(c, "/login/passkey/begin", nil); status != http.StatusTooManyRequests {
		t.Fatalf("begin 31: %d, want 429", status)
	}
	// Its own budget: the password one is untouched.
	createUser(t, e.s, "ann", "", auth.RoleReader)
	e.signIn("ann")
}

// Adding and removing a passkey send the mfa_changed notice.
func TestPasskeyChangedMail(t *testing.T) {
	f := &mail.Fake{}
	e := newEnv(t, testutil.WithMail(f))
	createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	b := e.signIn("ann")
	notices := func() int {
		n := 0
		for _, m := range f.Sent() {
			if strings.Contains(m.Subject, "Two-factor sign-in changed") {
				n++
			}
		}
		return n
	}
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})
	if notices() != 1 {
		t.Fatalf("adding a passkey sent %d notices", notices())
	}
	var pid int64
	_ = e.s.App.DB().R.QueryRow(`SELECT id FROM webauthn_credentials`).Scan(&pid)
	if st, body := e.json(b, "DELETE", fmt.Sprintf("/api/me/passkeys/%d", pid), map[string]string{"current": pw, "passkey": e.proof(b, a)}); st != http.StatusOK {
		t.Fatalf("remove: %d %s", st, body)
	}
	if notices() != 2 {
		t.Fatalf("removing a passkey sent %d notices in all", notices())
	}
}
