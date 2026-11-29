package accounts_test

// Second factors: authenticator apps and recovery codes as the second step of
// a password sign-in, the API, the policy and reauth.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestTOTPAndRecoverySignIn(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	b := e.signIn("ann")
	secret, codes := e.setupTOTP(b, nil)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes shown", len(codes))
	}

	// The password alone opens only the second step.
	c := e.s.Client()
	e.passwordStep(c, "ann")
	if e.in(c) {
		t.Fatal("signed in after the password alone")
	}
	_, body := e.s.Get(t, c, "/login/2fa")
	if !strings.Contains(body, `name="kind" value="totp"`) || !strings.Contains(body, `name="kind" value="recovery"`) {
		t.Fatal("second step lacks the code forms")
	}
	if res, _ := e.secondStep(c, "totp", e.wrongCode(secret)); res.StatusCode != http.StatusUnauthorized || e.in(c) {
		t.Fatalf("wrong code: %d", res.StatusCode)
	}
	if countAudit(t, e.s, "auth.login_failed") != 1 {
		t.Error("wrong code not audited")
	}
	code := e.code(secret)
	if res, _ := e.secondStep(c, "totp", code[:3]+" "+code[3:]); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("totp: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !e.in(c) || lastLoginMethod(t, e.s) != "password+totp" {
		t.Fatalf("after totp: method %q", lastLoginMethod(t, e.s))
	}
	if p := authenticate(t, e.s, e.s.Cookie(c)); p == nil || p.Method != auth.MethodPassword {
		t.Fatalf("the session of a password+totp sign-in: %+v", p)
	}
	if res := e.loginCode(e.s.Client(), "ann", "totp", code); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused totp code: %d", res.StatusCode)
	}

	// A recovery code works once, in any case and without the hyphens.
	r := e.s.Client()
	if res := e.loginCode(r, "ann", "recovery", strings.ToUpper(strings.ReplaceAll(codes[0], "-", ""))); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery: %d", res.StatusCode)
	}
	if !e.in(r) || lastLoginMethod(t, e.s) != "password+recovery" {
		t.Fatalf("after recovery: method %q", lastLoginMethod(t, e.s))
	}
	if f := factorsOf(t, e.s, ann.ID); f.RecoveryLeft != 9 {
		t.Errorf("%d codes left", f.RecoveryLeft)
	}
	r2 := e.s.Client()
	if res := e.loginCode(r2, "ann", "recovery", codes[0]); res.StatusCode != http.StatusUnauthorized || e.in(r2) {
		t.Fatalf("reused recovery code: %d", res.StatusCode)
	}
	// Unknown kinds and empty codes are refused.
	if res, _ := e.secondStep(r2, "sms", "123456"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown kind: %d", res.StatusCode)
	}
	if res, _ := e.secondStep(r2, "totp", ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("empty code: %d", res.StatusCode)
	}
	// Without a challenge there is nothing to finish.
	if res, _ := e.secondStep(e.s.Client(), "totp", e.code(secret)); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Errorf("no challenge: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Recovery codes are stored hashed only.
	var plain int
	_ = e.s.App.DB().R.QueryRow(`SELECT count(*) FROM recovery_codes WHERE instr(lower(hex(code_hash)), ?) > 0`, strings.ReplaceAll(codes[1], "-", "")).Scan(&plain)
	if plain != 0 {
		t.Error("a recovery code is stored as is")
	}
}

// A user with a factor gets no session from the password.
func TestNoSessionBeforeSecondStep(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	e.setupTOTP(b, nil)

	before := sessionCount(t, e.s, u.ID)
	c := e.s.Client()
	e.passwordStep(c, "ann")
	if sessionCount(t, e.s, u.ID) != before || e.s.Cookie(c) != "" {
		t.Fatal("the password step made a session")
	}
	if res, _ := e.s.Get(t, c, "/"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Errorf("home: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if st, _ := e.json(c, "GET", "/api/me/mfa", nil); st != http.StatusUnauthorized {
		t.Errorf("/api/me/mfa: %d", st)
	}
	// The challenge token is no session token either.
	tok := cookieOf(c, e.s, "__Host-lookout_auth_mfa_login")
	if tok == "" {
		t.Fatal("no challenge cookie")
	}
	req := e.s.Request(t, "GET", "/password", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lookout_session", Value: tok})
	if res, _ := testutil.Do(t, e.s.Client(), req); res.StatusCode == http.StatusOK {
		t.Error("the challenge token works as a session")
	}
	// Its cookie is Strict and __Host- shaped.
	res, _ := e.s.Post(t, e.s.Client(), "/login", url.Values{"username": {"ann"}, "password": {pw}})
	var found bool
	for _, ck := range res.Cookies() {
		if ck.Name == "__Host-lookout_auth_mfa_login" {
			found = true
			if !ck.Secure || !ck.HttpOnly || ck.Path != "/" || ck.Domain != "" || ck.SameSite != http.SameSiteStrictMode {
				t.Errorf("challenge cookie attributes: %+v", ck)
			}
		}
	}
	if !found {
		t.Error("no challenge cookie set")
	}
}

func cookieOf(c *http.Client, s *testutil.Server, name string) string {
	u, _ := url.Parse(s.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

// Wrong codes from one address end the challenge and leave that address
// without guesses for a while; the owner elsewhere is not locked out.
func TestWrongCodesEndTheChallenge(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	secret, _ := e.setupTOTP(e.signIn("ann"), nil)
	const attacker, owner = "203.0.113.7", "198.51.100.9"

	c := e.s.Client()
	e.passwordStep(c, "ann", from(attacker))
	wrong := e.wrongCode(secret)
	for i := range 4 {
		if res, body := e.secondStep(c, "totp", wrong, from(attacker)); res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "That code didn&#39;t work.") {
			t.Fatalf("wrong code %d: %d", i+1, res.StatusCode)
		}
	}
	if res, body := e.secondStep(c, "totp", wrong, from(attacker)); res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Too many wrong codes") {
		t.Fatalf("5th wrong code: %d", res.StatusCode)
	}
	// The challenge is gone: even the right code doesn't finish it.
	if res, _ := e.secondStep(c, "totp", e.code(secret), from(attacker)); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" || e.in(c) {
		t.Fatalf("after 5 wrong codes: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// The password again opens a new challenge but no new guesses from here.
	e.passwordStep(c, "ann", from(attacker))
	if res, _ := e.secondStep(c, "totp", e.code(secret), from(attacker)); res.StatusCode != http.StatusTooManyRequests || e.in(c) {
		t.Fatalf("new challenge after 5 wrong codes: %d", res.StatusCode)
	}
	// The owner, somewhere else, signs in.
	o := e.s.Client()
	e.passwordStep(o, "ann", from(owner))
	if res, _ := e.secondStep(o, "totp", e.code(secret), from(owner)); res.StatusCode != http.StatusSeeOther || !e.in(o) {
		t.Fatalf("owner locked out by a stranger's codes: %d", res.StatusCode)
	}
}

func TestSecondStepIsSingleUse(t *testing.T) {
	e := newEnv(t)
	t.Run("parallel finishes of one challenge", func(t *testing.T) {
		u := createUser(t, e.s, "ann", "", auth.RoleReader)
		_, codes := e.setupTOTP(e.signIn("ann"), nil)
		c := e.s.Client()
		e.passwordStep(c, "ann")
		tok := cookieOf(c, e.s, "__Host-lookout_auth_mfa_login")
		before := sessionCount(t, e.s, u.ID)
		var (
			wg    sync.WaitGroup
			mu    sync.Mutex
			wins  int
			start = make(chan struct{})
		)
		// Every request carries the challenge cookie (no jar to clear it).
		plain := &http.Client{Transport: c.Transport, CheckRedirect: c.CheckRedirect}
		for i := range 5 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := e.s.Request(t, "POST", "/login/2fa", strings.NewReader(url.Values{"kind": {"recovery"}, "code": {codes[i]}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.AddCookie(&http.Cookie{Name: "__Host-lookout_auth_mfa_login", Value: tok})
				<-start
				res, err := plain.Do(req)
				if err != nil {
					return
				}
				_ = res.Body.Close()
				if res.StatusCode == http.StatusSeeOther && res.Header.Get("Location") == "/" {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if wins != 1 || sessionCount(t, e.s, u.ID) != before+1 {
			t.Fatalf("%d finishes, %d new sessions; want 1", wins, sessionCount(t, e.s, u.ID)-before)
		}
	})
	race := func(t *testing.T, name string, pick func(secret []byte, codes []string) (string, string)) {
		u := createUser(t, e.s, name, "", auth.RoleReader)
		secret, codes := e.setupTOTP(e.signIn(name), nil)
		k, code := pick(secret, codes)
		before := sessionCount(t, e.s, u.ID)
		var browsers []*http.Client
		for i := range 5 {
			c := e.s.Client()
			e.passwordStep(c, name, from("192.0.2."+string(rune('1'+i))))
			browsers = append(browsers, c)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, c := range browsers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := e.s.Request(t, "POST", "/login/2fa", strings.NewReader(url.Values{"kind": {k}, "code": {code}}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Forwarded-For", "192.0.2."+string(rune('1'+i)))
				<-start
				if res, err := c.Do(req); err == nil {
					_ = res.Body.Close()
				}
			}()
		}
		close(start)
		wg.Wait()
		if n := sessionCount(t, e.s, u.ID) - before; n != 1 {
			t.Fatalf("one %s code gave %d sessions", k, n)
		}
	}
	t.Run("one totp step from parallel challenges", func(t *testing.T) {
		race(t, "bob", func(secret []byte, _ []string) (string, string) { return "totp", e.code(secret) })
	})
	t.Run("one recovery code from parallel challenges", func(t *testing.T) {
		race(t, "cat", func(_ []byte, codes []string) (string, string) { return "recovery", codes[0] })
	})
}

// The same TOTP code twice: the second is refused, as proof too.
func TestTOTPReplay(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	secret, _ := e.setupTOTP(b, nil)
	code := e.code(secret)
	if res := e.loginCode(e.s.Client(), "ann", "totp", code); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("first use: %d", res.StatusCode)
	}
	c := e.s.Client()
	if res := e.loginCode(c, "ann", "totp", code); res.StatusCode != http.StatusUnauthorized || e.in(c) {
		t.Fatalf("second use: %d", res.StatusCode)
	}
	// An older step in the window doesn't work after a newer one either.
	older := accounts.TOTPCode(secret, e.at.Add(-30*time.Second))
	if res := e.loginCode(e.s.Client(), "ann", "totp", older); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an older step: %d", res.StatusCode)
	}
	// As proof of a sensitive change, a used code is refused too.
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "code": code}); st != http.StatusUnprocessableEntity {
		t.Fatalf("used code as proof: %d", st)
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "code": e.code(secret)}); st != http.StatusOK {
		t.Fatalf("fresh code as proof: %d", st)
	}
}

// The first factor signs the user out everywhere else; this browser stays.
func TestFirstFactorEndsOtherSessions(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	b, other := e.signIn("ann"), e.signIn("ann")
	secret, _ := e.setupTOTP(b, nil)
	if !e.in(b) || e.in(other) || sessionCount(t, e.s, u.ID) != 1 {
		t.Fatalf("after the first factor: %d sessions", sessionCount(t, e.s, u.ID))
	}
	// A second factor later doesn't.
	e.passwordStep(other, "ann")
	e.secondStep(other, "totp", e.code(secret))
	e.setupTOTP(b, map[string]string{"code": e.code(secret)})
	if !e.in(other) {
		t.Fatal("replacing the app signed the other session out")
	}
}

// A setup in progress never replaces a working secret.
func TestSetupNeverReplacesAWorkingSecret(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	secret, _ := e.setupTOTP(b, nil)
	if st, body := e.json(b, "POST", "/api/me/mfa/totp", map[string]string{"current": pw}); st != http.StatusUnprocessableEntity {
		t.Fatalf("replacing without the factor: %d %s", st, body)
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/totp", map[string]string{"current": pw, "code": e.code(secret)}); st != http.StatusOK {
		t.Fatalf("begin replace: %d", st)
	}
	if res := e.loginCode(e.s.Client(), "ann", "totp", e.code(secret)); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("old app during a pending setup: %d", res.StatusCode)
	}
	for range 5 {
		if st, _ := e.json(b, "POST", "/api/me/mfa/totp/confirm", map[string]string{"code": "000000"}); st != http.StatusUnprocessableEntity {
			t.Fatalf("wrong confirm: %d", st)
		}
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/totp/confirm", map[string]string{"code": "000000"}); st != http.StatusConflict {
		t.Fatalf("6th wrong confirm: %d", st)
	}
}

func TestRemoveTOTP(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	secret, codes := e.setupTOTP(b, nil)
	for _, tc := range []struct {
		name string
		in   map[string]string
	}{
		{"nothing", map[string]string{}},
		{"password only", map[string]string{"current": pw}},
		{"wrong password", map[string]string{"current": "not the password", "code": e.code(secret)}},
		{"wrong code", map[string]string{"current": pw, "code": e.wrongCode(secret)}},
	} {
		if st, body := e.json(b, "POST", "/api/me/mfa/totp/remove", tc.in); st != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", tc.name, st, body)
		}
	}
	if !factorsOf(t, e.s, u.ID).TOTP {
		t.Fatal("removed without re-authentication")
	}
	if st, body := e.json(b, "POST", "/api/me/mfa/totp/remove", map[string]string{"current": pw, "code": codes[0]}); st != http.StatusOK {
		t.Fatalf("remove with a recovery code: %d %s", st, body)
	}
	if f := factorsOf(t, e.s, u.ID); f.Any() || f.RecoveryLeft != 0 {
		t.Fatalf("after removal: %+v", f)
	}
	e.signIn("ann") // the password alone signs in again
}

func TestNewRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw}); st != http.StatusConflict {
		t.Fatalf("codes without a factor: %d", st)
	}
	secret, old := e.setupTOTP(b, nil)
	st, body := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "code": e.code(secret)})
	var out struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	if st != http.StatusOK || len(out.RecoveryCodes) != 10 {
		t.Fatalf("new codes: %d %s", st, body)
	}
	if res := e.loginCode(e.s.Client(), "ann", "recovery", old[0]); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an old code after new ones: %d", res.StatusCode)
	}
	if res := e.loginCode(e.s.Client(), "ann", "recovery", out.RecoveryCodes[0]); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("a new code: %d", res.StatusCode)
	}
	if countAudit(t, e.s, "mfa.recovery_regenerated") != 1 {
		t.Error("regeneration not audited")
	}
}

// Adding a TOTP, removing it, regenerating recovery codes and using one each
// send the mfa_changed notice.
func TestMFAChangedMail(t *testing.T) {
	f := &mail.Fake{}
	e := newEnv(t, testutil.WithMail(f))
	createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	b := e.signIn("ann")
	sent := func() int {
		n := 0
		for _, m := range f.Sent() {
			if strings.Contains(m.Subject, "Two-factor sign-in changed") {
				n++
				if len(m.To) != 1 || m.To[0] != "ann@example.com" {
					t.Errorf("to %v", m.To)
				}
			}
		}
		return n
	}
	if sent() != 0 {
		t.Fatal("mfa_changed before any change")
	}
	secret, _ := e.setupTOTP(b, nil)
	if sent() != 1 {
		t.Fatalf("adding a TOTP sent %d notices", sent())
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "code": e.code(secret)}); st != http.StatusOK {
		t.Fatal("regenerate")
	}
	if sent() != 2 {
		t.Fatalf("regenerating sent %d notices in all", sent())
	}
	st, body := e.json(b, "POST", "/api/me/mfa/recovery", map[string]string{"current": pw, "code": e.code(secret)})
	var out struct{ RecoveryCodes []string }
	_ = json.Unmarshal([]byte(body), &out)
	if st != http.StatusOK || sent() != 3 {
		t.Fatalf("second regenerate: %d, %d notices", st, sent())
	}
	if res := e.loginCode(e.s.Client(), "ann", "recovery", out.RecoveryCodes[0]); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery sign-in: %d", res.StatusCode)
	}
	if sent() != 4 {
		t.Fatalf("a recovery code use sent %d notices in all", sent())
	}
	if st, _ := e.json(b, "POST", "/api/me/mfa/totp/remove", map[string]string{"current": pw, "code": e.code(secret)}); st != http.StatusOK {
		t.Fatal("remove")
	}
	if sent() != 5 {
		t.Fatalf("removing sent %d notices in all", sent())
	}
}

// Second factors belong to password sign-in: an SSO-only account has none to manage.
func TestMFAOnlyForPasswords(t *testing.T) {
	e := newEnv(t)
	sso := e.s.CreateUser(t, "sam", auth.RoleReader)
	c := e.s.SignIn(t, sso.ID)
	if st, body := e.json(c, "POST", "/api/me/mfa/totp", map[string]string{}); st != http.StatusConflict {
		t.Errorf("SSO account setting up TOTP: %d %s", st, body)
	}
	if st, body := e.json(c, "GET", "/api/me/mfa", nil); st != http.StatusOK || !strings.Contains(body, `"available":false`) {
		t.Errorf("status: %d %s", st, body)
	}
}

// REQUIRE_MFA=all: a password session of a user with no factor holds until
// they set one up.
func TestMFARequiredAll(t *testing.T) {
	e := newEnv(t, testutil.Env("REQUIRE_MFA", "all"))
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	c := e.s.Client()
	if res, _ := login(t, e.s, c, "ann", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", res.StatusCode)
	}
	if p := authenticate(t, e.s, e.s.Cookie(c)); p == nil || !p.MustEnrollMFA {
		t.Fatalf("principal %+v: want MustEnrollMFA", p)
	}
	if res, _ := e.s.Get(t, c, "/"); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings#2fa" {
		t.Fatalf("home during setup: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// A page that is only reachable for a password change is held too.
	if res, _ := e.s.Get(t, c, "/password"); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings#2fa" {
		t.Fatalf("/password with only MustEnrollMFA: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// The setup API is open, other API calls are not.
	if st, body := e.json(c, "GET", "/api/me/mfa", nil); st != http.StatusOK || !strings.Contains(body, `"required":true`) {
		t.Fatalf("status during setup: %d %s", st, body)
	}
	if res, _ := e.s.Post(t, c, "/logout", url.Values{}); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		// logout is reachable too; sign back in below
		t.Fatalf("logout during setup: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	c = e.s.Client()
	login(t, e.s, c, "ann", pw)
	e.setupTOTP(c, nil)
	if p := authenticate(t, e.s, e.s.Cookie(c)); p == nil || p.MustEnrollMFA {
		t.Fatalf("principal after setup: %+v", p)
	}
	if res, _ := e.s.Get(t, c, "/"); res.StatusCode != http.StatusOK {
		t.Fatalf("home after setup: %d", res.StatusCode)
	}
	// The factor is a TOTP only: the reader-role policy still covers them.
	if f := factorsOf(t, e.s, u.ID); !f.TOTP {
		t.Fatal("no totp")
	}
}

// REQUIRE_MFA=admins covers admins only.
func TestRequireMFAAdmins(t *testing.T) {
	e := newEnv(t, testutil.Env("REQUIRE_MFA", "admins"))
	createUser(t, e.s, "root", "", auth.RoleAdmin)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	e.signIn("ann") // not covered: home loads

	c := e.s.Client()
	login(t, e.s, c, "root", pw)
	if res, _ := e.s.Get(t, c, "/"); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings#2fa" {
		t.Fatalf("admin home during setup: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	e.setupTOTP(c, nil)
	if !e.in(c) {
		t.Fatal("home after setup")
	}
}

// Passkey and SSO sessions are never held by the policy.
func TestPasskeySessionNoMFAGate(t *testing.T) {
	e := newEnv(t, testutil.Env("REQUIRE_MFA", "all"))
	u := createUser(t, e.s, "ann", "", auth.RoleAdmin)
	for _, method := range []string{auth.MethodPasskey, auth.MethodSSO} {
		var raw string
		err := e.s.App.DB().Tx(context.Background(), func(tx *sql.Tx) error {
			var err error
			raw, err = e.s.App.Accounts().Sessions().Create(context.Background(), tx, u.ID, "", "test", method)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if p := authenticate(t, e.s, raw); p == nil || p.MustEnrollMFA {
			t.Fatalf("%s session: %+v", method, p)
		}
	}
	// A password session of the same user is held.
	var raw string
	_ = e.s.App.DB().Tx(context.Background(), func(tx *sql.Tx) error {
		var err error
		raw, err = e.s.App.Accounts().Sessions().Create(context.Background(), tx, u.ID, "", "test", auth.MethodPassword)
		return err
	})
	if p := authenticate(t, e.s, raw); p == nil || !p.MustEnrollMFA {
		t.Fatalf("password session: %+v", p)
	}
}

func TestCannotRemoveLastFactorUnderPolicy(t *testing.T) {
	e := newEnv(t, testutil.Env("REQUIRE_MFA", "all"))
	createUser(t, e.s, "ann", "", auth.RoleReader)
	c := e.s.Client()
	login(t, e.s, c, "ann", pw)
	secret, _ := e.setupTOTP(c, nil)
	st, body := e.json(c, "POST", "/api/me/mfa/totp/remove", map[string]string{"current": pw, "code": e.code(secret)})
	if st != http.StatusConflict || !strings.Contains(body, "required on this server") {
		t.Fatalf("removing the last factor: %d %s", st, body)
	}
	if st, _ := e.json(c, "GET", "/api/me/mfa", nil); st != http.StatusOK {
		t.Fatal("status")
	}
	var n int
	_ = e.s.App.DB().R.QueryRow(`SELECT count(*) FROM user_totp`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d totp rows after a refused removal", n)
	}
	// Under REQUIRE_MFA=off the same removal works (see TestRemoveTOTP).
}

// The hourly tick also drops expired challenges.
func TestExpiredChallengesSwept(t *testing.T) {
	clock := testutil.NewClock()
	e := newEnv(t, testutil.WithClock(clock.Now))
	createUser(t, e.s, "ann", "", auth.RoleReader)
	e.setupTOTP(e.signIn("ann"), nil)
	e.passwordStep(e.s.Client(), "ann")
	count := func() int {
		var n int
		_ = e.s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges`).Scan(&n)
		return n
	}
	if count() != 1 {
		t.Fatalf("%d challenges", count())
	}
	clock.Advance(10 * time.Minute)
	if n := e.s.App.Accounts().SweepChallengesForTest(context.Background()); n != nil {
		t.Fatal(n)
	}
	if count() != 0 {
		t.Fatalf("%d challenges after the sweep", count())
	}
}

// ConfirmOwner for an account without a password needs a recent sign-in.
func TestConfirmOwnerSSOOnly(t *testing.T) {
	clock := testutil.NewClock()
	e := newEnv(t, testutil.WithClock(clock.Now))
	u := e.s.CreateUser(t, "sam", auth.RoleReader)
	c := e.s.SignIn(t, u.ID)
	req := e.s.Request(t, "GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-lookout_session", Value: e.s.Cookie(c)})
	call := func() error {
		p := authenticate(t, e.s, e.s.Cookie(c))
		r := req.WithContext(auth.WithPrincipal(req.Context(), p))
		return e.s.App.Accounts().ConfirmOwner(httptest.NewRecorder(), r, accounts.Proof{})
	}
	if err := call(); err != nil {
		t.Fatalf("fresh sign-in: %v", err)
	}
	clock.Advance(11 * time.Minute)
	if err := call(); err == nil || !strings.Contains(err.Error(), "last 10 minutes") {
		t.Fatalf("stale sign-in: %v", err)
	}
}
