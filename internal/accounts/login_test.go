package accounts_test

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestPasswordLogin(t *testing.T) {
	s := testutil.NewServer(t)
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()

	res, body := s.Get(t, c, "/login")
	if res.StatusCode != 200 || !strings.Contains(body, `data-form="login"`) || !strings.Contains(body, `name="username"`) ||
		!strings.Contains(body, `name="password"`) || !strings.Contains(body, `type="submit"`) {
		t.Fatalf("login page: %d", res.StatusCode)
	}
	if res, _ := login(t, s, c, "ann", "wrong password"); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", res.StatusCode)
	}
	if res, _ := login(t, s, c, "nobody", pw); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("unknown user: %d", res.StatusCode)
	}
	res, _ = login(t, s, c, "ANN@example.com", pw, "next", "/stacks/x")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/stacks/x" {
		t.Fatalf("login by email: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !signedIn(t, s, c) {
		t.Fatal("not signed in")
	}
	if countAudit(t, s, "auth.login") != 1 || countAudit(t, s, "auth.login_failed") != 2 {
		t.Errorf("audit: %d logins, %d failures", countAudit(t, s, "auth.login"), countAudit(t, s, "auth.login_failed"))
	}
	// An offsite next is ignored.
	for _, next := range []string{"//evil.example/x", `/\evil.example`, "https://evil.example/", "javascript:alert(1)"} {
		res, _ = login(t, s, s.Client(), "ann", pw, "next", next)
		if res.Header.Get("Location") != "/" {
			t.Errorf("next %q: redirected to %q", next, res.Header.Get("Location"))
		}
	}
	// A signed-in visitor to /login goes on to next, and only to a local one.
	res, _ = s.Get(t, c, "/login?next=//evil.example")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("signed-in /login: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// A cross-site POST is refused before anything else.
	res, _ = s.Post(t, s.Client(), "/login", url.Values{"username": {"ann"}, "password": {pw}}, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Origin", "https://evil.example")
	})
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site login: %d", res.StatusCode)
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	s := testutil.NewServer(t)
	createUser(t, s, "ann", "", auth.RoleReader)
	res, _ := login(t, s, s.Client(), "ann", pw)
	var got *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "__Host-lookout_session" {
			got = c
		}
	}
	if got == nil {
		t.Fatalf("no session cookie: %v", res.Cookies())
	}
	if !got.Secure || !got.HttpOnly || got.Path != "/" || got.Domain != "" || got.SameSite != http.SameSiteLaxMode {
		t.Errorf("attributes: %+v", got)
	}
	if got.MaxAge != 30*24*3600 {
		t.Errorf("Max-Age %d, want 30 days", got.MaxAge)
	}
	if len(got.Value) != 43 {
		t.Errorf("token length %d", len(got.Value))
	}
	// Only the hash is stored.
	var n int
	_ = s.App.DB().R.QueryRow(`SELECT count(*) FROM sessions WHERE id = ?`, []byte(got.Value)).Scan(&n)
	if n != 0 {
		t.Error("raw token stored")
	}
	sum := sha256.Sum256([]byte(got.Value))
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM sessions WHERE id = ?`, sum[:]).Scan(&n); err != nil || n != 1 {
		t.Errorf("sha256(token) rows: %d (%v)", n, err)
	}
}

func TestSessionTTL(t *testing.T) {
	const min = time.Minute
	const day = 24 * time.Hour
	valid := func(t *testing.T, s *testutil.Server, c *http.Client) bool { return signedIn(t, s, c) }
	t.Run("idle 7 days", func(t *testing.T) {
		clk := testutil.NewClock()
		s := testutil.NewServer(t, testutil.WithClock(clk.Now))
		c := s.SignIn(t, s.CreateUser(t, "ann", auth.RoleReader).ID)
		clk.Advance(7*day - min)
		if !valid(t, s, c) {
			t.Fatal("expired just under 7 days idle")
		}
		clk.Advance(7*day + min) // idle again, measured from the request above
		if valid(t, s, c) {
			t.Fatal("valid after 7 days and a minute idle")
		}
	})
	t.Run("kept alive to 29 days", func(t *testing.T) {
		clk := testutil.NewClock()
		s := testutil.NewServer(t, testutil.WithClock(clk.Now))
		c := s.SignIn(t, s.CreateUser(t, "ann", auth.RoleReader).ID)
		for range 4 {
			clk.Advance(6 * day)
			if !valid(t, s, c) {
				t.Fatal("session died while in use")
			}
		}
		clk.Advance(5 * day) // day 29
		if !valid(t, s, c) {
			t.Fatal("session died at 29 days")
		}
		clk.Advance(day + min) // 30 days and a minute since sign-in, used a day ago
		if valid(t, s, c) {
			t.Fatal("valid past the 30 day absolute limit")
		}
	})
}

func TestLoginUniformErrors(t *testing.T) {
	s := testutil.NewServer(t)
	u := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	createUser(t, s, "root", "", auth.RoleAdmin)

	wrongRes, wrongBody := login(t, s, s.Client(), "ann", "not the password")
	unkRes, unkBody := login(t, s, s.Client(), "nobody", "not the password")
	if wrongRes.StatusCode != unkRes.StatusCode || wrongRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password %d, unknown user %d", wrongRes.StatusCode, unkRes.StatusCode)
	}
	if !strings.Contains(wrongBody, "Wrong username or password.") || !strings.Contains(unkBody, "Wrong username or password.") {
		t.Error("messages differ")
	}
	// A disabled account says so only after the correct password.
	if err := s.App.Accounts().Store().Disable(t.Context(), u.ID, accountsActor()); err != nil {
		t.Fatal(err)
	}
	res, body := login(t, s, s.Client(), "ann", "not the password")
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Wrong username or password.") || strings.Contains(body, "disabled") {
		t.Errorf("disabled with a wrong password: %d", res.StatusCode)
	}
	res, body = login(t, s, s.Client(), "ann", pw)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "This account is disabled.") {
		t.Errorf("disabled with the right password: %d", res.StatusCode)
	}
	if len(res.Cookies()) != 0 {
		t.Error("cookie set for a disabled account")
	}
}

func TestLoginRotatesSession(t *testing.T) {
	s := testutil.NewServer(t)
	createUser(t, s, "ann", "", auth.RoleReader)
	c := s.Client()
	if res, _ := login(t, s, c, "ann", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("first login: %d", res.StatusCode)
	}
	first := s.Cookie(c)
	if authenticate(t, s, first) == nil {
		t.Fatal("first session invalid")
	}
	if res, _ := login(t, s, c, "ann", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("second login: %d", res.StatusCode)
	}
	second := s.Cookie(c)
	if second == "" || second == first {
		t.Fatal("session id not rotated")
	}
	if authenticate(t, s, first) != nil {
		t.Error("old session survived a new sign-in")
	}
	if authenticate(t, s, second) == nil {
		t.Error("new session invalid")
	}
}

func TestLogout(t *testing.T) {
	s := testutil.NewServer(t)
	u := s.CreateUser(t, "ann", auth.RoleReader)
	c := s.SignIn(t, u.ID)
	raw := s.Cookie(c)

	if res, _ := s.Get(t, c, "/logout"); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /logout: %d", res.StatusCode)
	}
	// Without the CSRF token the signed-in POST is refused and nothing happens.
	req := s.Request(t, "POST", "/logout", nil)
	if res, _ := testutil.Do(t, c, req); res.StatusCode != http.StatusForbidden {
		t.Errorf("logout without a csrf token: %d", res.StatusCode)
	}
	if authenticate(t, s, raw) == nil {
		t.Fatal("session ended by a request that failed the csrf check")
	}
	// Anonymous: nothing to sign out, and the cookie is never consulted.
	if res, _ := s.Post(t, s.Client(), "/logout", nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous logout: %d", res.StatusCode)
	}
	res, _ := s.Post(t, c, "/logout", nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("logout: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	cleared := false
	for _, ck := range res.Cookies() {
		if ck.Name == "__Host-lookout_session" && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("cookie not cleared")
	}
	if authenticate(t, s, raw) != nil {
		t.Error("session row survived logout")
	}
}

// Authenticate runs before the CSRF check: it may not write or set cookies.
func TestAuthenticateHasNoSideEffects(t *testing.T) {
	clk := testutil.NewClock()
	s := testutil.NewServer(t, testutil.WithClock(clk.Now))
	c := s.SignIn(t, s.CreateUser(t, "ann", auth.RoleReader).ID)
	var before int64
	_ = s.App.DB().R.QueryRow(`SELECT last_seen_at FROM sessions`).Scan(&before)
	clk.Advance(time.Hour)
	res, _ := s.Get(t, c, "/password")
	if res.StatusCode != 200 || len(res.Cookies()) != 0 {
		t.Fatalf("status %d, cookies %v", res.StatusCode, res.Cookies())
	}
	var after int64
	_ = s.App.DB().R.QueryRow(`SELECT last_seen_at FROM sessions`).Scan(&after)
	if after != before {
		t.Error("a request wrote last_seen_at")
	}
	// The batched write lands on Flush.
	if err := s.App.Accounts().Sessions().Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = s.App.DB().R.QueryRow(`SELECT last_seen_at FROM sessions`).Scan(&after)
	if after <= before {
		t.Error("Flush did not write last_seen_at")
	}
}

func TestPasswordChange(t *testing.T) {
	s := testutil.NewServer(t)
	hash := "a temporary password"
	u, err := s.App.Accounts().Store().CreateUser(t.Context(), accountsNewUser("ann", hash, true), accountsActor())
	if err != nil {
		t.Fatal(err)
	}
	c := s.Client()
	if res, _ := login(t, s, c, "ann", hash); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", res.StatusCode)
	}
	old := s.Cookie(c)
	res, body := s.Get(t, c, "/password")
	if res.StatusCode != 200 || !strings.Contains(body, "Choose your own password") ||
		!strings.Contains(body, `name="csrf" value="`+s.CSRFToken(c)+`"`) {
		t.Fatalf("password page: %d", res.StatusCode)
	}
	post := func(cur, next string) *testutil.Response {
		r, _ := s.Post(t, c, "/password", url.Values{"current": {cur}, "new": {next}, "next": {"/stacks"}})
		return r
	}
	for name, tc := range map[string][2]string{
		"wrong current": {"nope nope nope", "another long password"},
		"too short":     {hash, "short"},
		"same":          {hash, hash},
	} {
		if r := post(tc[0], tc[1]); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	r := post(hash, "another long password")
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/stacks" {
		t.Fatalf("change: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if s.Cookie(c) == old || authenticate(t, s, old) != nil {
		t.Error("the old session survived the change")
	}
	if p := authenticate(t, s, s.Cookie(c)); p == nil || p.MustChangePassword {
		t.Errorf("new session: %+v", p)
	}
	got, _ := s.App.Accounts().Store().UserByID(t.Context(), u.ID)
	if got.MustChangePassword {
		t.Error("flag not cleared")
	}
	if res, _ := login(t, s, s.Client(), "ann", "another long password"); res.StatusCode != http.StatusSeeOther {
		t.Errorf("login with the new password: %d", res.StatusCode)
	}
}
