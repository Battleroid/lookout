package accounts_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/auth/oidctest"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

const msgDidntComplete = "didn&#39;t complete" // the page escapes the apostrophe

// ssoServer starts an app wired to a stub Gitea. allowed is
// LOOKOUT_OIDC_ALLOWED_USERS.
func ssoServer(t *testing.T, p *oidctest.Provider, allowed string, opts ...testutil.Option) *testutil.Server {
	t.Helper()
	base := []testutil.Option{
		testutil.OIDCClient(p.Client()),
		testutil.Env("OIDC_ISSUER", p.URL),
		testutil.Env("OIDC_CLIENT_ID", p.ClientID),
		testutil.Env("OIDC_CLIENT_SECRET", p.ClientSecret),
		testutil.Env("OIDC_NAME", "Gitea"),
		testutil.Env("OIDC_ALLOWED_USERS", allowed),
	}
	return testutil.NewServer(t, append(base, opts...)...)
}

// absGet fetches an absolute URL (the stub provider's, or the callback).
func absGet(t *testing.T, c *http.Client, raw string) (*testutil.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), "GET", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	return testutil.Do(t, c, req)
}

// authorize runs the start and the provider's step, and returns the callback URL.
func authorize(t *testing.T, s *testutil.Server, c *http.Client, start string) string {
	t.Helper()
	res, _ := s.Get(t, c, start)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("start %s: %d", start, res.StatusCode)
	}
	authz := res.Header.Get("Location")
	q := mustParse(t, authz).Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatalf("authorize request lacks PKCE, nonce or state: %s", authz)
	}
	if scope := q.Get("scope"); scope != "openid profile email" {
		t.Errorf("scope %q", scope)
	}
	res, _ = absGet(t, c, authz)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", res.StatusCode)
	}
	return res.Header.Get("Location")
}

// ssoFlow follows start, the provider and the callback, and returns the callback's answer.
func ssoFlow(t *testing.T, s *testutil.Server, c *http.Client, start string) (*testutil.Response, string) {
	t.Helper()
	return absGet(t, c, authorize(t, s, c, start))
}

func mustParse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func userNamed(t *testing.T, s *testutil.Server, name string) (accounts.User, bool) {
	t.Helper()
	u, err := s.App.Accounts().Store().UserByUsername(context.Background(), name)
	if err != nil {
		return accounts.User{}, false
	}
	return u, true
}

func userCount(t *testing.T, s *testutil.Server) int {
	t.Helper()
	n, err := s.App.Accounts().Store().CountUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func jarCookie(c *http.Client, s *testutil.Server, name string) string {
	u, _ := url.Parse(s.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == name {
			return ck.Value
		}
	}
	return ""
}

func setJarCookie(c *http.Client, s *testutil.Server, name, value string) {
	u, _ := url.Parse(s.URL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
}

func TestOIDCSignInAndReturn(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "gina")
	s.CreateUser(t, "first", auth.RoleAdmin) // setup is done
	p.SetUser(oidctest.User{Subject: "42", PreferredUsername: "gina", Email: "gina@example.com", EmailVerified: true})

	c := s.Client()
	if _, body := s.Get(t, c, "/login"); !strings.Contains(body, "/login/sso?next=") || !strings.Contains(body, "Sign in with Gitea") {
		t.Fatal("no SSO button")
	}
	res, _ := ssoFlow(t, s, c, "/login/sso?next=/b/abc")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/b/abc" {
		t.Fatalf("callback: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !signedIn(t, s, c) {
		t.Fatal("not signed in")
	}
	if got := lastLoginMethod(t, s); got != "sso" {
		t.Errorf("login method %q", got)
	}
	for _, ck := range res.Cookies() {
		if ck.Name == accounts.OIDCCookie && ck.MaxAge >= 0 {
			t.Error("state cookie not cleared")
		}
	}
	u, _ := userNamed(t, s, "gina")
	ids, _ := s.App.Accounts().Store().Identities(context.Background(), u.ID)
	if len(ids) != 1 || ids[0].Provider != p.URL || ids[0].Subject != "42" {
		t.Fatalf("identity %+v", ids)
	}
	if u.Role != auth.RoleReader || u.HasPassword() || u.Email != "gina@example.com" || u.EmailVerifiedAt == nil {
		t.Errorf("provisioned user %+v", u)
	}

	// The same sub again is the same account, whatever the provider calls them now.
	p.SetUser(oidctest.User{Subject: "42", PreferredUsername: "gina", Email: "new@example.com", EmailVerified: true})
	c2 := s.Client()
	if res, _ := ssoFlow(t, s, c2, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c2) {
		t.Fatalf("second sign-in: %d", res.StatusCode)
	}
	if userCount(t, s) != 2 {
		t.Error("a second account was made")
	}
}

func TestOIDCIssuerWithSlash(t *testing.T) {
	p := oidctest.New(t)
	p.IssuerSlash = true
	s := testutil.NewServer(t, testutil.OIDCClient(p.Client()), testutil.Env("OIDC_ISSUER", p.URL+"/"),
		testutil.Env("OIDC_CLIENT_ID", p.ClientID), testutil.Env("OIDC_CLIENT_SECRET", p.ClientSecret),
		testutil.Env("OIDC_ALLOWED_USERS", "ann"))
	s.CreateUser(t, "first", auth.RoleAdmin)
	c := s.Client()
	if res, _ := ssoFlow(t, s, c, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c) {
		t.Fatalf("callback: %d", res.StatusCode)
	}
}

func TestOIDCAllowlist(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice,bob")
	s.CreateUser(t, "first", auth.RoleAdmin)

	p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
	c := s.Client()
	if res, _ := ssoFlow(t, s, c, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c) {
		t.Fatalf("alice: %d", res.StatusCode)
	}
	if u, ok := userNamed(t, s, "alice"); !ok || u.Role != auth.RoleReader {
		t.Fatalf("alice: %+v %v", u, ok)
	}

	for _, tc := range []struct{ name, user string }{{"not listed", "mallory"}, {"case differs", "Alice"}} {
		t.Run(tc.name, func(t *testing.T) {
			before := userCount(t, s)
			p.SetUser(oidctest.User{Subject: "99-" + tc.user, PreferredUsername: tc.user})
			c := s.Client()
			res, body := ssoFlow(t, s, c, "/login/sso")
			if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "isn&#39;t allowed") {
				t.Fatalf("%d", res.StatusCode)
			}
			if userCount(t, s) != before || signedIn(t, s, c) {
				t.Error("an account was made or a session started")
			}
		})
	}

	p.SetUser(oidctest.User{Subject: "11", PreferredUsername: "bob"})
	if res, _ := ssoFlow(t, s, s.Client(), "/login/sso"); res.StatusCode != http.StatusSeeOther {
		t.Errorf("bob: %d", res.StatusCode)
	}
}

func TestOIDCAdminSub(t *testing.T) {
	p := oidctest.New(t)
	f := &mail.Fake{}
	s := ssoServer(t, p, "alice,bob", testutil.Env("OIDC_ADMIN_SUBS", "1"), testutil.WithMail(f))
	s.CreateUser(t, "first", auth.RoleAdmin)

	p.SetUser(oidctest.User{Subject: "1", PreferredUsername: "alice", Email: "alice@example.com", EmailVerified: true})
	ssoFlow(t, s, s.Client(), "/login/sso")
	alice, _ := userNamed(t, s, "alice")
	if alice.Role != auth.RoleAdmin {
		t.Fatalf("a listed sub: %s", alice.Role)
	}
	p.SetUser(oidctest.User{Subject: "2", PreferredUsername: "bob"})
	ssoFlow(t, s, s.Client(), "/login/sso")
	if bob, _ := userNamed(t, s, "bob"); bob.Role != auth.RoleReader {
		t.Errorf("another sub: %s", bob.Role)
	}

	// An admin demotes alice in the UI; her next sign-in promotes her again,
	// is audited and mailed.
	if err := s.App.Accounts().Store().SetRole(context.Background(), alice.ID, auth.RoleReader, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	roleMails := func() int {
		n := 0
		for _, m := range f.Sent() {
			if strings.Contains(m.Subject, "role") {
				n++
			}
		}
		return n
	}
	before := countAudit(t, s, "user.role_change")
	p.SetUser(oidctest.User{Subject: "1", PreferredUsername: "alice", Email: "alice@example.com", EmailVerified: true})
	ssoFlow(t, s, s.Client(), "/login/sso")
	if a, _ := userNamed(t, s, "alice"); a.Role != auth.RoleAdmin {
		t.Fatalf("not promoted again: %s", a.Role)
	}
	if got := countAudit(t, s, "user.role_change") - before; got != 1 {
		t.Errorf("promotion audited %d times", got)
	}
	if roleMails() != 1 {
		t.Errorf("%d role mails", roleMails())
	}

	// Demoted again, and her sub is no longer listed after a restart: she stays a reader.
	if err := s.App.Accounts().Store().SetRole(context.Background(), alice.ID, auth.RoleReader, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	dir := s.DataDir
	s.Close()
	s2 := ssoServer(t, p, "alice,bob", testutil.Env("DATA_DIR", dir), testutil.Env("OIDC_ADMIN_SUBS", "7"))
	ssoFlow(t, s2, s2.Client(), "/login/sso")
	if a, _ := userNamed(t, s2, "alice"); a.Role != auth.RoleReader {
		t.Errorf("promoted although the sub is not listed: %s", a.Role)
	}
}

func TestOIDCRemovedFromAllowlist(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice,carol")
	s.CreateUser(t, "first", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
	c := s.Client()
	ssoFlow(t, s, c, "/login/sso")
	if !signedIn(t, s, c) {
		t.Fatal("alice did not sign in")
	}
	dir := s.DataDir
	s.Close()

	// The operator removes alice from the list and restarts.
	s2 := ssoServer(t, p, "carol", testutil.Env("DATA_DIR", dir))
	if !signedIn(t, s2, c) {
		t.Fatal("the existing session should hold until alice tries to sign in again")
	}
	c2 := s2.Client()
	res, body := ssoFlow(t, s2, c2, "/login/sso")
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "isn&#39;t allowed") {
		t.Fatalf("refused sign-in: %d", res.StatusCode)
	}
	if signedIn(t, s2, c2) {
		t.Error("signed in")
	}
	if signedIn(t, s2, c) {
		t.Error("the session from before survived")
	}
	if countAudit(t, s2, "sso.revoked") != 1 {
		t.Error("revocation not audited")
	}
	if _, ok := userNamed(t, s2, "alice"); !ok {
		t.Error("the account itself must stay")
	}
}

func TestOIDCBeforeSetup(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice")
	p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
	c := s.Client()
	res, body := ssoFlow(t, s, c, "/login/sso")
	if res.StatusCode != http.StatusForbidden || !strings.Contains(body, "Finish setup first") {
		t.Fatalf("%d", res.StatusCode)
	}
	if userCount(t, s) != 0 || signedIn(t, s, c) {
		t.Error("SSO took the first account")
	}
}

func TestOIDCDisabledUser(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice")
	s.CreateUser(t, "first", auth.RoleAdmin)
	ssoFlow(t, s, s.Client(), "/login/sso") // provider's default user is "ann": refused
	p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
	ssoFlow(t, s, s.Client(), "/login/sso")
	alice, _ := userNamed(t, s, "alice")
	if err := s.App.Accounts().Store().Disable(context.Background(), alice.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	c := s.Client()
	if res, body := ssoFlow(t, s, c, "/login/sso"); res.StatusCode != http.StatusForbidden || !strings.Contains(body, "disabled") || signedIn(t, s, c) {
		t.Fatalf("disabled user: %d", res.StatusCode)
	}
}

// TestOIDCCallbackRejects: a stale or foreign callback is a friendly 400
// page and never a session or a 5xx.
func TestOIDCCallbackRejects(t *testing.T) {
	check := func(t *testing.T, s *testutil.Server, c *http.Client, res *testutil.Response, body string, users int) {
		t.Helper()
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d", res.StatusCode)
		}
		if !strings.Contains(body, msgDidntComplete) || !strings.Contains(body, "Sign in with Gitea") {
			t.Errorf("not the sign-in error page:\n%s", body)
		}
		if s.Cookie(c) != "" || signedIn(t, s, c) {
			t.Error("a session was started")
		}
		if userCount(t, s) != users {
			t.Error("an account was made")
		}
	}
	setup := func(t *testing.T, opts ...testutil.Option) (*testutil.Server, *oidctest.Provider) {
		p := oidctest.New(t)
		p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
		s := ssoServer(t, p, "alice", opts...)
		s.CreateUser(t, "first", auth.RoleAdmin)
		return s, p
	}

	t.Run("missing state cookie", func(t *testing.T) {
		s, _ := setup(t)
		cb := authorize(t, s, s.Client(), "/login/sso")
		other := s.Client() // another browser
		res, body := absGet(t, other, cb)
		check(t, s, other, res, body, 1)
	})
	t.Run("expired state", func(t *testing.T) {
		clk := testutil.NewClock()
		s, _ := setup(t, testutil.WithClock(clk.Now))
		c := s.Client()
		cb := authorize(t, s, c, "/login/sso")
		clk.Advance(11 * time.Minute)
		res, body := absGet(t, c, cb)
		check(t, s, c, res, body, 1)
	})
	t.Run("mismatched state", func(t *testing.T) {
		s, _ := setup(t)
		c := s.Client()
		cb := mustParse(t, authorize(t, s, c, "/login/sso"))
		q := cb.Query()
		q.Set("state", "forged")
		cb.RawQuery = q.Encode()
		res, body := absGet(t, c, cb.String())
		check(t, s, c, res, body, 1)
	})
	t.Run("state from another browser", func(t *testing.T) {
		s, _ := setup(t)
		a, b := s.Client(), s.Client()
		cbA := authorize(t, s, a, "/login/sso")
		authorize(t, s, b, "/login/sso") // b has its own, different state cookie
		res, body := absGet(t, b, cbA)
		check(t, s, b, res, body, 1)
	})
	t.Run("tampered cookie", func(t *testing.T) {
		s, _ := setup(t)
		c := s.Client()
		cb := authorize(t, s, c, "/login/sso")
		v := jarCookie(c, s, accounts.OIDCCookie)
		setJarCookie(c, s, accounts.OIDCCookie, "x"+v[1:])
		res, body := absGet(t, c, cb)
		check(t, s, c, res, body, 1)
	})
	t.Run("replayed code", func(t *testing.T) {
		s, _ := setup(t)
		c := s.Client()
		cb := authorize(t, s, c, "/login/sso")
		state := jarCookie(c, s, accounts.OIDCCookie)
		if res, _ := absGet(t, c, cb); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("first use: %d", res.StatusCode)
		}
		// The same code and a still-valid state cookie, in a fresh browser.
		other := s.Client()
		setJarCookie(other, s, accounts.OIDCCookie, state)
		res, body := absGet(t, other, cb)
		check(t, s, other, res, body, 2)
	})
	t.Run("nonce mismatch", func(t *testing.T) {
		s, p := setup(t)
		p.NonceOverride = "replayed-nonce"
		c := s.Client()
		res, body := ssoFlow(t, s, c, "/login/sso")
		check(t, s, c, res, body, 1)
	})
	t.Run("code from another flow", func(t *testing.T) {
		s, p := setup(t)
		c := s.Client()
		cb1 := mustParse(t, authorize(t, s, c, "/login/sso"))
		cb2 := mustParse(t, authorize(t, s, c, "/login/sso")) // replaces the state cookie
		q := cb2.Query()
		q.Set("code", cb1.Query().Get("code"))
		cb2.RawQuery = q.Encode()
		before := p.Tokens
		res, body := absGet(t, c, cb2.String())
		check(t, s, c, res, body, 1)
		if p.Tokens != before {
			t.Error("the exchange worked without the matching verifier")
		}
	})
	t.Run("provider error", func(t *testing.T) {
		s, _ := setup(t)
		c := s.Client()
		cb := mustParse(t, authorize(t, s, c, "/login/sso"))
		q := cb.Query()
		q.Del("code")
		q.Set("error", "access_denied")
		cb.RawQuery = q.Encode()
		res, body := absGet(t, c, cb.String())
		check(t, s, c, res, body, 1)
	})
}

func TestOIDCRefusalLogsNoSecrets(t *testing.T) {
	p := oidctest.New(t)
	logs := &testutil.LogBuffer{}
	s := ssoServer(t, p, "alice", testutil.LogTo(logs))
	s.CreateUser(t, "first", auth.RoleAdmin)
	c := s.Client()
	cb := mustParse(t, authorize(t, s, c, "/login/sso"))
	q := cb.Query()
	code, state := q.Get("code"), q.Get("state")
	q.Set("state", "forged")
	cb.RawQuery = q.Encode()
	absGet(t, c, cb.String())
	out := logs.String()
	if !strings.Contains(out, "oidc sign-in refused") {
		t.Errorf("refusal not logged:\n%s", out)
	}
	if strings.Contains(out, code) || strings.Contains(out, state) || strings.Contains(out, "forged") {
		t.Error("a code or state reached the log")
	}
}

func TestOIDCProviderDown(t *testing.T) {
	p := oidctest.New(t)
	s := testutil.NewServer(t, testutil.OIDCClient(p.Client()), testutil.Env("OIDC_ISSUER", "https://127.0.0.1:1"),
		testutil.Env("OIDC_CLIENT_ID", "x"), testutil.Env("OIDC_CLIENT_SECRET", "y"))
	c := s.Client()
	if res, body := s.Get(t, c, "/login/sso"); res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "not reachable") {
		t.Errorf("start with the provider down: %d", res.StatusCode)
	}
	if res, _ := s.Get(t, c, "/login"); res.StatusCode != http.StatusOK {
		t.Errorf("login page: %d", res.StatusCode)
	}
}

func TestOIDCDisabled(t *testing.T) {
	s := testutil.NewServer(t)
	c := s.Client()
	for _, path := range []string{"/login/sso", "/login/sso/callback?code=x&state=y"} {
		if res, _ := s.Get(t, c, path); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s without SSO: %d", path, res.StatusCode)
		}
	}
	if _, body := s.Get(t, c, "/login"); strings.Contains(body, "/login/sso") {
		t.Error("SSO button without SSO")
	}
}

// fakeInvites is a one-shot invite store: token "good" is valid once.
type fakeInvites struct {
	claim  accounts.InviteClaim
	used   bool
	usedBy string
}

func (f *fakeInvites) ClaimTx(_ context.Context, _ *sql.Tx, token string, _ time.Time) (*accounts.InviteClaim, error) {
	if token != "good" || f.used {
		return nil, accounts.ErrInviteInvalid
	}
	f.used = true
	c := f.claim
	return &c, nil
}

func (f *fakeInvites) UsedByTx(_ context.Context, _ *sql.Tx, _, uid string) error {
	f.usedBy = uid
	return nil
}

// startInvite begins the SSO flow of an invite as the invite page would.
func startInvite(t *testing.T, s *testutil.Server, c *http.Client, token string) *testutil.Response {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.App.Accounts().StartInviteSSO(w, r, token)
	}))
	t.Cleanup(ts.Close)
	res, _ := absGet(t, c, ts.URL)
	return res
}

// finishFlow goes to the provider at res's Location and on to the callback.
func finishFlow(t *testing.T, c *http.Client, res *testutil.Response) (*testutil.Response, string) {
	t.Helper()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("start: %d", res.StatusCode)
	}
	pr, _ := absGet(t, c, res.Header.Get("Location"))
	if pr.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", pr.StatusCode)
	}
	return absGet(t, c, pr.Header.Get("Location"))
}

func TestOIDCInviteOff(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "")
	s.CreateUser(t, "first", auth.RoleAdmin)
	s.App.Accounts().SetInvites(nil) // nil restores the default: nothing is a valid invite
	if res := startInvite(t, s, s.Client(), "good"); res.StatusCode != http.StatusNotFound {
		t.Errorf("invite start after SetInvites(nil): %d", res.StatusCode)
	}
}

func TestOIDCInvite(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "") // nobody is allowlisted: only the invite lets dana in
	s.CreateUser(t, "first", auth.RoleAdmin)
	inv := &fakeInvites{claim: accounts.InviteClaim{ID: "inv1", Kind: "link", Role: auth.RoleReader, Next: "/welcome"}}
	s.App.Accounts().SetInvites(inv)

	p.SetUser(oidctest.User{Subject: "20", PreferredUsername: "dana", Email: "dana@example.com", EmailVerified: true})
	c := s.Client()
	res, _ := finishFlow(t, c, startInvite(t, s, c, "good"))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/welcome" || !signedIn(t, s, c) {
		t.Fatalf("callback: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	dana, ok := userNamed(t, s, "dana")
	if !ok || dana.Role != auth.RoleReader || inv.usedBy != dana.ID || !inv.used {
		t.Fatalf("invited user %+v, invite %+v", dana, inv)
	}
	if countAudit(t, s, "invite.redeem") != 1 || countAudit(t, s, "user.register") != 1 {
		t.Error("redemption not audited")
	}

	// The invite is spent: another person gets the "no longer valid" page, no account.
	p.SetUser(oidctest.User{Subject: "21", PreferredUsername: "eve"})
	c2 := s.Client()
	res, body := finishFlow(t, c2, startInvite(t, s, c2, "good"))
	if res.StatusCode != http.StatusGone || !strings.Contains(body, "no longer valid") {
		t.Fatalf("spent invite: %d", res.StatusCode)
	}
	if _, ok := userNamed(t, s, "eve"); ok || signedIn(t, s, c2) {
		t.Error("an account came from a spent invite")
	}

	// Dana came by invite and is not allowlisted: she still signs in later.
	p.SetUser(oidctest.User{Subject: "20", PreferredUsername: "dana"})
	c3 := s.Client()
	if res, _ := ssoFlow(t, s, c3, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c3) {
		t.Fatalf("invited user signing in again: %d", res.StatusCode)
	}
	// Disabling the account is how access ends.
	if err := s.App.Accounts().Store().Disable(context.Background(), dana.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	c4 := s.Client()
	if res, _ := ssoFlow(t, s, c4, "/login/sso"); res.StatusCode != http.StatusForbidden || signedIn(t, s, c4) {
		t.Fatalf("disabled invited user signing in: %d", res.StatusCode)
	}
}

func TestOIDCNicknameIsNotAName(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice")
	s.CreateUser(t, "first", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "5", Nickname: "alice"}) // free text: never an identity
	c := s.Client()
	res, body := ssoFlow(t, s, c, "/login/sso")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, msgDidntComplete) {
		t.Fatalf("%d", res.StatusCode)
	}
	if _, ok := userNamed(t, s, "alice"); ok || userCount(t, s) != 1 || signedIn(t, s, c) {
		t.Error("an account or session came from a nickname")
	}
}

func TestOIDCSubEntry(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "sub:42,sub:")
	s.CreateUser(t, "first", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "42", PreferredUsername: "whoever"})
	c := s.Client()
	if res, _ := ssoFlow(t, s, c, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c) {
		t.Fatalf("sub 42: %d", res.StatusCode)
	}
	// Renamed at the provider: still the same subject, still in.
	p.SetUser(oidctest.User{Subject: "42", PreferredUsername: "renamed"})
	c2 := s.Client()
	if res, _ := ssoFlow(t, s, c2, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c2) {
		t.Fatalf("sub 42 renamed: %d", res.StatusCode)
	}
	for _, sub := range []string{"43", "4"} { // another sub, and a prefix of the listed one
		p.SetUser(oidctest.User{Subject: sub, PreferredUsername: "whoever"})
		if res, _ := ssoFlow(t, s, s.Client(), "/login/sso"); res.StatusCode != http.StatusForbidden {
			t.Errorf("sub %s: %d", sub, res.StatusCode)
		}
	}
	if userCount(t, s) != 2 {
		t.Errorf("%d users", userCount(t, s))
	}
}

// A plain entry trusts a name the provider's users choose, so the first
// subject to use it keeps it.
func TestOIDCNameBoundToSubject(t *testing.T) {
	p := oidctest.New(t)
	logs := &testutil.LogBuffer{}
	s := ssoServer(t, p, "alice", testutil.LogTo(logs))
	s.CreateUser(t, "first", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "1", PreferredUsername: "alice"})
	if res, _ := ssoFlow(t, s, s.Client(), "/login/sso"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("sub 1: %d", res.StatusCode)
	}
	p.SetUser(oidctest.User{Subject: "2", PreferredUsername: "alice"})
	c := s.Client()
	res, body := ssoFlow(t, s, c, "/login/sso")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, msgDidntComplete) {
		t.Fatalf("sub 2: %d", res.StatusCode)
	}
	if _, ok := userNamed(t, s, "alice-2"); ok || userCount(t, s) != 2 || signedIn(t, s, c) {
		t.Error("a second account or a session came from a bound name")
	}
	if countAudit(t, s, "sso.refused") != 1 {
		t.Error("refusal not audited")
	}
	if !strings.Contains(logs.String(), "allowlisted name already bound to another subject") {
		t.Error("refusal not logged")
	}
	// Sub 1 still signs in.
	p.SetUser(oidctest.User{Subject: "1", PreferredUsername: "alice"})
	if res, _ := ssoFlow(t, s, s.Client(), "/login/sso"); res.StatusCode != http.StatusSeeOther {
		t.Errorf("sub 1 again: %d", res.StatusCode)
	}
}

func TestOIDCNeverMergesLocalAccounts(t *testing.T) {
	t.Run("same username", func(t *testing.T) {
		for _, local := range []string{"ann", "Ann"} { // the case alone doesn't make it free
			t.Run(local, func(t *testing.T) {
				p := oidctest.New(t)
				s := ssoServer(t, p, "ann")
				createUser(t, s, local, "", auth.RoleReader)
				p.SetUser(oidctest.User{Subject: "9", PreferredUsername: "ann"})
				c := s.Client()
				ssoFlow(t, s, c, "/login/sso")
				if u, ok := userNamed(t, s, "ann-2"); !ok || !signedIn(t, s, c) {
					t.Fatalf("not signed in as ann-2: %+v", u)
				}
				lu, _ := userNamed(t, s, local)
				if ids, _ := s.App.Accounts().Store().Identities(context.Background(), lu.ID); len(ids) != 0 {
					t.Error("local account got an identity")
				}
			})
		}
	})
	t.Run("same verified email", func(t *testing.T) {
		p := oidctest.New(t)
		s := ssoServer(t, p, "remote")
		createUser(t, s, "local", "shared@example.com", auth.RoleReader)
		p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "remote", Email: "shared@example.com", EmailVerified: true})
		c := s.Client()
		ssoFlow(t, s, c, "/login/sso")
		u, ok := userNamed(t, s, "remote")
		if !ok || !signedIn(t, s, c) {
			t.Fatal("not signed in as remote")
		}
		if u.Email != "" {
			t.Errorf("new account took an address in use: %q", u.Email)
		}
		lu, _ := userNamed(t, s, "local")
		if ids, _ := s.App.Accounts().Store().Identities(context.Background(), lu.ID); len(ids) != 0 {
			t.Error("linked by email")
		}
	})
}

func TestOIDCBadIDToken(t *testing.T) {
	for _, fault := range []string{"iss", "aud", "expired", "sig"} {
		t.Run(fault, func(t *testing.T) {
			p := oidctest.New(t)
			s := ssoServer(t, p, "alice")
			s.CreateUser(t, "first", auth.RoleAdmin)
			p.SetUser(oidctest.User{Subject: "10", PreferredUsername: "alice"})
			p.Fault = fault
			c := s.Client()
			res, body := ssoFlow(t, s, c, "/login/sso")
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, msgDidntComplete) {
				t.Fatalf("%d", res.StatusCode)
			}
			if s.Cookie(c) != "" || userCount(t, s) != 1 {
				t.Error("a session or an account came from a bad token")
			}
		})
	}
}

// signInAs signs a new browser in through SSO as (sub, name).
func signInAs(t *testing.T, s *testutil.Server, p *oidctest.Provider, sub, name string) (*http.Client, *testutil.Response) {
	t.Helper()
	p.SetUser(oidctest.User{Subject: sub, PreferredUsername: name})
	c := s.Client()
	res, _ := ssoFlow(t, s, c, "/login/sso")
	return c, res
}

func requireBound(t *testing.T, s *testutil.Server, c *http.Client, res *testutil.Response) {
	t.Helper()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", res.StatusCode)
	}
	if signedIn(t, s, c) {
		t.Error("signed in")
	}
}

func TestOIDCBindingLinkedRename(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice,bob")
	s.CreateUser(t, "first", auth.RoleAdmin)
	signInAs(t, s, p, "1", "alice")
	c3, res := signInAs(t, s, p, "3", "bob")
	if res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c3) {
		t.Fatalf("sub 3 as bob: %d", res.StatusCode)
	}
	// Sub 3 renames to alice, which sub 1 holds: refused, and what it held ends.
	c3b, res := signInAs(t, s, p, "3", "alice")
	requireBound(t, s, c3b, res)
	if signedIn(t, s, c3) {
		t.Error("the session from before the rename survived")
	}
	if countAudit(t, s, "sso.refused") != 1 {
		t.Error("refusal not audited")
	}
}

func TestOIDCBindingOutlivesRemoval(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "alice")
	s.CreateUser(t, "first", auth.RoleAdmin)
	signInAs(t, s, p, "1", "alice")
	u, _ := userNamed(t, s, "alice")
	if err := s.App.Accounts().Store().Remove(context.Background(), u.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	c, res := signInAs(t, s, p, "2", "alice")
	requireBound(t, s, c, res)
	if userCount(t, s) != 1 {
		t.Error("an account was made under a freed name")
	}
}

func TestOIDCBindingIgnoresCase(t *testing.T) {
	for _, tc := range []struct {
		name, allowed string
		status        int
	}{
		{"not listed in that case", "alice", http.StatusForbidden},
		{"listed in that case too", "alice,ALICE", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := oidctest.New(t)
			s := ssoServer(t, p, tc.allowed)
			s.CreateUser(t, "first", auth.RoleAdmin)
			signInAs(t, s, p, "1", "alice")
			c, res := signInAs(t, s, p, "2", "ALICE")
			if res.StatusCode != tc.status || signedIn(t, s, c) || userCount(t, s) != 2 {
				t.Fatalf("status %d, users %d", res.StatusCode, userCount(t, s))
			}
		})
	}
}

// Sign-ins of the same new subject that race: one makes the account, the
// rest get a friendly answer, never a 5xx or a second account.
func TestOIDCRacingFirstSignIn(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p, "sub:7")
	s.CreateUser(t, "first", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "7", PreferredUsername: "racer"})
	const n = 6
	var cbs [n]string
	var cs [n]*http.Client
	for i := range cbs {
		cs[i] = s.Client()
		cbs[i] = authorize(t, s, cs[i], "/login/sso")
	}
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range cbs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, _ := http.NewRequestWithContext(context.Background(), "GET", cbs[i], nil)
			res, err := cs[i].Do(req)
			if err != nil {
				return
			}
			_ = res.Body.Close()
			codes[i] = res.StatusCode
		}()
	}
	close(start)
	wg.Wait()
	made := 0
	for _, c := range codes {
		switch c {
		case http.StatusSeeOther:
			made++
		case http.StatusConflict:
		default:
			t.Errorf("status %d among %v", c, codes)
		}
	}
	if made == 0 || userCount(t, s) != 2 {
		t.Errorf("statuses %v, %d users", codes, userCount(t, s))
	}
}
