package accounts_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/auth/oidctest"
	"github.com/Battleroid/lookout/internal/testutil"
)

// linkURL asks to link from c and returns the provider URL.
func linkURL(t *testing.T, e *env, c *http.Client, body any) (int, string) {
	t.Helper()
	code, out := e.json(c, "POST", "/api/me/sso/link", body)
	if code != http.StatusOK {
		return code, out
	}
	var v struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.URL == "" {
		t.Fatalf("link answer %q", out)
	}
	return code, v.URL
}

func linkEnv(t *testing.T, allowed string) (*env, *oidctest.Provider) {
	t.Helper()
	p := oidctest.New(t)
	// No BaseURL: the callback must reach the test listener.
	s := testutil.NewServer(t, testutil.OIDCClient(p.Client()), testutil.Env("OIDC_ISSUER", p.URL),
		testutil.Env("OIDC_CLIENT_ID", p.ClientID), testutil.Env("OIDC_CLIENT_SECRET", p.ClientSecret),
		testutil.Env("OIDC_ALLOWED_USERS", allowed))
	return &env{t: t, s: s}, p
}

func TestSSOLinkAndUnlink(t *testing.T) {
	e, p := linkEnv(t, "patg")
	createUser(t, e.s, "pat", "", auth.RoleAdmin)
	c := e.signIn("pat")
	p.SetUser(oidctest.User{Subject: "55", PreferredUsername: "patg"})

	// Reauthentication is required.
	if code, _ := linkURL(t, e, c, map[string]string{}); code != http.StatusUnprocessableEntity {
		t.Errorf("link without the password: %d", code)
	}
	if code, _ := linkURL(t, e, c, map[string]string{"current": "wrong password!"}); code != http.StatusUnprocessableEntity {
		t.Errorf("link with a wrong password: %d", code)
	}
	code, authz := linkURL(t, e, c, map[string]string{"current": pw})
	if code != http.StatusOK {
		t.Fatalf("link: %d", code)
	}
	pr, _ := absGet(t, c, authz)
	res, _ := absGet(t, c, pr.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("link callback: %d", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/settings#sso" {
		t.Errorf("link callback went to %q, want /settings#sso", loc)
	}
	if countAudit(t, e.s, "sso.link") != 1 {
		t.Error("link not audited")
	}
	if code, _ := linkURL(t, e, c, map[string]string{"current": pw}); code != http.StatusConflict {
		t.Errorf("second link: %d", code)
	}

	// The linked identity signs in with SSO.
	c2 := e.s.Client()
	if res, _ := ssoFlow(t, e.s, c2, "/login/sso"); res.StatusCode != http.StatusSeeOther || !signedIn(t, e.s, c2) {
		t.Fatalf("sso sign-in: %d", res.StatusCode)
	}

	// Unlink: reauth first, then 204, then 404.
	if code, _ := e.json(c, "POST", "/api/me/sso/unlink", map[string]string{}); code != http.StatusUnprocessableEntity {
		t.Errorf("unlink without the password: %d", code)
	}
	if code, out := e.json(c, "POST", "/api/me/sso/unlink", map[string]string{"current": pw}); code != http.StatusNoContent {
		t.Fatalf("unlink: %d %s", code, out)
	}
	if code, _ := e.json(c, "POST", "/api/me/sso/unlink", map[string]string{"current": pw}); code != http.StatusNotFound {
		t.Errorf("unlink again: %d", code)
	}
}

func TestSSOUnlinkLastWayIn(t *testing.T) {
	e, p := linkEnv(t, "solo")
	createUser(t, e.s, "first", "", auth.RoleAdmin)
	p.SetUser(oidctest.User{Subject: "60", PreferredUsername: "solo"})
	c := e.s.Client()
	ssoFlow(t, e.s, c, "/login/sso") // no password: a fresh sign-in is the proof
	code, out := e.json(c, "POST", "/api/me/sso/unlink", map[string]string{})
	if code != http.StatusConflict || !strings.Contains(out, "only way") {
		t.Fatalf("unlinking the last way in: %d %s", code, out)
	}
}

func TestSSOLinkRefusals(t *testing.T) {
	e, p := linkEnv(t, "patg")
	createUser(t, e.s, "pat", "", auth.RoleReader)
	createUser(t, e.s, "sam", "", auth.RoleReader)

	t.Run("not allowlisted", func(t *testing.T) {
		c := e.signIn("pat")
		p.SetUser(oidctest.User{Subject: "70", PreferredUsername: "outsider"})
		_, authz := linkURL(t, e, c, map[string]string{"current": pw})
		pr, _ := absGet(t, c, authz)
		if res, _ := absGet(t, c, pr.Header.Get("Location")); res.StatusCode != http.StatusForbidden {
			t.Errorf("%d", res.StatusCode)
		}
		if countAudit(t, e.s, "sso.link") != 0 {
			t.Error("linked")
		}
	})
	t.Run("another session", func(t *testing.T) {
		c, other := e.signIn("pat"), e.signIn("pat")
		p.SetUser(oidctest.User{Subject: "71", PreferredUsername: "patg"})
		_, authz := linkURL(t, e, c, map[string]string{"current": pw})
		pr, _ := absGet(t, c, authz)
		// The callback lands in a different session of the same user.
		setJarCookie(other, e.s, accounts.OIDCCookie, jarCookie(c, e.s, accounts.OIDCCookie))
		if res, _ := absGet(t, other, pr.Header.Get("Location")); res.StatusCode != http.StatusForbidden {
			t.Errorf("%d", res.StatusCode)
		}
		if countAudit(t, e.s, "sso.link") != 0 {
			t.Error("linked")
		}
	})
	t.Run("identity of another user", func(t *testing.T) {
		p.SetUser(oidctest.User{Subject: "72", PreferredUsername: "patg"})
		c := e.signIn("pat")
		_, authz := linkURL(t, e, c, map[string]string{"current": pw})
		pr, _ := absGet(t, c, authz)
		if res, _ := absGet(t, c, pr.Header.Get("Location")); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("pat links: %d", res.StatusCode)
		}
		d := e.signIn("sam")
		_, authz = linkURL(t, e, d, map[string]string{"current": pw})
		pr, _ = absGet(t, d, authz)
		if res, _ := absGet(t, d, pr.Header.Get("Location")); res.StatusCode != http.StatusConflict {
			t.Errorf("sam links pat's identity: %d", res.StatusCode)
		}
	})
}

func TestSSORoutesNeedSession(t *testing.T) {
	e, _ := linkEnv(t, "x")
	for _, path := range []string{"/api/me/sso/link", "/api/me/sso/unlink"} {
		if code, _ := e.json(e.s.Client(), "POST", path, map[string]string{}); code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: %d", path, code)
		}
	}
}

// Without SSO there is nothing to link.
func TestSSOLinkWithoutOIDC(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "ann@example.com", auth.RoleAdmin)
	c := e.signIn("ann")
	if code, _ := e.json(c, "POST", "/api/me/sso/link", map[string]string{"current": pw}); code != http.StatusNotFound {
		t.Errorf("link without OIDC: %d", code)
	}
}

func TestSSOLinkRefusesBoundName(t *testing.T) {
	e, p := linkEnv(t, "alice")
	createUser(t, e.s, "pat", "", auth.RoleReader)
	signInAs(t, e.s, p, "1", "alice") // sub 1 binds alice
	c := e.signIn("pat")
	p.SetUser(oidctest.User{Subject: "2", PreferredUsername: "alice"})
	_, authz := linkURL(t, e, c, map[string]string{"current": pw})
	pr, _ := absGet(t, c, authz)
	if res, _ := absGet(t, c, pr.Header.Get("Location")); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("link of a bound name: %d", res.StatusCode)
	}
	pat, _ := userNamed(t, e.s, "pat")
	if ids, _ := e.s.App.Accounts().Store().Identities(context.Background(), pat.ID); len(ids) != 0 {
		t.Error("an identity was linked")
	}
	if countAudit(t, e.s, "sso.refused") != 1 {
		t.Error("refusal not audited")
	}
}

// A passkey is only a second factor for a password sign-in, so it is no way
// in: an account with only an identity may not drop it, passkey or not.
func TestSSOUnlinkIgnoresPasskeys(t *testing.T) {
	e, p := linkEnv(t, "solo")
	createUser(t, e.s, "first", "", auth.RoleAdmin)
	signInAs(t, e.s, p, "60", "solo")
	u, _ := userNamed(t, e.s, "solo")
	acc := e.s.App.Accounts()
	if err := acc.UnlinkForTest(context.Background(), u.ID, p.URL); !errors.Is(err, accounts.ErrLastSignIn) {
		t.Fatalf("without a passkey: %v", err)
	}
	if _, err := e.s.App.DB().W.Exec(`INSERT INTO webauthn_credentials (user_id, credential_id, public_key, created_at) VALUES (?, randomblob(32), x'00', 1)`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := acc.UnlinkForTest(context.Background(), u.ID, p.URL); !errors.Is(err, accounts.ErrLastSignIn) {
		t.Fatalf("with a passkey: %v", err)
	}
}
