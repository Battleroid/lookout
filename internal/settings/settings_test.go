package settings_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestSettingsPageRenders(t *testing.T) {
	s := testutil.NewServer(t)
	u, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: "ann", Email: "ann@example.com", Password: "correct horse battery", Role: auth.RoleReader}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	db := s.App.DB()
	for _, q := range []string{
		`INSERT INTO webauthn_credentials (user_id, credential_id, public_key, name, created_at) VALUES ('` + u.ID + `', randomblob(32), x'00', 'Laptop <b>key</b>', 1)`,
		`INSERT INTO user_totp (user_id, secret, created_at) VALUES ('` + u.ID + `', x'00', 1)`,
		`INSERT INTO user_identities (user_id, provider, subject, username, created_at) VALUES ('` + u.ID + `', 'https://sso.example.com', 's1', 'ann-sso', 1)`,
	} {
		if _, err := db.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	c := s.SignIn(t, u.ID)
	s.SignIn(t, u.ID) // a second session in the list
	res, page := s.Get(t, c, "/settings")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{`id="account"`, `id="2fa"`, `id="sso"`, `id="sessions"`, "data-mfa", "data-mfa-passkey-row", "ann-sso",
		"data-session-row", "data-settings-email", "data-settings-password", `js/settings.js?v=`, `id="proof-dialog"`, "data-proof-passkey"} {
		if !strings.Contains(page, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	if strings.Contains(page, "webauthn.js") || strings.Contains(page, "js/mfa.js") || strings.Count(page, `type="module" src="/static/js/`) != 2 {
		// app.js and settings.js: one entry module for the page; mfa.js and webauthn.js come through its imports
		t.Error("the settings page must load only settings.js (besides app.js)")
	}
	if strings.Contains(page, "<b>key</b>") {
		t.Error("a passkey name was rendered as markup")
	}
}

func TestSettingsSSOOnlyUser(t *testing.T) {
	s := testutil.NewServer(t)
	u := s.CreateUser(t, "sam", auth.RoleReader)
	c := s.SignIn(t, u.ID)
	res, page := s.Get(t, c, "/settings")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if strings.Contains(page, "data-settings-password") || !strings.Contains(page, "data-no-password") {
		t.Error("the password form must be hidden for a user without a password")
	}
}

// A session held for two-factor setup sees only that section and sign-out.
func TestSettingsMFAGate(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("REQUIRE_MFA", "all"))
	u, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: "ann", Password: "correct horse battery", Role: auth.RoleReader}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	_, page := s.Get(t, s.SignIn(t, u.ID), "/settings")
	for _, want := range []string{"data-mfa-gate", `id="2fa"`, "data-signout"} {
		if !strings.Contains(page, want) {
			t.Errorf("gated settings lacks %q", want)
		}
	}
	for _, no := range []string{`id="account"`, `id="sessions"`} {
		if strings.Contains(page, no) {
			t.Errorf("gated settings shows %q", no)
		}
	}
	// One notice, and no nav grid: with no nav its content would land in the
	// grid's narrow first column.
	if n := strings.Count(page, "data-mfa-gate") + strings.Count(page, "data-mfa-required"); n != 1 {
		t.Errorf("%d set-up notices in the gated view, want 1", n)
	}
	if strings.Contains(page, `class="pb-settings"`) {
		t.Error("the gated view is wrapped in the .pb-settings grid")
	}
}
