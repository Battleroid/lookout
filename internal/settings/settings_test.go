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
		"data-session-row", "data-settings-email", "data-settings-password", `js/mfa.js?v=`, `js/settings.js?v=`, `id="mfa-proof"`} {
		if !strings.Contains(page, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	if strings.Contains(page, "webauthn.js") {
		t.Error("webauthn.js must load only through mfa.js")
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
