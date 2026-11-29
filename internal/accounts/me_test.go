package accounts_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

// A passkey stands in for the code of the proof an email change asks for, and
// the old address is told, with the new one masked.
func TestEmailChangePasskeyProof(t *testing.T) {
	f := &mail.Fake{}
	e := newEnv(t, testutil.WithMail(f))
	ann := createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	c := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(c, a, map[string]string{"current": pw})
	f.FailWith(nil)
	before := len(f.Sent())

	body := func(extra map[string]string) map[string]string {
		m := map[string]string{"email": "nick@example.net"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	if st, _ := e.json(c, "POST", "/api/me/email", body(map[string]string{"current": pw})); st != http.StatusUnprocessableEntity {
		t.Errorf("password alone, with a passkey on the account: %d", st)
	}
	if st, out := e.json(c, "POST", "/api/me/email", body(map[string]string{"current": pw, "passkey": e.proof(c, a)})); st != http.StatusNoContent {
		t.Fatalf("with a passkey proof: %d %s", st, out)
	}
	var email string
	_ = e.s.App.DB().R.QueryRow(`SELECT email FROM users WHERE id = ?`, ann.ID).Scan(&email)
	if email != "nick@example.net" {
		t.Errorf("email %q", email)
	}
	var notice *mail.Message
	for _, m := range f.Sent()[before:] {
		if strings.Contains(m.Subject, "email") {
			m := m
			notice = &m
		}
	}
	if notice == nil || notice.To[0] != "ann@example.com" {
		t.Fatalf("no notice to the old address: %+v", f.Sent()[before:])
	}
	if !strings.Contains(notice.Text, "n***@example.net") || strings.Contains(notice.Text, "nick@") {
		t.Errorf("the new address must be masked:\n%s", notice.Text)
	}
	if !strings.Contains(notice.Text, "127.0.0.1") {
		t.Errorf("notice lacks the address:\n%s", notice.Text)
	}
}

func TestRevokeOthersRejectsBadID(t *testing.T) {
	e := newEnv(t)
	ann := createUser(t, e.s, "ann", "", auth.RoleReader)
	e.signIn("ann")
	e.signIn("ann")
	if _, err := e.s.App.Accounts().Sessions().RevokeOthers(context.Background(), ann.ID, "not-hex"); err == nil {
		t.Error("a malformed keep id was accepted")
	}
	if n := sessionCount(t, e.s, ann.ID); n != 2 {
		t.Errorf("%d sessions left, want 2", n)
	}
}
