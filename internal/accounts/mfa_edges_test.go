package accounts_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

func challengeCount(t *testing.T, s *testutil.Server, kind string) int {
	t.Helper()
	var n int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges WHERE kind = ?`, kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// After five wrong confirms the setup is over: a correct code sent with the
// same cookie is refused, though the row is still there (the limit is in the
// queries, not only in a delete).
func TestTOTPConfirmAttemptLimit(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	st, body := e.json(b, "POST", "/api/me/mfa/totp", map[string]string{"current": pw})
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, body)
	}
	secret := secretFrom(t, body)
	for i := range 5 {
		if st, _ := e.json(b, "POST", "/api/me/mfa/totp/confirm", map[string]string{"code": "000000"}); st != http.StatusUnprocessableEntity {
			t.Fatalf("wrong confirm %d: %d", i+1, st)
		}
	}
	// The cookie is still in the jar: a correct code must not enrol.
	if st, _ := e.json(b, "POST", "/api/me/mfa/totp/confirm", map[string]string{"code": e.code(secret)}); st != http.StatusConflict {
		t.Fatalf("correct code after 5 wrong: %d", st)
	}
	if factorsOf(t, e.s, u.ID).TOTP {
		t.Fatal("enrolled after the attempt limit")
	}
}

// Five failed passkey assertions end the second step; a valid one with the
// same cookie afterwards signs nobody in.
func TestPasskeySecondStepAttemptLimit(t *testing.T) {
	e := newEnv(t)
	createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	a := e.authenticator()
	e.mustAddPasskey(b, a, map[string]string{"current": pw})

	c := e.s.Client()
	e.passwordStep(c, "ann")
	_, opts := e.ceremony(c, "/login/2fa/passkey/begin", nil)
	valid, err := a.Get(opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if st, _ := e.finish(c, "/login/2fa/passkey/finish", []byte(`{}`)); st != http.StatusUnprocessableEntity {
			t.Fatalf("failed assertion %d: %d", i+1, st)
		}
	}
	if st, out := e.finish(c, "/login/2fa/passkey/finish", valid); st != http.StatusUnauthorized || out["redirect"] != "/login" || e.in(c) {
		t.Fatalf("valid assertion after 5 failures: %d %v", st, out)
	}
	if countAudit(t, e.s, "auth.login_failed") != 5 {
		t.Errorf("failed passkey steps audited %d times, want 5", countAudit(t, e.s, "auth.login_failed"))
	}
}

// A recovery code is not spent by a sign-in that can't finish.
func TestRecoveryCodeNotSpentForDisabledUser(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	_, codes := e.setupTOTP(e.signIn("ann"), nil)
	c := e.s.Client()
	e.passwordStep(c, "ann")
	if _, err := e.s.App.DB().W.Exec(`UPDATE users SET status = 'disabled' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if res, _ := e.secondStep(c, "recovery", codes[0]); res.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled: %d", res.StatusCode)
	}
	if f := factorsOf(t, e.s, u.ID); f.RecoveryLeft != 10 {
		t.Fatalf("%d codes left, want 10", f.RecoveryLeft)
	}
	if e.s.Cookie(c) != "" {
		t.Fatal("a session was made")
	}
}

// Changing the password ends a second step in progress.
func TestPasswordResetDropsChallenges(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	secret, _ := e.setupTOTP(e.signIn("ann"), nil)
	c := e.s.Client()
	e.passwordStep(c, "ann")
	if err := e.s.App.Accounts().Store().ResetPassword(context.Background(), u.ID, "another long password", false, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	if n := challengeCount(t, e.s, "mfa_login"); n != 0 {
		t.Fatalf("%d challenges after a password reset", n)
	}
	if res, _ := e.secondStep(c, "totp", e.code(secret)); res.Header.Get("Location") != "/login" || e.in(c) {
		t.Fatalf("second step after the reset: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// With any factor, a recent sign-in never stands in for a proof.
func TestConfirmOwnerNeedsFactorWhenOneExists(t *testing.T) {
	e := newEnv(t)
	u := createUser(t, e.s, "ann", "", auth.RoleReader)
	b := e.signIn("ann")
	secret, _ := e.setupTOTP(b, nil)
	if _, err := e.s.App.DB().W.Exec(`UPDATE users SET password_hash = NULL WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	call := func(pr accounts.Proof) error {
		req := e.s.Request(t, "GET", "/", nil)
		p := authenticate(t, e.s, e.s.Cookie(b))
		return e.s.App.Accounts().ConfirmOwner(httptest.NewRecorder(), req.WithContext(auth.WithPrincipal(req.Context(), p)), pr)
	}
	err := call(accounts.Proof{})
	var re *accounts.ReauthError
	if err == nil || !strings.Contains(err.Error(), "authenticator") {
		t.Fatalf("fresh sign-in, no proof: %v", err)
	}
	_ = re
	if err := call(accounts.Proof{Code: e.wrongCode(secret)}); err == nil {
		t.Fatal("a wrong code was accepted")
	}
	if err := call(accounts.Proof{Code: e.code(secret)}); err != nil {
		t.Fatalf("a right code: %v", err)
	}
}
