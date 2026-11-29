package accounts_test

import (
	"errors"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestLastAdminGuard(t *testing.T) {
	s := testutil.NewServer(t)
	st := s.App.Accounts().Store()
	ctx := t.Context()
	a := s.CreateUser(t, "root", auth.RoleAdmin)

	for name, fn := range map[string]func() error{
		"demote":  func() error { return st.SetRole(ctx, a.ID, auth.RoleReader, accountsActor()) },
		"disable": func() error { return st.Disable(ctx, a.ID, accountsActor()) },
		"remove":  func() error { return st.Remove(ctx, a.ID, accountsActor()) },
	} {
		if err := fn(); !errors.Is(err, accounts.ErrLastAdmin) {
			t.Errorf("%s the only admin: %v", name, err)
		}
	}
	// A disabled admin is not an active one.
	b := s.CreateUser(t, "second", auth.RoleAdmin)
	if err := st.Disable(ctx, b.ID, accountsActor()); err != nil {
		t.Fatalf("disable second admin: %v", err)
	}
	if err := st.SetRole(ctx, a.ID, auth.RoleReader, accountsActor()); !errors.Is(err, accounts.ErrLastAdmin) {
		t.Errorf("demote with only a disabled admin besides: %v", err)
	}
	// With two active admins each change goes through.
	c := s.CreateUser(t, "third", auth.RoleAdmin)
	if err := st.SetRole(ctx, a.ID, auth.RoleReader, accountsActor()); err != nil {
		t.Fatalf("demote with another admin: %v", err)
	}
	if err := st.Remove(ctx, a.ID, accountsActor()); err != nil {
		t.Fatalf("remove a reader: %v", err)
	}
	// Removing an admin succeeds while another active admin exists.
	d := s.CreateUser(t, "fourth", auth.RoleAdmin)
	if err := st.Remove(ctx, d.ID, accountsActor()); err != nil {
		t.Fatalf("remove an admin with another active admin: %v", err)
	}
	if err := st.Disable(ctx, c.ID, accountsActor()); !errors.Is(err, accounts.ErrLastAdmin) {
		t.Errorf("disable the remaining admin: %v", err)
	}
	if err := st.SetRole(ctx, "nosuchuser", auth.RoleAdmin, accountsActor()); !errors.Is(err, accounts.ErrNotFound) {
		t.Errorf("unknown user: %v", err)
	}
	if err := st.SetRole(ctx, c.ID, "owner", accountsActor()); !errors.Is(err, accounts.ErrBadRole) {
		t.Errorf("bad role: %v", err)
	}
}

// A user who is removed, disabled or demoted loses the session at once: the
// very next Authenticate sees it, with no cache in between.
func TestRemovedUserSessionDies(t *testing.T) {
	s := testutil.NewServer(t)
	st := s.App.Accounts().Store()
	ctx := t.Context()
	s.CreateUser(t, "root", auth.RoleAdmin)

	for name, change := range map[string]func(id string) error{
		"remove":  func(id string) error { return st.Remove(ctx, id, accountsActor()) },
		"disable": func(id string) error { return st.Disable(ctx, id, accountsActor()) },
	} {
		u := s.CreateUser(t, "user-"+name, auth.RoleReader)
		c := s.SignIn(t, u.ID)
		raw := s.Cookie(c)
		if authenticate(t, s, raw) == nil || !signedIn(t, s, c) {
			t.Fatalf("%s: session not valid before the change", name)
		}
		if err := change(u.ID); err != nil {
			t.Fatal(err)
		}
		if authenticate(t, s, raw) != nil {
			t.Errorf("%s: Authenticate still returns a principal", name)
		}
		var n int
		if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM sessions WHERE user_id = ?`, u.ID).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d session rows left (%v)", name, n, err)
		}
		if signedIn(t, s, c) {
			t.Errorf("%s: the next request is still signed in", name)
		}
	}
	// A demoted admin's sessions end too.
	adm := s.CreateUser(t, "admin2", auth.RoleAdmin)
	raw := s.Cookie(s.SignIn(t, adm.ID))
	if err := st.SetRole(ctx, adm.ID, auth.RoleReader, accountsActor()); err != nil {
		t.Fatal(err)
	}
	if authenticate(t, s, raw) != nil {
		t.Error("a demoted user's session survived")
	}
}

func TestResetPasswordAndMFARevokeSessions(t *testing.T) {
	s := testutil.NewServer(t)
	st := s.App.Accounts().Store()
	u := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)

	raw := s.Cookie(s.SignIn(t, u.ID))
	if err := st.ResetPassword(t.Context(), u.ID, "a brand new password", true, accounts.CLIActor()); err != nil {
		t.Fatal(err)
	}
	if authenticate(t, s, raw) != nil {
		t.Error("session survived a password reset")
	}
	got, _ := st.UserByID(t.Context(), u.ID)
	if !got.MustChangePassword {
		t.Error("mustChange not set")
	}
	raw = s.Cookie(s.SignIn(t, u.ID))
	if err := st.ResetMFA(t.Context(), u.ID, accounts.CLIActor()); err != nil {
		t.Fatal(err)
	}
	if authenticate(t, s, raw) != nil {
		t.Error("session survived an MFA reset")
	}
	if n := countAudit(t, s, "user.password_reset"); n != 1 {
		t.Errorf("%d password_reset audit rows", n)
	}
	var details string
	_ = s.App.DB().R.QueryRow(`SELECT details FROM audit_log WHERE action = 'user.mfa_reset'`).Scan(&details)
	if details != `{"via":"cli"}` {
		t.Errorf("mfa_reset details %q", details)
	}
}

func TestCreateUserValidation(t *testing.T) {
	s := testutil.NewServer(t)
	st := s.App.Accounts().Store()
	ctx := t.Context()
	u, err := st.CreateUser(ctx, accounts.NewUser{Username: "Ann", Email: "ann@example.com", Password: pw}, accountsActor())
	if err != nil || u.Role != auth.RoleReader || !u.HasPassword() {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := st.CreateUser(ctx, accounts.NewUser{Username: "ann"}, accountsActor()); !errors.Is(err, accounts.ErrUsernameTaken) {
		t.Errorf("duplicate name (case-insensitive): %v", err)
	}
	if _, err := st.CreateUser(ctx, accounts.NewUser{Username: "bob", Email: "ANN@example.com"}, accountsActor()); !errors.Is(err, accounts.ErrEmailTaken) {
		t.Errorf("duplicate email: %v", err)
	}
	if _, err := st.CreateUser(ctx, accounts.NewUser{Username: "bad name"}, accountsActor()); !errors.Is(err, accounts.ErrBadUsername) {
		t.Errorf("bad username: %v", err)
	}
	if _, err := st.CreateUser(ctx, accounts.NewUser{Username: "x", Role: "owner"}, accountsActor()); !errors.Is(err, accounts.ErrBadRole) {
		t.Errorf("bad role: %v", err)
	}
	if _, err := st.CreateUser(ctx, accounts.NewUser{Username: "x", Password: "short"}, accountsActor()); err == nil {
		t.Error("short password accepted")
	}
	if _, err := st.CreateFirstAdmin(ctx, accounts.NewUser{Username: "late"}); !errors.Is(err, accounts.ErrHasUsers) {
		t.Errorf("CreateFirstAdmin with users: %v", err)
	}
	list, err := st.ListUsers(ctx)
	if err != nil || len(list) != 1 {
		t.Errorf("list: %v %v", list, err)
	}
}
