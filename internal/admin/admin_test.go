package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
	"github.com/Battleroid/lookout/internal/web"
)

const pw = "correct horse battery"

func mkUser(t *testing.T, s *testutil.Server, name, email, role string) accounts.User {
	t.Helper()
	u, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: name, Email: email, EmailVerified: email != "", Password: pw, Role: role}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// call sends a JSON request as c, with the session's CSRF token.
func call(t *testing.T, s *testutil.Server, c *http.Client, method, path string, body any) (*testutil.Response, string) {
	t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req := s.Request(t, method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	if tok := s.CSRFToken(c); tok != "" {
		req.Header.Set("X-CSRF-Token", tok)
	}
	return testutil.Do(t, c, req)
}

func errCode(t *testing.T, body string) string {
	t.Helper()
	var e struct{ Error struct{ Code string } }
	_ = json.Unmarshal([]byte(body), &e)
	return e.Error.Code
}

// dead reports whether c's session no longer works: the page redirects to
// sign-in and the API answers 401.
func dead(t *testing.T, s *testutil.Server, c *http.Client) bool {
	t.Helper()
	res, _ := s.Get(t, c, "/")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		return false
	}
	res, _ = s.Get(t, c, "/api/me/sessions")
	return res.StatusCode == http.StatusUnauthorized
}

func TestSettingsSessionsRevoke(t *testing.T) {
	s := testutil.NewServer(t)
	ann := mkUser(t, s, "ann", "", auth.RoleReader)
	bob := mkUser(t, s, "bob", "", auth.RoleReader)
	c1, c2, cb := s.SignIn(t, ann.ID), s.SignIn(t, ann.ID), s.SignIn(t, bob.ID)

	res, body := s.Get(t, c1, "/api/me/sessions")
	var out struct {
		Sessions []struct {
			ID      string
			Current bool
			Method  string
		}
	}
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &out) != nil || len(out.Sessions) != 2 {
		t.Fatalf("list: %d %s", res.StatusCode, body)
	}
	var other, mine string
	for _, x := range out.Sessions {
		if x.Current {
			mine = x.ID
		} else {
			other = x.ID
		}
	}
	if other == "" || mine == "" {
		t.Fatalf("no current/other: %s", body)
	}
	_, bb := s.Get(t, cb, "/api/me/sessions")
	var bout struct{ Sessions []struct{ ID string } }
	_ = json.Unmarshal([]byte(bb), &bout)
	if res, _ := call(t, s, c1, "DELETE", "/api/me/sessions/"+bout.Sessions[0].ID, nil); res.StatusCode != 404 {
		t.Errorf("revoking another user's session: %d", res.StatusCode)
	}
	if res, _ := call(t, s, cb, "GET", "/api/me/sessions", nil); res.StatusCode != 200 {
		t.Errorf("bob's session was touched: %d", res.StatusCode)
	}
	if res, _ := call(t, s, c1, "DELETE", "/api/me/sessions/"+mine, nil); res.StatusCode != 409 {
		t.Errorf("revoking the current session: %d", res.StatusCode)
	}
	if res, _ := call(t, s, c1, "DELETE", "/api/me/sessions/"+other, nil); res.StatusCode != 204 {
		t.Fatalf("revoke one: %d", res.StatusCode)
	}
	if !dead(t, s, c2) {
		t.Error("the revoked session still works")
	}
	c3 := s.SignIn(t, ann.ID)
	if res, _ := call(t, s, c1, "DELETE", "/api/me/sessions", nil); res.StatusCode != 204 {
		t.Fatalf("revoke others: %d", res.StatusCode)
	}
	if !dead(t, s, c3) {
		t.Error("revoke-others left a session")
	}
	if res, _ := s.Get(t, c1, "/api/me/sessions"); res.StatusCode != 200 {
		t.Errorf("revoke-others ended this session: %d", res.StatusCode)
	}
}

func TestEmailChangeNeedsReauth(t *testing.T) {
	s := testutil.NewServer(t)
	ann := mkUser(t, s, "ann", "old@example.com", auth.RoleReader)
	c := s.SignIn(t, ann.ID)
	// A reset link mailed to the old address.
	if _, err := s.App.DB().W.Exec(`INSERT INTO auth_challenges (hash, kind, user_id, created_at, expires_at) VALUES (randomblob(32), 'password_reset', ?, 1, 9999999999999)`, ann.ID); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]map[string]string{
		"no proof":       {"email": "new@example.com"},
		"wrong password": {"email": "new@example.com", "current": "not the password"},
	} {
		if res, _ := call(t, s, c, "POST", "/api/me/email", body); res.StatusCode != 422 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if res, _ := call(t, s, c, "POST", "/api/me/email", map[string]string{"email": "nonsense", "current": pw}); res.StatusCode != 422 {
		t.Errorf("bad address: %d", res.StatusCode)
	}
	var email string
	_ = s.App.DB().R.QueryRow(`SELECT email FROM users WHERE id = ?`, ann.ID).Scan(&email)
	if email != "old@example.com" {
		t.Fatalf("email changed without proof: %q", email)
	}
	if res, b := call(t, s, c, "POST", "/api/me/email", map[string]string{"email": "new@example.com", "current": pw}); res.StatusCode != 204 {
		t.Fatalf("change: %d %s", res.StatusCode, b)
	}
	_ = s.App.DB().R.QueryRow(`SELECT email FROM users WHERE id = ?`, ann.ID).Scan(&email)
	if email != "new@example.com" {
		t.Errorf("email %q", email)
	}
	var n int
	_ = s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges WHERE user_id = ? AND kind = 'password_reset'`, ann.ID).Scan(&n)
	if n != 0 {
		t.Error("the old address's reset link survived")
	}
	mkUser(t, s, "bob", "bob@example.com", auth.RoleReader)
	if res, _ := call(t, s, c, "POST", "/api/me/email", map[string]string{"email": "bob@example.com", "current": pw}); res.StatusCode != 409 {
		t.Errorf("taken address: %d", res.StatusCode)
	}
}

func TestPasswordChangeRevokesOthers(t *testing.T) {
	s := testutil.NewServer(t)
	ann := mkUser(t, s, "ann", "", auth.RoleReader)
	c1, c2 := s.SignIn(t, ann.ID), s.SignIn(t, ann.ID)
	if res, _ := call(t, s, c1, "POST", "/api/me/password", map[string]string{"current": "wrong wrong wrong", "new": "another long one"}); res.StatusCode != 422 {
		t.Errorf("wrong current: %d", res.StatusCode)
	}
	if res, b := call(t, s, c1, "POST", "/api/me/password", map[string]string{"current": pw, "new": "another long one"}); res.StatusCode != 204 {
		t.Fatalf("change: %d %s", res.StatusCode, b)
	}
	if !dead(t, s, c2) {
		t.Error("another session survived a password change")
	}
	// This browser got a fresh session (and so a fresh CSRF token).
	if res, _ := call(t, s, c1, "GET", "/api/me/sessions", nil); res.StatusCode != 200 {
		t.Errorf("this session after the change: %d", res.StatusCode)
	}
}

func TestAdminRoleChangeMailsAndRevokes(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	a := mkUser(t, s, "root", "", auth.RoleAdmin)
	b := mkUser(t, s, "bea", "bea@example.com", auth.RoleAdmin)
	ca, cb := s.SignIn(t, a.ID), s.SignIn(t, b.ID)

	if res, body := call(t, s, ca, "POST", "/api/admin/users/"+b.ID+"/role", map[string]string{"role": "reader"}); res.StatusCode != 200 {
		t.Fatalf("demote: %d %s", res.StatusCode, body)
	}
	sent := f.Sent()
	if len(sent) != 1 || sent[0].To[0] != "bea@example.com" || !strings.Contains(sent[0].Subject, "role") {
		t.Fatalf("mail after a demotion: %+v", sent)
	}
	if !dead(t, s, cb) {
		t.Error("a demoted admin's session survived")
	}
	// Same role again: nothing changes, nothing is mailed.
	call(t, s, ca, "POST", "/api/admin/users/"+b.ID+"/role", map[string]string{"role": "reader"})
	if len(f.Sent()) != 1 {
		t.Error("an unchanged role was mailed")
	}
	call(t, s, ca, "POST", "/api/admin/users/"+b.ID+"/role", map[string]string{"role": "admin"})
	if len(f.Sent()) != 2 {
		t.Errorf("promotion mails: %d", len(f.Sent()))
	}
	if res, _ := call(t, s, ca, "POST", "/api/admin/users/"+b.ID+"/role", map[string]string{"role": "root"}); res.StatusCode != 422 {
		t.Errorf("bad role: %d", res.StatusCode)
	}
	// With another admin, demoting yourself is allowed.
	if res, _ := call(t, s, ca, "POST", "/api/admin/users/"+a.ID+"/role", map[string]string{"role": "reader"}); res.StatusCode != 200 {
		t.Errorf("self-demotion with another admin: %d", res.StatusCode)
	}
}

func TestAdminLastAdmin409(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	a := mkUser(t, s, "root", "root@example.com", auth.RoleAdmin)
	c := s.SignIn(t, a.ID)
	for name, do := range map[string]func() (*testutil.Response, string){
		"demote": func() (*testutil.Response, string) {
			return call(t, s, c, "POST", "/api/admin/users/"+a.ID+"/role", map[string]string{"role": "reader"})
		},
		"disable": func() (*testutil.Response, string) {
			return call(t, s, c, "POST", "/api/admin/users/"+a.ID+"/status", map[string]string{"status": "disabled"})
		},
		"remove": func() (*testutil.Response, string) { return call(t, s, c, "DELETE", "/api/admin/users/"+a.ID, nil) },
	} {
		res, body := do()
		if res.StatusCode != 409 || errCode(t, body) != "last_admin" {
			t.Errorf("%s the only admin: %d %s", name, res.StatusCode, body)
		}
	}
	if n := len(f.Sent()); n != 0 {
		t.Errorf("a refused change sent %d mails", n)
	}
	// Another admin who is disabled does not count.
	b := mkUser(t, s, "bea", "", auth.RoleAdmin)
	if err := s.App.Accounts().Store().Disable(context.Background(), b.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	if res, _ := call(t, s, c, "POST", "/api/admin/users/"+a.ID+"/role", map[string]string{"role": "reader"}); res.StatusCode != 409 {
		t.Errorf("demote with only a disabled admin besides: %d", res.StatusCode)
	}
	// With a second active admin, self-removal is still refused, but not as last_admin.
	if res, _ := call(t, s, c, "POST", "/api/admin/users/"+b.ID+"/status", map[string]string{"status": "active"}); res.StatusCode != 200 {
		t.Fatalf("enable: %d", res.StatusCode)
	}
	if res, body := call(t, s, c, "DELETE", "/api/admin/users/"+a.ID, nil); res.StatusCode != 409 || errCode(t, body) != "self_remove" {
		t.Errorf("self-removal: %d %s", res.StatusCode, body)
	}
	// The other admin can be removed only while someone else remains: now a is the last.
	if res, body := call(t, s, c, "DELETE", "/api/admin/users/"+b.ID, nil); res.StatusCode != 204 {
		t.Errorf("remove the other admin: %d %s", res.StatusCode, body)
	}
}

// Review Focus 1: a user disabled or removed while signed in loses the very
// next request.
func TestRemovedUserSessionDies(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	a := mkUser(t, s, "root", "", auth.RoleAdmin)
	ca := s.SignIn(t, a.ID)
	for _, how := range []string{"disable", "remove"} {
		u := mkUser(t, s, "u-"+how, "u-"+how+"@example.com", auth.RoleReader)
		cu := s.SignIn(t, u.ID)
		if res, _ := s.Get(t, cu, "/"); res.StatusCode != 200 {
			t.Fatalf("%s: before: %d", how, res.StatusCode)
		}
		var res *testutil.Response
		if how == "disable" {
			res, _ = call(t, s, ca, "POST", "/api/admin/users/"+u.ID+"/status", map[string]string{"status": "disabled"})
		} else {
			res, _ = call(t, s, ca, "DELETE", "/api/admin/users/"+u.ID, nil)
		}
		if res.StatusCode/100 != 2 {
			t.Fatalf("%s: %d", how, res.StatusCode)
		}
		if r, _ := s.Get(t, cu, "/"); r.StatusCode != 303 || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
			t.Errorf("%s: GET / = %d %q", how, r.StatusCode, r.Header.Get("Location"))
		}
		if r, _ := s.Get(t, cu, "/api/me/sessions"); r.StatusCode != 401 {
			t.Errorf("%s: API = %d", how, r.StatusCode)
		}
	}
	var removed int
	for _, m := range f.Sent() {
		if strings.Contains(m.Subject, "removed") || strings.Contains(m.Text, "removed") {
			removed++
			if m.To[0] != "u-remove@example.com" {
				t.Errorf("removal notice went to %v", m.To)
			}
		}
	}
	if removed != 1 {
		t.Errorf("account_removed mails: %d (%+v)", removed, f.Sent())
	}
}

func TestReaderCannotAdmin(t *testing.T) {
	s := testutil.NewServer(t)
	r := mkUser(t, s, "reader", "", auth.RoleReader)
	c := s.SignIn(t, r.ID)
	n := 0
	for _, rt := range s.App.Routes() {
		if rt.Access != web.AccessAdmin {
			continue
		}
		method, path, _ := strings.Cut(rt.Pattern, " ")
		path = strings.NewReplacer("{id}", "abcdefghijklmnop", "{$}", "").Replace(path)
		var res *testutil.Response
		if method == "GET" {
			res, _ = s.Get(t, c, path)
		} else {
			res, _ = call(t, s, c, method, path, map[string]string{})
		}
		if res.StatusCode != 403 {
			t.Errorf("%s: %d, want 403", rt.Pattern, res.StatusCode)
		}
		n++
	}
	if n < 10 {
		t.Errorf("only %d admin routes found", n)
	}
}

func TestAuditRecordsActions(t *testing.T) {
	s := testutil.NewServer(t)
	a := mkUser(t, s, "root", "", auth.RoleAdmin)
	u := mkUser(t, s, "ann", "", auth.RoleReader)
	v := mkUser(t, s, "bob", "", auth.RoleReader)
	c := s.SignIn(t, a.ID)
	call(t, s, c, "POST", "/api/admin/users/"+u.ID+"/role", map[string]string{"role": "admin"})
	call(t, s, c, "DELETE", "/api/admin/users/"+v.ID, nil)
	if res, b := call(t, s, c, "POST", "/api/admin/invites", map[string]string{"email": "new@example.com"}); res.StatusCode != 201 {
		t.Fatalf("invite: %d %s", res.StatusCode, b)
	}
	for _, action := range []string{"user.role_change", "user.remove", "invite.create"} {
		var actor, ip string
		err := s.App.DB().R.QueryRow(`SELECT coalesce(actor_user_id, ''), coalesce(ip, '') FROM audit_log WHERE action = ?`, action).Scan(&actor, &ip)
		if err != nil || actor != a.ID || ip == "" {
			t.Errorf("%s: actor %q ip %q err %v", action, actor, ip, err)
		}
	}
}

func TestAdminResetMFANotifiesAndCovers(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	a := mkUser(t, s, "root", "", auth.RoleAdmin)
	u := mkUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	if _, err := s.App.DB().W.Exec(`INSERT INTO user_totp (user_id, secret, created_at) VALUES (?, x'00', 1)`, u.ID); err != nil {
		t.Fatal(err)
	}
	c := s.SignIn(t, a.ID)
	if res, _ := call(t, s, c, "POST", "/api/admin/users/"+u.ID+"/reset-mfa", map[string]string{}); res.StatusCode != 422 {
		t.Errorf("without the admin's password: %d", res.StatusCode)
	}
	if res, b := call(t, s, c, "POST", "/api/admin/users/"+u.ID+"/reset-mfa", map[string]string{"current": pw}); res.StatusCode != 204 {
		t.Fatalf("reset: %d %s", res.StatusCode, b)
	}
	sent := f.Sent()
	if len(sent) != 1 || sent[0].To[0] != "ann@example.com" {
		t.Errorf("the target was not told: %+v", sent)
	}
	if res, _ := call(t, s, c, "POST", "/api/admin/users/abcdefghijklmnop/role", map[string]string{"role": "reader"}); res.StatusCode != 404 {
		t.Errorf("role of an unknown user: %d", res.StatusCode)
	}
}

func TestPasswordChangeSendsNotice(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	ann := mkUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.SignIn(t, ann.ID)
	if res, b := call(t, s, c, "POST", "/api/me/password", map[string]string{"current": pw, "new": "another long one"}); res.StatusCode != 204 {
		t.Fatalf("change: %d %s", res.StatusCode, b)
	}
	sent := f.Sent()
	if len(sent) != 1 || sent[0].To[0] != "ann@example.com" || !strings.Contains(strings.ToLower(sent[0].Subject), "password") {
		t.Fatalf("mail after a password change: %+v", sent)
	}
}

// With SMTP the Sender is a queue whose Send only enqueues: the test mail
// must go through SendNow so a refusal is reported.
func TestTestMailReportsRefusal(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	a := mkUser(t, s, "root", "root@example.com", auth.RoleAdmin)
	c := s.SignIn(t, a.ID)
	if res, b := call(t, s, c, "POST", "/api/admin/mail/test", nil); res.StatusCode != 200 {
		t.Fatalf("test mail: %d %s", res.StatusCode, b)
	}
	f.FailNowWith(mail.ErrQueueFull)
	res, b := call(t, s, c, "POST", "/api/admin/mail/test", nil)
	if res.StatusCode != http.StatusBadGateway || errCode(t, b) != "mail_failed" {
		t.Errorf("refused test mail: %d %s", res.StatusCode, b)
	}
}
