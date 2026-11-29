package admin_test

import (
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/testutil"
)

// The pages render with populated rows (a field typo inside {{range}} only
// fails at execution).
func TestAdminPagesRender(t *testing.T) {
	s := testutil.NewServer(t)
	a := mkUser(t, s, "root", "root@example.com", auth.RoleAdmin)
	u := mkUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.SignIn(t, a.ID)
	db := s.App.DB()
	if _, err := db.W.Exec(`INSERT INTO user_identities (user_id, provider, subject, username, created_at) VALUES (?, 'https://sso.example.com', 'sub1', 'ann-sso', 1)`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.W.Exec(`INSERT INTO user_totp (user_id, secret, created_at) VALUES (?, x'00', 1)`, u.ID); err != nil {
		t.Fatal(err)
	}
	res, body := call(t, s, c, "POST", "/api/admin/invites", map[string]string{"email": "new@example.com"})
	if res.StatusCode != 201 || !strings.Contains(body, `"link"`) {
		t.Fatalf("invite without mail must return the link once: %d %s", res.StatusCode, body)
	}
	link := body
	res, page := s.Get(t, c, "/admin/users")
	if res.StatusCode != 200 {
		t.Fatalf("users: %d", res.StatusCode)
	}
	for _, want := range []string{"ann@example.com", "ann-sso", "data-user-remove", "new@example.com", "data-invite-revoke", "data-mail-off", `src="/static/js/admin.js?v=`} {
		if !strings.Contains(page, want) {
			t.Errorf("users page lacks %q", want)
		}
	}
	if strings.Contains(page, "/invite/") {
		t.Error("the users page shows an invite link; the link is shown once, from the 201 answer")
	}
	_ = link
	res, page = s.Get(t, c, "/admin/audit")
	if res.StatusCode != 200 || !strings.Contains(page, "invite.create") || !strings.Contains(page, "root") {
		t.Fatalf("audit: %d", res.StatusCode)
	}
	res, page = s.Get(t, c, "/admin/audit?action=invite.create")
	if res.StatusCode != 200 || strings.Contains(page, "auth.login") {
		t.Errorf("filter: %d", res.StatusCode)
	}
	if res, _ := s.Get(t, c, "/admin"); res.StatusCode != 303 || res.Header.Get("Location") != "/admin/users" {
		t.Errorf("/admin: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestAuditPaging(t *testing.T) {
	s := testutil.NewServer(t)
	a := mkUser(t, s, "root", "", auth.RoleAdmin)
	c := s.SignIn(t, a.ID)
	for i := 0; i < 60; i++ {
		if _, err := s.App.DB().W.Exec(`INSERT INTO audit_log (at, action) VALUES (?, 'test.page')`, i+1); err != nil {
			t.Fatal(err)
		}
	}
	_, page := s.Get(t, c, "/admin/audit")
	if n := strings.Count(page, "data-audit-row"); n != 50 {
		t.Fatalf("first page has %d rows", n)
	}
	i := strings.Index(page, `data-audit-older`)
	j := strings.LastIndex(page[:i], `href="`)
	href := strings.ReplaceAll(page[j+6:i-2], "&amp;", "&")
	_, page = s.Get(t, c, href)
	if n := strings.Count(page, "data-audit-row"); n != 11 { // 60 inserted + the setup user's own entries
		t.Errorf("second page has %d rows", n)
	}
}

func TestTestMail(t *testing.T) {
	s := testutil.NewServer(t) // mail off
	a := mkUser(t, s, "root", "root@example.com", auth.RoleAdmin)
	c := s.SignIn(t, a.ID)
	for i := 0; i < 5; i++ { // mail off answers before the rate limit
		call(t, s, c, "POST", "/api/admin/mail/test", nil)
	}
	if res, body := call(t, s, c, "POST", "/api/admin/mail/test", nil); res.StatusCode != 409 || errCode(t, body) != "mail_disabled" {
		t.Errorf("mail off: %d %s", res.StatusCode, body)
	}
}
