package invites_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/auth/oidctest"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

const pw = "correct horse battery"

var inviteLink = regexp.MustCompile(`https://[^\s"]+/invite/[A-Za-z0-9_-]{43}`)

type inviteJSON struct {
	ID     string  `json:"id"`
	Email  string  `json:"email"`
	Role   string  `json:"role"`
	State  string  `json:"state"`
	SentAt *string `json:"sentAt"`
}

// admin returns a client signed in as an admin.
func admin(t *testing.T, s *testutil.Server) *http.Client {
	t.Helper()
	return s.SignIn(t, s.CreateUser(t, "root", auth.RoleAdmin).ID)
}

// api sends a JSON request from c with its CSRF token.
func api(t *testing.T, s *testutil.Server, c *http.Client, method, path string, body any) (*testutil.Response, string) {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := s.Request(t, method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if tok := s.CSRFToken(c); tok != "" {
		req.Header.Set("X-CSRF-Token", tok)
	}
	return testutil.Do(t, c, req)
}

// invite creates an invite and returns its answer.
func invite(t *testing.T, s *testutil.Server, c *http.Client, email, role string) (int, struct {
	Invite inviteJSON `json:"invite"`
	Link   string     `json:"link"`
}, string) {
	t.Helper()
	in := map[string]string{"email": email}
	if role != "" {
		in["role"] = role
	}
	res, body := api(t, s, c, "POST", "/api/admin/invites", in)
	var out struct {
		Invite inviteJSON `json:"invite"`
		Link   string     `json:"link"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return res.StatusCode, out, body
}

func list(t *testing.T, s *testutil.Server, c *http.Client) (invites []inviteJSON, mailOn bool) {
	t.Helper()
	res, body := api(t, s, c, "GET", "/api/admin/invites", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %s", res.StatusCode, body)
	}
	var out struct {
		Invites []inviteJSON `json:"invites"`
		Mail    bool         `json:"mail"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out.Invites, out.Mail
}

func path(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Path
}

func redeem(t *testing.T, s *testutil.Server, c *http.Client, p, username, password string) (*testutil.Response, string) {
	t.Helper()
	return s.Post(t, c, p, url.Values{"username": {username}, "password": {password}})
}

func userByName(t *testing.T, s *testutil.Server, name string) (accounts.User, bool) {
	t.Helper()
	u, err := s.App.Accounts().Store().UserByUsername(context.Background(), name)
	return u, err == nil
}

func count(t *testing.T, s *testutil.Server, action string) int {
	t.Helper()
	var n int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestInviteFlow(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	c := admin(t, s)

	status, out, raw := invite(t, s, c, " new@example.com ", "")
	if status != http.StatusCreated || out.Invite.Email != "new@example.com" || out.Invite.Role != auth.RoleReader || out.Invite.State != "pending" {
		t.Fatalf("create: %d %s", status, raw)
	}
	if out.Link != "" || strings.Contains(raw, "/invite/") {
		t.Errorf("with mail on, the link must only go by mail: %s", raw)
	}
	if out.Invite.SentAt == nil {
		t.Error("sentAt not recorded")
	}
	sent := f.Sent()
	if len(sent) != 1 || len(sent[0].To) != 1 || sent[0].To[0] != "new@example.com" {
		t.Fatalf("mail: %+v", sent)
	}
	link := inviteLink.FindString(sent[0].Text)
	if link == "" || !strings.HasPrefix(link, s.URL+"/invite/") {
		t.Fatalf("no invite link in the mail:\n%s", sent[0].Text)
	}
	for _, want := range []string{"root", "reader", "7 days"} {
		if !strings.Contains(sent[0].Text, want) {
			t.Errorf("mail lacks %q:\n%s", want, sent[0].Text)
		}
	}

	// The page shows the choices; the address is the invite's.
	b := s.Client()
	res, body := s.Get(t, b, path(t, link))
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "new@example.com") || !strings.Contains(body, `name="username"`) || !strings.Contains(body, `name="password"`) {
		t.Fatalf("invite page: %d\n%s", res.StatusCode, body)
	}
	if strings.Contains(body, "/sso") {
		t.Error("SSO offered without OIDC")
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}

	res, _ = redeem(t, s, b, path(t, link), "newbie", pw)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("redeem: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	u, ok := userByName(t, s, "newbie")
	if !ok || u.Role != auth.RoleReader || u.Email != "new@example.com" || u.EmailVerifiedAt == nil || !u.HasPassword() || u.MustChangePassword {
		t.Fatalf("new user %+v", u)
	}
	if res, _ := s.Get(t, b, "/password"); res.StatusCode != http.StatusOK {
		t.Errorf("not signed in after redeeming: %d", res.StatusCode)
	}
	if count(t, s, "invite.create") != 1 || count(t, s, "invite.send") != 1 || count(t, s, "invite.redeem") != 1 || count(t, s, "user.create") != 1 { // root only
		t.Error("audit rows")
	}

	// Single use: the link is gone for everyone, and no second account appears.
	for _, p := range []string{path(t, link)} {
		if res, body := s.Get(t, s.Client(), p); res.StatusCode != http.StatusGone || !strings.Contains(body, "no longer valid") {
			t.Errorf("GET after use: %d", res.StatusCode)
		}
		if res, _ := redeem(t, s, s.Client(), p, "second", pw); res.StatusCode != http.StatusGone {
			t.Errorf("POST after use: %d", res.StatusCode)
		}
	}
	if _, ok := userByName(t, s, "second"); ok {
		t.Error("a used invite made a second account")
	}
	in, mailOn := list(t, s, c)
	if !mailOn || len(in) != 1 || in[0].State != "used" {
		t.Errorf("list: %+v mail=%v", in, mailOn)
	}
}

func TestInviteAdminRole(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	c := admin(t, s)
	if status, _, raw := invite(t, s, c, "boss@example.com", "admin"); status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, raw)
	}
	if res, _ := redeem(t, s, s.Client(), path(t, inviteLink.FindString(f.Sent()[0].Text)), "boss", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("redeem: %d", res.StatusCode)
	}
	if u, _ := userByName(t, s, "boss"); u.Role != auth.RoleAdmin {
		t.Errorf("role %q", u.Role)
	}
}

func TestInviteExpired(t *testing.T) {
	f := &mail.Fake{}
	clock := testutil.NewClock()
	s := testutil.NewServer(t, testutil.WithMail(f), testutil.WithClock(clock.Now))
	c := admin(t, s)
	invite(t, s, c, "a@example.com", "")
	invite(t, s, c, "b@example.com", "")
	late := path(t, inviteLink.FindString(f.Sent()[0].Text))
	edge := path(t, inviteLink.FindString(f.Sent()[1].Text))

	clock.Advance(7*24*time.Hour - time.Minute)
	if res, _ := s.Get(t, s.Client(), edge); res.StatusCode != http.StatusOK {
		t.Errorf("a minute before: %d", res.StatusCode)
	}
	if res, _ := redeem(t, s, s.Client(), edge, "edge", pw); res.StatusCode != http.StatusSeeOther {
		t.Errorf("redeem a minute before: %d", res.StatusCode)
	}
	clock.Advance(2 * time.Minute) // 7 days and 1 minute
	if res, _ := s.Get(t, s.Client(), late); res.StatusCode != http.StatusGone {
		t.Errorf("GET expired: %d", res.StatusCode)
	}
	if res, _ := redeem(t, s, s.Client(), late, "late", pw); res.StatusCode != http.StatusGone {
		t.Errorf("POST expired: %d", res.StatusCode)
	}
	if _, ok := userByName(t, s, "late"); ok {
		t.Error("an expired invite made an account")
	}
	// The admin session outlives the clock jump only if the test keeps it
	// fresh; the list is read straight from the store.
	in, err := s.App.Invites().Store().List(context.Background())
	if err != nil || len(in) != 2 {
		t.Fatalf("list: %v %v", in, err)
	}
	states := map[string]string{}
	for _, i := range in {
		states[i.Email] = i.State
	}
	if states["a@example.com"] != "expired" || states["b@example.com"] != "used" {
		t.Errorf("states %v", states)
	}
}

func TestInviteMailDisabled(t *testing.T) {
	s := testutil.NewServer(t)
	c := admin(t, s)
	status, out, raw := invite(t, s, c, "new@example.com", "")
	if status != http.StatusCreated || out.Link == "" || !strings.HasPrefix(out.Link, s.URL+"/invite/") {
		t.Fatalf("create: %d %s", status, raw)
	}
	if out.Invite.SentAt != nil {
		t.Error("sentAt set without mail")
	}
	// The link is shown once: the list never has it.
	res, body := api(t, s, c, "GET", "/api/admin/invites", nil)
	if res.StatusCode != http.StatusOK || strings.Contains(body, "/invite/") || strings.Contains(body, out.Link[len(out.Link)-43:]) {
		t.Errorf("list leaks the link: %s", body)
	}
	if _, mailOn := list(t, s, c); mailOn {
		t.Error("list says mail is on")
	}
	// And it works.
	if res, _ := redeem(t, s, s.Client(), path(t, out.Link), "newbie", pw); res.StatusCode != http.StatusSeeOther {
		t.Errorf("redeem: %d", res.StatusCode)
	}
	if count(t, s, "invite.send") != 0 {
		t.Error("a send was audited with no mail")
	}
}

func TestInviteMailRefused(t *testing.T) {
	f := &mail.Fake{}
	f.FailWith(mail.ErrQueueFull)
	s := testutil.NewServer(t, testutil.WithMail(f))
	c := admin(t, s)
	status, _, raw := invite(t, s, c, "new@example.com", "")
	if status != http.StatusBadGateway {
		t.Fatalf("create: %d %s", status, raw)
	}
	if in, _ := list(t, s, c); len(in) != 0 {
		t.Errorf("an unsent invite was kept: %+v", in)
	}
}

// With SMTP the Sender is a queue whose Send only enqueues, so the invite
// must be sent with SendNow: a server that refuses it keeps no invite.
func TestInviteMailRefusedByServer(t *testing.T) {
	f := &mail.Fake{}
	f.FailNowWith(mail.ErrQueueFull)
	s := testutil.NewServer(t, testutil.WithMail(f))
	c := admin(t, s)
	status, _, raw := invite(t, s, c, "new@example.com", "")
	if status != http.StatusBadGateway {
		t.Fatalf("create: %d %s", status, raw)
	}
	if in, _ := list(t, s, c); len(in) != 0 {
		t.Errorf("an unsent invite was kept: %+v", in)
	}
}

func TestInviteRevoke(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	c := admin(t, s)
	_, out, _ := invite(t, s, c, "new@example.com", "")
	link := path(t, inviteLink.FindString(f.Sent()[0].Text))

	if res, _ := api(t, s, c, "DELETE", "/api/admin/invites/"+out.Invite.ID, nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke: %d", res.StatusCode)
	}
	if res, _ := s.Get(t, s.Client(), link); res.StatusCode != http.StatusGone {
		t.Errorf("revoked link GET: %d", res.StatusCode)
	}
	if res, _ := redeem(t, s, s.Client(), link, "newbie", pw); res.StatusCode != http.StatusGone {
		t.Errorf("revoked link POST: %d", res.StatusCode)
	}
	if res, _ := api(t, s, c, "DELETE", "/api/admin/invites/"+out.Invite.ID, nil); res.StatusCode != http.StatusConflict {
		t.Errorf("revoke twice: %d", res.StatusCode)
	}
	if res, _ := api(t, s, c, "DELETE", "/api/admin/invites/nope", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("revoke unknown: %d", res.StatusCode)
	}
	if in, _ := list(t, s, c); len(in) != 1 || in[0].State != "revoked" || count(t, s, "invite.revoke") != 1 {
		t.Errorf("list %+v", in)
	}
}

func TestInviteAPIAccess(t *testing.T) {
	s := testutil.NewServer(t)
	reader := s.SignIn(t, s.CreateUser(t, "rita", auth.RoleReader).ID)
	for _, c := range []*http.Client{reader} {
		for _, call := range []struct{ method, path string }{{"GET", "/api/admin/invites"}, {"POST", "/api/admin/invites"}, {"DELETE", "/api/admin/invites/x"}} {
			if res, _ := api(t, s, c, call.method, call.path, map[string]string{"email": "a@example.com"}); res.StatusCode != http.StatusForbidden {
				t.Errorf("reader %s %s: %d", call.method, call.path, res.StatusCode)
			}
		}
	}
	for _, call := range []struct{ method, path string }{{"GET", "/api/admin/invites"}, {"POST", "/api/admin/invites"}, {"DELETE", "/api/admin/invites/x"}} {
		if res, _ := api(t, s, s.Client(), call.method, call.path, nil); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s: %d", call.method, call.path, res.StatusCode)
		}
	}
}

func TestInviteCreateRefusals(t *testing.T) {
	s := testutil.NewServer(t)
	c := admin(t, s)
	s.CreateUser(t, "taken", auth.RoleReader)
	if _, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: "owner", Email: "owner@example.com"}, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		email, role string
		want        int
	}{
		{"", "", http.StatusUnprocessableEntity},
		{"not an address", "", http.StatusUnprocessableEntity},
		{"a@example.com", "owner", http.StatusUnprocessableEntity},
		{"a@example.com", "user", http.StatusUnprocessableEntity},
		{"OWNER@example.com", "", http.StatusConflict},
	} {
		if status, _, raw := invite(t, s, c, tc.email, tc.role); status != tc.want {
			t.Errorf("%q %q: %d %s", tc.email, tc.role, status, raw)
		}
	}
	res, _ := api(t, s, c, "POST", "/api/admin/invites", map[string]any{"email": "a@example.com", "kind": "link"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown field: %d", res.StatusCode)
	}
	if in, _ := list(t, s, c); len(in) != 0 {
		t.Errorf("refused requests left %d invites", len(in))
	}
}

// A refused form leaves the invite usable.
func TestInviteRedeemRefusals(t *testing.T) {
	s := testutil.NewServer(t)
	c := admin(t, s)
	_, out, _ := invite(t, s, c, "new@example.com", "")
	p := path(t, out.Link)

	for _, tc := range []struct {
		name, user, pass string
		want             int
		msg              string
	}{
		{"weak password", "newbie", "short", http.StatusUnprocessableEntity, "at least 10"},
		{"no password", "newbie", "", http.StatusUnprocessableEntity, "at least 10"},
		{"bad username", "-no way", pw, http.StatusUnprocessableEntity, "Usernames are"},
		{"taken username", "ROOT", pw, http.StatusConflict, "taken"},
	} {
		res, body := redeem(t, s, s.Client(), p, tc.user, tc.pass)
		if res.StatusCode != tc.want || !strings.Contains(body, tc.msg) {
			t.Errorf("%s: %d", tc.name, res.StatusCode)
		}
	}
	if u, ok := userByName(t, s, "newbie"); ok {
		t.Fatalf("a refused form made %+v", u)
	}
	// The address in the form is ignored: the invite's is used.
	res, _ := s.Post(t, s.Client(), p, url.Values{"username": {"newbie"}, "password": {pw}, "email": {"other@example.com"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("redeem after refusals: %d", res.StatusCode)
	}
	if u, _ := userByName(t, s, "newbie"); u.Email != "new@example.com" {
		t.Errorf("email %q", u.Email)
	}
	if res, _ := s.Get(t, s.Client(), "/invite/short"); res.StatusCode != http.StatusGone {
		t.Errorf("malformed token: %d", res.StatusCode)
	}
}

// A password account made from an invite still has to set up two-factor
// sign-in before it can use the app.
func TestInvitedAccountMustEnrollMFA(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("REQUIRE_MFA", "all"))
	// Made through the store: an admin session needs its own second factor first.
	_, token, err := s.App.Invites().Store().Create(context.Background(), "new@example.com", auth.RoleReader, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	b := s.Client()
	if res, _ := redeem(t, s, b, "/invite/"+token, "newbie", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("redeem: %d", res.StatusCode)
	}
	res, _ := s.Get(t, b, "/")
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "/settings#2fa") {
		t.Errorf("home before enrolling: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestInviteRedeemRateLimit(t *testing.T) {
	s := testutil.NewServer(t)
	var last int
	for i := 0; i < 21; i++ {
		res, _ := s.Get(t, s.Client(), "/invite/"+strings.Repeat("A", 43))
		last = res.StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("21st request: %d", last)
	}
}

func ssoServer(t *testing.T, p *oidctest.Provider, opts ...testutil.Option) *testutil.Server {
	t.Helper()
	return testutil.NewServer(t, append([]testutil.Option{
		testutil.OIDCClient(p.Client()),
		testutil.Env("OIDC_ISSUER", p.URL),
		testutil.Env("OIDC_CLIENT_ID", p.ClientID),
		testutil.Env("OIDC_CLIENT_SECRET", p.ClientSecret),
		testutil.Env("OIDC_NAME", "Gitea"),
	}, opts...)...)
}

func absGet(t *testing.T, c *http.Client, raw string) (*testutil.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), "GET", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	return testutil.Do(t, c, req)
}

// ssoRedeem runs the invite's SSO flow from the invite page to the callback.
func ssoRedeem(t *testing.T, s *testutil.Server, c *http.Client, invitePath string) (*testutil.Response, string) {
	t.Helper()
	res, _ := s.Get(t, c, invitePath+"/sso")
	if res.StatusCode != http.StatusFound {
		t.Fatalf("sso start: %d", res.StatusCode)
	}
	pr, _ := absGet(t, c, res.Header.Get("Location"))
	if pr.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", pr.StatusCode)
	}
	return absGet(t, c, pr.Header.Get("Location"))
}

func TestInviteSSO(t *testing.T) {
	p := oidctest.New(t)
	f := &mail.Fake{}
	s := ssoServer(t, p, testutil.WithMail(f))
	c := admin(t, s)
	invite(t, s, c, "dana@example.com", "")
	invite(t, s, c, "eve@example.com", "")
	invite(t, s, c, "fay@example.com", "")
	links := []string{}
	for _, m := range f.Sent() {
		links = append(links, path(t, inviteLink.FindString(m.Text)))
	}

	if _, body := s.Get(t, s.Client(), links[0]); !strings.Contains(body, links[0]+"/sso") || !strings.Contains(body, "Continue with Gitea") {
		t.Errorf("invite page lacks the SSO choice:\n%s", body)
	}

	// Subject 20 redeems the first invite as "dana".
	p.SetUser(oidctest.User{Subject: "20", PreferredUsername: "dana"})
	b := s.Client()
	res, body := ssoRedeem(t, s, b, links[0])
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: %d\n%s", res.StatusCode, body)
	}
	dana, ok := userByName(t, s, "dana")
	if !ok || dana.Email != "dana@example.com" || dana.Role != auth.RoleReader || dana.HasPassword() {
		t.Fatalf("dana %+v", dana)
	}
	var holder string
	if err := s.App.DB().R.QueryRow(`SELECT subject FROM sso_name_bindings WHERE username = 'dana'`).Scan(&holder); err != nil || holder != "20" {
		t.Errorf("name binding: %q %v", holder, err)
	}
	if res, _ := s.Get(t, s.Client(), links[0]); res.StatusCode != http.StatusGone {
		t.Errorf("redeemed invite: %d", res.StatusCode)
	}

	// Subject 21 presents the same name with the second invite: refused with
	// the generic 400, no account, and the invite stays pending.
	p.SetUser(oidctest.User{Subject: "21", PreferredUsername: "Dana"})
	b2 := s.Client()
	res, body = ssoRedeem(t, s, b2, links[1])
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Try again") {
		t.Fatalf("bound name: %d\n%s", res.StatusCode, body)
	}
	if strings.Contains(body, "dana") && strings.Contains(strings.ToLower(body), "already bound") {
		t.Error("the page says why")
	}
	if _, ok := userByName(t, s, "eve"); ok {
		t.Error("an account came from a refused invite")
	}
	if res, _ := s.Get(t, b2, "/password"); res.StatusCode == http.StatusOK {
		t.Error("signed in after a refusal")
	}
	if count(t, s, "sso.refused") != 1 {
		t.Error("the refusal wasn't audited")
	}
	in, _ := s.App.Invites().Store().List(context.Background())
	states := map[string]string{}
	for _, i := range in {
		states[i.Email] = i.State
	}
	if states["eve@example.com"] != "pending" || states["dana@example.com"] != "used" {
		t.Errorf("states %v", states)
	}

	// The same invite works for subject 21 under a name nobody holds.
	p.SetUser(oidctest.User{Subject: "21", PreferredUsername: "eve"})
	if res, body := ssoRedeem(t, s, s.Client(), links[1]); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("redeem after the refusal: %d\n%s", res.StatusCode, body)
	}
	if u, ok := userByName(t, s, "eve"); !ok || u.Email != "eve@example.com" {
		t.Errorf("eve %+v", u)
	}

	// An invalid invite never reaches the provider.
	if res, _ := s.Get(t, s.Client(), "/invite/"+strings.Repeat("A", 43)+"/sso"); res.StatusCode != http.StatusGone {
		t.Errorf("sso start of an unknown invite: %d", res.StatusCode)
	}
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestInviteRedeemWhileSignedIn(t *testing.T) {
	s := testutil.NewServer(t)
	_, token, err := s.App.Invites().Store().Create(context.Background(), "new@example.com", auth.RoleReader, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	p := "/invite/" + token
	c := s.SignIn(t, s.CreateUser(t, "rita", auth.RoleReader).ID)
	res, body := s.Get(t, c, p)
	m := csrfField.FindStringSubmatch(body)
	if res.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("invite page while signed in: %d, csrf field %v", res.StatusCode, m != nil)
	}
	if res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("Referrer-Policy %q", res.Header.Get("Referrer-Policy"))
	}
	form := url.Values{"username": {"newbie"}, "password": {pw}}
	if res, _ := s.Post(t, c, p, form, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); res.StatusCode != http.StatusForbidden {
		t.Errorf("without the field: %d", res.StatusCode)
	}
	form.Set("csrf", m[1])
	if res, _ := s.Post(t, c, p, form, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); res.StatusCode != http.StatusSeeOther {
		t.Errorf("with the field: %d", res.StatusCode)
	}
}

func TestInviteAPINeedsCSRFToken(t *testing.T) {
	s := testutil.NewServer(t)
	c := admin(t, s)
	_, out, _ := invite(t, s, c, "new@example.com", "")
	for _, call := range []struct{ method, path string }{{"POST", "/api/admin/invites"}, {"DELETE", "/api/admin/invites/" + out.Invite.ID}} {
		req := s.Request(t, call.method, call.path, strings.NewReader(`{"email":"b@example.com"}`))
		req.Header.Set("Content-Type", "application/json")
		if res, _ := testutil.Do(t, c, req); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s without a token: %d", call.method, res.StatusCode)
		}
	}
	if in, _ := list(t, s, c); len(in) != 1 || in[0].State != "pending" {
		t.Errorf("a refused call changed %+v", in)
	}
}

// SSO redeem refuses an address another account has, and with no account at
// all (setup pending), and leaves the invite pending.
func TestInviteSSORefusals(t *testing.T) {
	p := oidctest.New(t)
	s := ssoServer(t, p)
	_, early, err := s.App.Invites().Store().Create(context.Background(), "early@example.com", auth.RoleReader, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	p.SetUser(oidctest.User{Subject: "30", PreferredUsername: "gus"})
	if res, _ := ssoRedeem(t, s, s.Client(), "/invite/"+early); res.StatusCode != http.StatusForbidden {
		t.Errorf("setup pending: %d", res.StatusCode)
	}
	if _, ok := userByName(t, s, "gus"); ok {
		t.Error("an account came before setup")
	}

	if _, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: "owner", Email: "shared@example.com"}, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	// The invite was made before the address belonged to anyone.
	_, tok, err := s.App.Invites().Store().Create(context.Background(), "shared@example.com", auth.RoleReader, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	res, _ := ssoRedeem(t, s, s.Client(), "/invite/"+tok)
	if res.StatusCode != http.StatusConflict {
		t.Errorf("address in use: %d", res.StatusCode)
	}
	if _, ok := userByName(t, s, "gus"); ok {
		t.Error("an account came from a refused invite")
	}
	in, _ := s.App.Invites().Store().List(context.Background())
	for _, i := range in {
		if i.State != "pending" {
			t.Errorf("%s is %s", i.Email, i.State)
		}
	}
}

// Review minor 4: the account's role comes from the claim.
func TestInviteRoleFromClaim(t *testing.T) {
	s := testutil.NewServer(t)
	_, token, err := s.App.Invites().Store().Create(context.Background(), "boss@example.com", auth.RoleAdmin, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := redeem(t, s, s.Client(), "/invite/"+token, "boss", pw); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("redeem: %d", res.StatusCode)
	}
	if u, _ := userByName(t, s, "boss"); u.Role != auth.RoleAdmin || u.Email != "boss@example.com" {
		t.Errorf("%+v", u)
	}
}
