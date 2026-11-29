package accounts_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

const newPW = "an entirely new passphrase"

var resetLink = regexp.MustCompile(`https://[^\s"]+/password/reset/[A-Za-z0-9_-]{43}`)

var forgotFrom atomic.Int32

// forgot posts the forgot-password form from c, from a client address of its
// own so the per-address budget doesn't interfere (the server must trust
// 127.0.0.1 as a proxy: see resetServer). A caller's mut may override it.
func forgot(t *testing.T, s *testutil.Server, c *http.Client, email string, mut ...func(*http.Request)) (*testutil.Response, string) {
	t.Helper()
	n := forgotFrom.Add(1)
	mut = append([]func(*http.Request){from("198.51.100." + strconv.Itoa(int(n%250)+1))}, mut...)
	res, body := s.Post(t, c, "/password/forgot", url.Values{"email": {email}}, mut...)
	s.App.Accounts().WaitResetWork() // the lookup and the mail run after the answer
	return res, body
}

func resetServer(t *testing.T, opts ...testutil.Option) *testutil.Server {
	t.Helper()
	return testutil.NewServer(t, append([]testutil.Option{testutil.Env("TRUSTED_PROXIES", "127.0.0.1/32,::1/128")}, opts...)...)
}

// resetPath is the path of the last reset link mailed.
func resetPath(t *testing.T, f *mail.Fake) string {
	t.Helper()
	sent := f.Sent()
	for i := len(sent) - 1; i >= 0; i-- {
		if l := resetLink.FindString(sent[i].Text); l != "" {
			return mustParse(t, l).Path
		}
	}
	t.Fatal("no reset link was mailed")
	return ""
}

func doReset(t *testing.T, s *testutil.Server, c *http.Client, path, fresh, confirm string) (*testutil.Response, string) {
	t.Helper()
	return s.Post(t, c, path, url.Values{"new": {fresh}, "confirm": {confirm}})
}

func countTo(f *mail.Fake, addr string) int {
	n := 0
	for _, m := range f.Sent() {
		if len(m.To) == 1 && m.To[0] == addr {
			n++
		}
	}
	return n
}

// Review focus 3: the answer to the forgot form is the same for an unknown
// address, an account without a password, a disabled account and a real one,
// and mail goes only to the real one.
func TestForgotPasswordUniform(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	if _, err := s.App.Accounts().Store().CreateUser(context.Background(),
		accounts.NewUser{Username: "sso", Email: "sso@example.com", EmailVerified: true}, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	off := createUser(t, s, "off", "off@example.com", auth.RoleReader)
	if err := s.App.Accounts().Store().Disable(context.Background(), off.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}

	type answer struct {
		status int
		body   string
	}
	var got []answer
	for _, email := range []string{"nobody@example.com", "sso@example.com", "off@example.com", "ann@example.com", "  ANN@Example.com ", "not an address", ""} {
		res, body := forgot(t, s, s.Client(), email)
		got = append(got, answer{res.StatusCode, body})
		if res.Header.Get("Location") != "" || len(res.Cookies()) != 0 {
			t.Errorf("%q: redirect or cookie differs: %q %v", email, res.Header.Get("Location"), res.Cookies())
		}
	}
	for i, a := range got {
		if a.status != http.StatusOK || a != got[0] {
			t.Errorf("answer %d differs from the first: %d", i, a.status)
		}
	}
	if !strings.Contains(got[0].body, "If an account with a password uses that address, a reset link is on its way.") {
		t.Errorf("answer lacks the notice:\n%s", got[0].body)
	}

	// ann was asked twice (plain and padded, upper-cased); the second is
	// within her budget of three an hour.
	if n := len(f.Sent()); n != 2 || countTo(f, "ann@example.com") != 2 {
		t.Fatalf("%d messages sent, %d to ann", n, countTo(f, "ann@example.com"))
	}
	m := f.Sent()[0]
	if !strings.Contains(m.Subject, "Reset your Lookout password") || resetLink.FindString(m.Text) == "" {
		t.Errorf("reset mail: %q\n%s", m.Subject, m.Text)
	}
	if n := countAudit(t, s, "auth.reset_requested"); n != len(got) {
		t.Errorf("%d auth.reset_requested rows for %d requests", n, len(got))
	}
	if n := countAudit(t, s, "auth.reset_sent"); n != 2 {
		t.Errorf("%d auth.reset_sent rows", n)
	}
	// No audit row names an address, and the request rows have no target.
	var withAt, withTarget int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM audit_log WHERE details LIKE '%@%' OR ip LIKE '%@%'`).Scan(&withAt); err != nil {
		t.Fatal(err)
	}
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM audit_log WHERE action = 'auth.reset_requested' AND (target IS NOT NULL OR details != '{}')`).Scan(&withTarget); err != nil {
		t.Fatal(err)
	}
	if withAt != 0 || withTarget != 0 {
		t.Errorf("audit rows leak: %d with an address, %d requests with a target or details", withAt, withTarget)
	}
}

func TestForgotPasswordLimits(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)

	// Three an hour per address: the fourth gets the same page and no mail.
	var first string
	for i := 0; i < 4; i++ {
		res, body := forgot(t, s, s.Client(), "ann@example.com", from("203.0.113.7"))
		if i == 0 {
			first = body
		}
		if res.StatusCode != http.StatusOK || body != first {
			t.Fatalf("request %d: %d", i, res.StatusCode)
		}
	}
	if n := len(f.Sent()); n != 3 {
		t.Errorf("%d mails for 4 requests", n)
	}
	// Five per 15 minutes per client address; the fourth above counts.
	if res, _ := forgot(t, s, s.Client(), "x1@example.com", from("203.0.113.7")); res.StatusCode != http.StatusOK {
		t.Errorf("fifth: %d", res.StatusCode)
	}
	res, _ := forgot(t, s, s.Client(), "x2@example.com", from("203.0.113.7"))
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Errorf("sixth from one address: %d", res.StatusCode)
	}
	if res, _ := forgot(t, s, s.Client(), "x2@example.com", from("203.0.113.8")); res.StatusCode != http.StatusOK {
		t.Errorf("another address: %d", res.StatusCode)
	}
}

func TestForgotPasswordMailDisabled(t *testing.T) {
	s := testutil.NewServer(t)
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	res, body := s.Get(t, s.Client(), "/password/forgot")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "unavailable") || strings.Contains(body, `name="email"`) {
		t.Errorf("page: %d\n%s", res.StatusCode, body)
	}
	res, body = forgot(t, s, s.Client(), "ann@example.com")
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Ask an admin") {
		t.Errorf("post: %d", res.StatusCode)
	}
	var n int
	if err := s.App.DB().R.QueryRow(`SELECT count(*) FROM auth_challenges`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d challenges with mail disabled", n)
	}
	if _, body := s.Get(t, s.Client(), "/login"); strings.Contains(body, "/password/forgot") {
		t.Error("the sign-in page offers reset without mail")
	}
}

func TestLoginOffersResetWithMail(t *testing.T) {
	s := testutil.NewServer(t, testutil.WithMail(&mail.Fake{}))
	_, body := s.Get(t, s.Client(), "/login")
	if !strings.Contains(body, `href="/password/forgot"`) {
		t.Error("no forgot-password link")
	}
}

func TestResetTokenSingleUseAndTTL(t *testing.T) {
	f := &mail.Fake{}
	clock := testutil.NewClock()
	s := resetServer(t, testutil.WithMail(f), testutil.WithClock(clock.Now))
	ann := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()

	forgot(t, s, c, "ann@example.com")
	path := resetPath(t, f)
	if res, body := s.Get(t, c, path); res.StatusCode != http.StatusOK || !strings.Contains(body, `name="new"`) {
		t.Fatalf("reset page: %d", res.StatusCode)
	}
	res, _ := doReset(t, s, c, path, newPW, newPW)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login?reset=1" {
		t.Fatalf("reset: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if signedIn(t, s, c) {
		t.Error("a reset signed the browser in")
	}
	if _, body := s.Get(t, c, "/login?reset=1"); !strings.Contains(body, "Password changed") {
		t.Error("sign-in page doesn't say the password changed")
	}
	// Used once: the link is dead, whether read or posted.
	if res, _ := s.Get(t, c, path); res.StatusCode != http.StatusGone {
		t.Errorf("used link GET: %d", res.StatusCode)
	}
	if res, _ := doReset(t, s, c, path, "yet another passphrase", "yet another passphrase"); res.StatusCode != http.StatusGone {
		t.Errorf("used link POST: %d", res.StatusCode)
	}
	if res, _ := login(t, s, s.Client(), "ann", newPW); res.StatusCode != http.StatusSeeOther {
		t.Errorf("sign-in with the new password: %d", res.StatusCode)
	}
	if res, _ := login(t, s, s.Client(), "ann", pw); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("sign-in with the old password: %d", res.StatusCode)
	}
	if u, _ := s.App.Accounts().Store().UserByID(context.Background(), ann.ID); u.MustChangePassword {
		t.Error("the new password is marked temporary")
	}
	if n := countAudit(t, s, "user.password_reset"); n != 1 {
		t.Errorf("%d user.password_reset rows", n)
	}

	// Thirty minutes exactly still works; one second more does not. Two links
	// are made at once, so the first to be used also ends the other.
	forgot(t, s, c, "ann@example.com")
	soon := resetPath(t, f)
	forgot(t, s, c, "ann@example.com")
	late := resetPath(t, f)
	clock.Advance(30*time.Minute + time.Second)
	for _, p := range []string{soon, late} {
		if res, _ := s.Get(t, c, p); res.StatusCode != http.StatusGone {
			t.Errorf("expired link GET: %d", res.StatusCode)
		}
		if res, _ := doReset(t, s, c, p, newPW+"2", newPW+"2"); res.StatusCode != http.StatusGone {
			t.Errorf("expired link POST: %d", res.StatusCode)
		}
	}
	if res, _ := login(t, s, s.Client(), "ann", newPW); res.StatusCode != http.StatusSeeOther {
		t.Errorf("an expired link changed the password: %d", res.StatusCode)
	}

	// (bob's own budget: ann's hourly three are spent.)
	createUser(t, s, "bob", "bob@example.com", auth.RoleReader)
	forgot(t, s, c, "bob@example.com")
	a := resetPath(t, f)
	forgot(t, s, c, "bob@example.com")
	b := resetPath(t, f)
	clock.Advance(29*time.Minute + 59*time.Second)
	if res, _ := doReset(t, s, c, a, newPW+"3", newPW+"3"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("link just inside its half hour: %d", res.StatusCode)
	}
	if res, _ := s.Get(t, c, b); res.StatusCode != http.StatusGone {
		t.Errorf("the other link after a reset: %d", res.StatusCode)
	}
}

func TestResetFormRefusals(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()
	forgot(t, s, c, "ann@example.com")
	path := resetPath(t, f)

	if res, body := doReset(t, s, c, path, newPW, newPW+"x"); res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "match") {
		t.Errorf("mismatch: %d", res.StatusCode)
	}
	if res, _ := doReset(t, s, c, path, "short", "short"); res.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("short: %d", res.StatusCode)
	}
	// A refused form leaves the link usable.
	if res, _ := doReset(t, s, c, path, newPW, newPW); res.StatusCode != http.StatusSeeOther {
		t.Errorf("after refusals: %d", res.StatusCode)
	}
	for _, p := range []string{"/password/reset/short", "/password/reset/" + strings.Repeat("A", 43)} {
		if res, _ := s.Get(t, c, p); res.StatusCode != http.StatusGone {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

// A link made before the account was disabled, or lost its password, does
// nothing, and the password stays.
func TestResetLinkOfDisabledAccount(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	ann := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()
	forgot(t, s, c, "ann@example.com")
	path := resetPath(t, f)
	if err := s.App.Accounts().Store().Disable(context.Background(), ann.ID, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	if res, _ := doReset(t, s, c, path, newPW, newPW); res.StatusCode != http.StatusGone {
		t.Errorf("disabled account: %d", res.StatusCode)
	}
	u, _ := s.App.Accounts().Store().UserByID(context.Background(), ann.ID)
	if ok, _, _ := auth.VerifyPassword(context.Background(), u.PasswordHash, pw); !ok {
		t.Error("the password changed")
	}
}

func TestResetRevokesSessions(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	ann := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	other := s.Client()
	if res, _ := login(t, s, other, "ann", pw); res.StatusCode != http.StatusSeeOther || !signedIn(t, s, other) {
		t.Fatalf("sign-in: %d", res.StatusCode)
	}
	forgot(t, s, s.Client(), "ann@example.com")
	if res, _ := doReset(t, s, s.Client(), resetPath(t, f), newPW, newPW); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset: %d", res.StatusCode)
	}
	if signedIn(t, s, other) {
		t.Error("an existing session survived the reset")
	}
	if n := sessionCount(t, s, ann.ID); n != 0 {
		t.Errorf("%d sessions left", n)
	}
	// The confirmation notice went to ann, and carries no secret.
	var notice *mail.Message
	for _, m := range f.Sent() {
		if strings.Contains(m.Subject, "password was changed") {
			notice = &m
		}
	}
	if notice == nil || notice.To[0] != "ann@example.com" || strings.Contains(notice.Text, "/password/reset/") {
		t.Errorf("confirmation notice: %+v", notice)
	}
}

func TestResetKeepsMFA(t *testing.T) {
	f := &mail.Fake{}
	e := newEnv(t, testutil.WithMail(f), testutil.Env("REQUIRE_MFA", "all"))
	ann := createUser(t, e.s, "ann", "ann@example.com", auth.RoleReader)
	c := e.signIn("ann")
	secret, _ := e.setupTOTP(c, nil)

	forgot(t, e.s, e.s.Client(), "ann@example.com")
	br := e.s.Client()
	if res, _ := doReset(t, e.s, br, resetPath(t, f), newPW, newPW); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reset: %d", res.StatusCode)
	}
	if e.in(br) || e.in(c) {
		t.Fatal("signed in after a reset")
	}
	if !factorsOf(t, e.s, ann.ID).Any() {
		t.Fatal("the reset removed the second factor")
	}
	// The new password alone gets no session: the second step is asked for.
	c2 := e.s.Client()
	res, _ := e.s.Post(t, c2, "/login", url.Values{"username": {"ann"}, "password": {newPW}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login/2fa" || e.in(c2) {
		t.Fatalf("sign-in after a reset: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.secondStep(c2, "totp", e.code(secret)); res.StatusCode != http.StatusSeeOther || !e.in(c2) {
		t.Errorf("second step: %d", res.StatusCode)
	}
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// A browser with a live session posts the public forms too: the pages carry
// its CSRF token, and without it the router answers 403.
func TestResetWhileSignedIn(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	ann := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.SignIn(t, ann.ID)

	_, body := s.Get(t, c, "/password/forgot")
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the forgot page has no csrf field:\n%s", body)
	}
	res, _ := s.Post(t, c, "/password/forgot", url.Values{"email": {"ann@example.com"}, "csrf": {m[1]}}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	s.App.Accounts().WaitResetWork()
	if res.StatusCode != http.StatusOK || len(f.Sent()) != 1 {
		t.Fatalf("forgot with the field: %d, %d mails", res.StatusCode, len(f.Sent()))
	}
	// Without the token the session makes the post a 403.
	if res, _ := s.Post(t, c, "/password/forgot", url.Values{"email": {"ann@example.com"}}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); res.StatusCode != http.StatusForbidden {
		t.Errorf("forgot without a token: %d", res.StatusCode)
	}

	path := resetPath(t, f)
	res, body = s.Get(t, c, path)
	if m = csrfField.FindStringSubmatch(body); res.StatusCode != http.StatusOK || m == nil {
		t.Fatalf("the reset page has no csrf field: %d", res.StatusCode)
	}
	if res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("Referrer-Policy %q", res.Header.Get("Referrer-Policy"))
	}
	res, _ = s.Post(t, c, path, url.Values{"new": {newPW}, "confirm": {newPW}, "csrf": {m[1]}}, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login?reset=1" {
		t.Fatalf("reset while signed in: %d", res.StatusCode)
	}
}

// An email change takes the pending reset links with it.
func TestRevokeResetChallenges(t *testing.T) {
	f := &mail.Fake{}
	s := resetServer(t, testutil.WithMail(f))
	ann := createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()
	forgot(t, s, c, "ann@example.com")
	path := resetPath(t, f)
	err := s.App.DB().Tx(context.Background(), func(tx *sql.Tx) error {
		return s.App.Accounts().Store().RevokeResetChallengesTx(context.Background(), tx, ann.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := s.Get(t, c, path); res.StatusCode != http.StatusGone {
		t.Errorf("link after the revoke: %d", res.StatusCode)
	}
}

// Once Run is shutting down, a forgot request gets its answer and no work
// starts: nothing is mailed, nothing panics.
func TestForgotAfterRunStops(t *testing.T) {
	f := &mail.Fake{}
	logs := &testutil.LogBuffer{}
	s := resetServer(t, testutil.WithMail(f), testutil.LogTo(logs))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.App.Accounts().Run(ctx) }()
	cancel()
	<-done

	res, body := forgot(t, s, s.Client(), "ann@example.com")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "a reset link is on its way") {
		t.Fatalf("answer: %d", res.StatusCode)
	}
	if n := len(f.Sent()); n != 0 {
		t.Errorf("%d mails after shutdown began", n)
	}
	if !strings.Contains(logs.String(), "password reset work dropped: shutting down") {
		t.Error("the dropped work wasn't logged")
	}
}
