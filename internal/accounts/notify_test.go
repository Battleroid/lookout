package accounts_test

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestNewSigninNotice(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	createUser(t, s, "bob", "", auth.RoleReader)

	res, _ := login(t, s, s.Client(), "ann", pw)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", res.StatusCode)
	}
	sent := f.Sent()
	if len(sent) != 1 {
		t.Fatalf("%d messages sent", len(sent))
	}
	m := sent[0]
	if len(m.To) != 1 || m.To[0] != "ann@example.com" {
		t.Errorf("to %v", m.To)
	}
	if !strings.Contains(m.Subject, "New sign-in") {
		t.Errorf("subject %q", m.Subject)
	}
	for _, want := range []string{"127.0.0.1", "password"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, m.Text)
		}
	}

	// No address on file: nothing sent, and the sign-in still works.
	c := s.Client()
	res, _ = login(t, s, c, "bob", pw)
	if res.StatusCode != http.StatusSeeOther || !signedIn(t, s, c) {
		t.Fatalf("login without an email: %d", res.StatusCode)
	}
	if n := len(f.Sent()); n != 1 {
		t.Errorf("%d messages after a sign-in without an email", n)
	}
}

// A failing mail server never fails a sign-in.
func TestSigninSurvivesMailFailure(t *testing.T) {
	f := &mail.Fake{}
	f.FailWith(mail.ErrQueueFull)
	s := testutil.NewServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	c := s.Client()
	login(t, s, c, "ann", pw)
	if !signedIn(t, s, c) {
		t.Fatal("not signed in")
	}
}

func TestLinkUsesBaseURL(t *testing.T) {
	f := &mail.Fake{}
	s := testutil.NewServer(t, testutil.WithMail(f))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	login(t, s, s.Client(), "ann", pw, "next", "/")

	// the same sign-in again, with a forged Host
	form := url.Values{"username": {"ann"}, "password": {pw}}
	res, _ := s.Post(t, s.Client(), "/login", form, func(r *http.Request) { r.Host = "evil.com" })
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", res.StatusCode)
	}
	sent := f.Sent()
	if len(sent) != 2 {
		t.Fatalf("%d messages", len(sent))
	}
	for _, m := range sent {
		if strings.Contains(m.Text+m.HTML, "evil.com") || !strings.Contains(m.Text, s.URL+"/") {
			t.Errorf("link not built from BaseURL:\n%s", m.Text)
		}
	}
}

// slowSender holds every Send for d, after saying it started.
type slowSender struct {
	mail.Fake
	d       time.Duration
	once    sync.Once
	started chan struct{}
}

func (s *slowSender) Send(ctx context.Context, m mail.Message) error {
	s.once.Do(func() { close(s.started) })
	select {
	case <-time.After(s.d):
	case <-ctx.Done():
	}
	return s.Fake.Send(ctx, m)
}

func TestMailNeverBlocksTx(t *testing.T) {
	slow := &slowSender{d: 2 * time.Second, started: make(chan struct{})}
	s := testutil.NewServer(t, testutil.WithMail(slow))
	createUser(t, s, "ann", "ann@example.com", auth.RoleReader)
	done := make(chan struct{})
	go func() {
		defer close(done)
		login(t, s, s.Client(), "ann", pw)
	}()
	select {
	case <-slow.started:
	case <-time.After(10 * time.Second):
		t.Fatal("mail was never sent")
	}
	start := time.Now()
	err := s.App.DB().Tx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`UPDATE users SET must_change_password = 0 WHERE username = 'ann'`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("a write waited %v while mail was being sent", d)
	}
	<-done
}
