// Package testutil starts a full Lookout app over TLS for integration tests.
package testutil

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/app"
	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/fakes"
	"github.com/Battleroid/lookout/internal/mail"
	"github.com/Battleroid/lookout/internal/web"
)

// SecretKey is the LOOKOUT_SECRET_KEY every test server uses.
var SecretKey = strings.Repeat("t", 32)

// Server is a running test instance over TLS (the session cookie is Secure
// and __Host- prefixed).
type Server struct {
	App      *app.App
	URL      string
	Internal *httptest.Server // the internal listener
	DataDir  string

	srv    *httptest.Server
	csrf   *web.CSRF
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// Option adjusts the server before it starts.
type Option func(*setup)

type setup struct {
	env   map[string]string
	logw  io.Writer
	clock func() time.Time
	mail  mail.Sender
	base  string
	oidc  *http.Client
}

// Env sets a LOOKOUT_* variable (without the prefix), e.g. Env("REQUIRE_MFA", "all").
func Env(k, v string) Option { return func(s *setup) { s.env["LOOKOUT_"+k] = v } }

// LogTo sends the server's log to w (which must be safe for concurrent writes).
func LogTo(w io.Writer) Option { return func(s *setup) { s.logw = w } }

// WithClock replaces the clock sessions and the setup token use.
func WithClock(now func() time.Time) Option { return func(s *setup) { s.clock = now } }

// WithMail sends the app's mail to m (a *mail.Fake), with no queue.
func WithMail(m mail.Sender) Option { return func(s *setup) { s.mail = m } }

// OIDCClient is the HTTP client the app uses to reach the OIDC provider (the
// stub's own, which trusts its certificate).
func OIDCClient(c *http.Client) Option { return func(s *setup) { s.oidc = c } }

// BaseURL sets LOOKOUT_BASE_URL (and so the WebAuthn RP ID and origin) to u
// instead of the test listener's address, which is an IP and can't name a
// passkey relying party. The server still answers at Server.URL.
func BaseURL(u string) Option { return func(s *setup) { s.base = u } }

// FakeSources points the app's sources at the synthetic world: Docker,
// Prometheus and Alertmanager fakes, a manifest directory and a Caddyfile.
// It returns the option and the world, so a test can change it.
func FakeSources(t testing.TB) (Option, *fakes.World) {
	t.Helper()
	w := fakes.New()
	d, p, _, a := w.Handlers()
	ds, ps, as := httptest.NewServer(d), httptest.NewServer(p), httptest.NewServer(a)
	t.Cleanup(func() { ds.CloseClientConnections(); ds.Close(); ps.Close(); as.Close() })
	md := t.TempDir()
	if err := w.WriteManifestDir(md); err != nil {
		t.Fatal(err)
	}
	cf := filepath.Join(t.TempDir(), "Caddyfile")
	if err := fakes.WriteCaddyfile(cf); err != nil {
		t.Fatal(err)
	}
	return func(s *setup) {
		s.env["LOOKOUT_DOCKER_HOST"] = "tcp://" + strings.TrimPrefix(ds.URL, "http://")
		s.env["LOOKOUT_PROMETHEUS_URL"] = ps.URL
		s.env["LOOKOUT_ALERTMANAGER_URL"] = as.URL
		s.env["LOOKOUT_MANIFEST_DIR"] = md
		s.env["LOOKOUT_CADDYFILE"] = cf
	}, w
}

// LogBuffer is a concurrency-safe log sink.
type LogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

// Write implements io.Writer.
func (l *LogBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// String is everything logged so far.
func (l *LogBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Clock is a movable clock for WithClock.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts at the current time.
func NewClock() *Clock { return &Clock{t: time.Now()} }

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// NewServer starts an instance with a temp data dir (Env("DATA_DIR", dir)
// reuses one, for restart tests). Two-factor sign-in is off unless a test
// sets LOOKOUT_REQUIRE_MFA.
func NewServer(t testing.TB, opts ...Option) *Server {
	t.Helper()
	s := &setup{env: map[string]string{
		"LOOKOUT_SECRET_KEY":  SecretKey,
		"LOOKOUT_DATA_DIR":    t.TempDir(),
		"LOOKOUT_REQUIRE_MFA": "off",
		// Hermetic: never the real Docker socket. Other sources stay unset;
		// FakeSources points them at the synthetic world.
		"LOOKOUT_DOCKER_HOST": "tcp://127.0.0.1:1",
	}}
	for _, o := range opts {
		o(s)
	}
	var h atomic.Value // http.Handler, set once the app exists
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Load().(http.Handler).ServeHTTP(w, r)
	}))
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s.env["LOOKOUT_BASE_URL"] = ts.URL
	if s.base != "" {
		s.env["LOOKOUT_BASE_URL"] = s.base
	}
	cfg, err := config.Load(func(k string) string { return s.env[k] })
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	logw := io.Discard
	if os.Getenv("LOOKOUT_TEST_LOG") != "" {
		logw = os.Stderr
	}
	if s.logw != nil {
		logw = s.logw
	}
	log := slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var appOpts []app.Option
	if s.clock != nil {
		appOpts = append(appOpts, app.WithClock(s.clock))
	}
	if s.mail != nil {
		appOpts = append(appOpts, app.WithMail(s.mail))
	}
	if s.oidc != nil {
		appOpts = append(appOpts, app.WithOIDCClient(s.oidc))
	}
	a, err := app.New(cfg, log, appOpts...)
	if err != nil {
		t.Fatalf("app: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The setup token is made before the test starts, so a test can read it
	// without racing Run (which finds a fresh file and leaves it).
	if err := a.Accounts().EnsureSetupToken(ctx); err != nil {
		t.Fatalf("setup token: %v", err)
	}
	srv := &Server{App: a, URL: ts.URL, DataDir: cfg.DataDir, srv: ts, csrf: web.NewCSRF(cfg.SecretKey), cancel: cancel, done: make(chan struct{})}
	go func() { defer close(srv.done); a.Run(ctx) }()
	t.Cleanup(srv.Close)
	h.Store(a.Handler())
	srv.Internal = httptest.NewServer(a.InternalHandler())
	t.Cleanup(srv.Internal.Close)
	return srv
}

// Close stops the app's background work and closes its database. Tests call
// it to restart on the same data dir; cleanup calls it too.
func (s *Server) Close() {
	s.once.Do(func() {
		s.cancel()
		<-s.done
		_ = s.App.Close()
	})
}

// Client returns an HTTPS client with its own cookie jar (one browser) that
// does not follow redirects.
func (s *Server) Client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport:     s.srv.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Request builds a request to path with same-origin headers, as a browser
// sends them.
func (s *Server) Request(t testing.TB, method, path string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, s.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", s.URL)
	return req
}

// Response is a fully read response: its body is already closed.
type Response struct {
	StatusCode int
	Header     http.Header
}

// Cookies are the cookies the response set.
func (r *Response) Cookies() []*http.Cookie { return (&http.Response{Header: r.Header}).Cookies() }

// Do sends req with c and returns the response and body.
func Do(t testing.TB, c *http.Client, req *http.Request) (*Response, string) {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return &Response{StatusCode: res.StatusCode, Header: res.Header}, string(b)
}

// Get fetches path with c.
func (s *Server) Get(t testing.TB, c *http.Client, path string) (*Response, string) {
	t.Helper()
	return Do(t, c, s.Request(t, "GET", path, nil))
}

// Post sends form to path with c. When c holds a session cookie, the request
// carries that session's CSRF token, as the page's own forms do.
func (s *Server) Post(t testing.TB, c *http.Client, path string, form url.Values, mut ...func(*http.Request)) (*Response, string) {
	t.Helper()
	req := s.Request(t, "POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if tok := s.CSRFToken(c); tok != "" {
		req.Header.Set("X-CSRF-Token", tok)
	}
	for _, m := range mut {
		m(req)
	}
	return Do(t, c, req)
}

// Cookie returns c's session cookie value ("" when it has none).
func (s *Server) Cookie(c *http.Client) string {
	u, _ := url.Parse(s.URL)
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == accounts.SessionCookie {
			return ck.Value
		}
	}
	return ""
}

// CSRFToken is the CSRF token of c's session, or "" when c has none.
func (s *Server) CSRFToken(c *http.Client) string {
	raw := s.Cookie(c)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return s.csrf.Token(hex.EncodeToString(sum[:]))
}

// CreateUser makes an account without a password (fast: no Argon2).
func (s *Server) CreateUser(t testing.TB, username, role string) accounts.User {
	t.Helper()
	u, err := s.App.Accounts().Store().CreateUser(context.Background(), accounts.NewUser{Username: username, Role: role}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// SignIn returns a client signed in as uid, with a password session made
// directly in the database (no password hashing).
func (s *Server) SignIn(t testing.TB, uid string) *http.Client {
	t.Helper()
	var raw string
	err := s.App.DB().Tx(context.Background(), func(tx *sql.Tx) error {
		var err error
		raw, err = s.App.Accounts().Sessions().Create(context.Background(), tx, uid, "", "test", auth.MethodPassword)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	c := s.Client()
	u, _ := url.Parse(s.URL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: accounts.SessionCookie, Value: raw, Path: "/", Secure: true}})
	return c
}
