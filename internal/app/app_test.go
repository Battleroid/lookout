package app

import (
	"bytes"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/web"
)

var testSecret = []byte(strings.Repeat("k", 32))

func newApp(t *testing.T) *App {
	t.Helper()
	a, err := New(config.Config{BaseURL: "https://l.example", SecretKey: testSecret, DataDir: t.TempDir()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestHomeRequiresSignIn(t *testing.T) {
	rec := get(newApp(t).Handler(), "/")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?next=%2F" {
		t.Fatalf("signed out: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHomePage(t *testing.T) {
	a := newApp(t)
	u, err := a.Accounts().Store().CreateUser(t.Context(), accounts.NewUser{Username: "ann"}, accounts.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := a.DB().Tx(t.Context(), func(tx *sql.Tx) error {
		var err error
		raw, err = a.Accounts().Sessions().Create(t.Context(), tx, u.ID, "", "test", "password")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: accounts.SessionCookie, Value: raw})
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`class="pb`, "Lookout", "Read-only observability", "/static/vendor/patchbay/patchbay.css?v=", "/static/js/app.js?v=", "pb-themeswitch"} {
		if !strings.Contains(body, want) {
			t.Errorf("home page lacks %q", want)
		}
	}
}

func TestEveryRouteDeclaresAccess(t *testing.T) {
	routes := newApp(t).Routes()
	if len(routes) == 0 {
		t.Fatal("no routes")
	}
	for _, r := range routes {
		if r.Access == 0 {
			t.Errorf("route %q has no access", r.Pattern)
		}
		_, path, _ := strings.Cut(r.Pattern, " ") // the pattern's method, whatever it is
		if r.Access == web.AccessAdmin && !strings.Contains(r.Pattern, " /api/admin/") && !strings.HasPrefix(path, "/admin") {
			t.Errorf("route %q: admin access outside /admin and /api/admin", r.Pattern)
		}
	}
}

// publicRoutes is every route reachable without signing in. Adding a public
// route means adding it here, on purpose.
var publicRoutes = []string{
	"/",
	"GET /invite/{token}",
	"GET /invite/{token}/sso",
	"GET /login",
	"GET /login/2fa",
	"GET /login/sso",
	"GET /login/sso/callback",
	"GET /password/forgot",
	"GET /password/reset/{token}",
	"GET /setup",
	"GET /static/",
	"POST /invite/{token}",
	"POST /login",
	"POST /login/2fa",
	"POST /login/2fa/passkey/begin",
	"POST /login/2fa/passkey/finish",
	"POST /login/passkey/begin",
	"POST /login/passkey/finish",
	"POST /password/forgot",
	"POST /password/reset/{token}",
	"POST /setup",
}

func TestPublicRoutesAreListed(t *testing.T) {
	want := map[string]bool{}
	for _, p := range publicRoutes {
		want[p] = true
	}
	got := map[string]bool{}
	for _, r := range newApp(t).Routes() {
		if r.Access != web.AccessPublic {
			continue
		}
		got[r.Pattern] = true
		if !want[r.Pattern] {
			t.Errorf("public route %q is not on the allowlist", r.Pattern)
		}
	}
	for p := range want {
		if !got[p] {
			t.Errorf("allowlisted public route %q is not registered", p)
		}
	}
}

func TestHealthz(t *testing.T) {
	a := newApp(t)
	rec := get(a.InternalHandler(), "/healthz")
	if rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Body.String())
	}
	if rec := get(a.InternalHandler(), "/"); rec.Code != 404 {
		t.Fatalf("internal /: %d", rec.Code)
	}
}

func TestNotFoundPage(t *testing.T) {
	rec := get(newApp(t).Handler(), "/missing")
	if rec.Code != 404 {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "pb-auth__card") {
		t.Error("404 page lacks the auth card")
	}
}

func TestAPINotFoundIsJSON(t *testing.T) {
	rec := get(newApp(t).Handler(), "/api/nope")
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Body.String(), `"not_found"`) {
		t.Errorf("body %q", rec.Body.String())
	}
}

func TestTrustAllProxiesWarns(t *testing.T) {
	for _, tc := range []struct {
		cidr string
		warn bool
	}{{"0.0.0.0/0", true}, {"::/0", true}, {"10.0.0.0/8", false}} {
		var buf bytes.Buffer
		a, err := New(config.Config{BaseURL: "https://l.example", SecretKey: testSecret, DataDir: t.TempDir(), TrustedProxies: []netip.Prefix{netip.MustParsePrefix(tc.cidr)}}, slog.New(slog.NewTextHandler(&buf, nil)))
		if err != nil {
			t.Fatal(err)
		}
		_ = a.Close()
		if got := strings.Contains(buf.String(), "trusts every address"); got != tc.warn {
			t.Errorf("%s: warned %v, want %v: %q", tc.cidr, got, tc.warn, buf.String())
		}
	}
}

func TestShortSecretRefused(t *testing.T) {
	if _, err := New(config.Config{BaseURL: "https://l.example", SecretKey: []byte("short")}, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("short secret accepted")
	}
}

// The data directory is private and the database files are owner-only, from
// the first start (the process umask is restricted before the database opens).
func TestDatabasePermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	a, err := New(config.Config{BaseURL: "https://l.example", SecretKey: testSecret, DataDir: dir}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	// Force a write so the -wal and -shm files exist.
	if _, err := a.Accounts().Store().CreateUser(t.Context(), accounts.NewUser{Username: "ann"}, accounts.Actor{}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("data dir: %v %v", fi, err)
	}
	for _, name := range []string{"lookout.db", "lookout.db-wal", "lookout.db-shm"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v, want 0600", name, fi.Mode().Perm())
		}
	}
}

func TestStaticThroughApp(t *testing.T) {
	rec := get(newApp(t).Handler(), "/static/css/app.css")
	if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("static: %d", rec.Code)
	}
}

func TestStopStreams(t *testing.T) {
	a := newApp(t)
	if a.streams.Err() != nil {
		t.Fatal("streams stopped before shutdown")
	}
	a.StopStreams()
	if a.streams.Err() == nil {
		t.Fatal("StopStreams left the tails' context open")
	}
}
