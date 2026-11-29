package app

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/web"
)

var testSecret = []byte(strings.Repeat("k", 32))

func newApp(t *testing.T) *App {
	t.Helper()
	a, err := New(config.Config{BaseURL: "https://l.example", SecretKey: testSecret}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestHomePage(t *testing.T) {
	rec := get(newApp(t).Handler(), "/")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`class="pb`, "Lookout", "Read-only observability", "/static/vendor/patchbay/patchbay.css?v=", "/static/js/app.js?v=", "pb-empty", "pb-themeswitch"} {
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
		if r.Access != web.AccessPublic {
			t.Errorf("route %q: unexpected access %d in M1", r.Pattern, r.Access)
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
		_, err := New(config.Config{BaseURL: "https://l.example", SecretKey: testSecret, TrustedProxies: []netip.Prefix{netip.MustParsePrefix(tc.cidr)}}, slog.New(slog.NewTextHandler(&buf, nil)))
		if err != nil {
			t.Fatal(err)
		}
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

func TestStaticThroughApp(t *testing.T) {
	rec := get(newApp(t).Handler(), "/static/css/app.css")
	if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("static: %d", rec.Code)
	}
}
