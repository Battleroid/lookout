package app

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/version"
	"github.com/Battleroid/lookout/internal/web"
)

func newApp(t *testing.T) *App {
	t.Helper()
	a, err := New(config.Config{BaseURL: "https://l.example"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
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
	for _, want := range []string{`class="pb`, "Lookout", "lookout " + version.Version, version.Short(), "Read-only observability", "/static/vendor/patchbay/patchbay.css?v=", "/static/js/app.js?v=", "pb-empty", "pb-themeswitch"} {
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
	if !strings.Contains(rec.Body.String(), "pb-empty") {
		t.Error("404 page lacks the EmptyState")
	}
}

func TestStaticThroughApp(t *testing.T) {
	rec := get(newApp(t).Handler(), "/static/css/app.css")
	if rec.Code != 200 || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("static: %d", rec.Code)
	}
}
