package web

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic")
		}
	}()
	f()
}

func TestRouterPanicsOnUnsetAccess(t *testing.T) {
	r := NewRouter(discard(), "", false, RouterOptions{})
	mustPanic(t, func() { r.Handle(Route{Pattern: "GET /x", Handler: http.HandlerFunc(ok)}) })
}

func TestRouterPanicsOnDuplicate(t *testing.T) {
	r := NewRouter(discard(), "", false, RouterOptions{})
	rt := Route{Pattern: "GET /x", Access: AccessPublic, Handler: http.HandlerFunc(ok)}
	r.Handle(rt)
	mustPanic(t, func() { r.Handle(rt) })
}

func TestCSP(t *testing.T) {
	want := "default-src 'none'; script-src https://l.example/static/; style-src https://l.example/static/; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := NewCSP("https://l.example"); got != want {
		t.Fatalf("CSP\n got %s\nwant %s", got, want)
	}
}

func get(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestSecurityHeaders(t *testing.T) {
	for _, tc := range []struct {
		origin string
		hsts   bool
	}{{"https://l.example", true}, {"http://127.0.0.1:8080", false}} {
		csp := NewCSP(tc.origin)
		r := NewRouter(discard(), csp, tc.hsts, RouterOptions{})
		r.Handle(Route{Pattern: "GET /{$}", Access: AccessPublic, Handler: http.HandlerFunc(ok)})
		h := get(r, "/").Header()
		for k, v := range map[string]string{
			"Content-Security-Policy":    csp,
			"X-Content-Type-Options":     "nosniff",
			"Referrer-Policy":            "same-origin",
			"X-Frame-Options":            "DENY",
			"Cross-Origin-Opener-Policy": "same-origin",
		} {
			if h.Get(k) != v {
				t.Errorf("%s: %s = %q, want %q", tc.origin, k, h.Get(k), v)
			}
		}
		if got := h.Get("Strict-Transport-Security") != ""; got != tc.hsts {
			t.Errorf("%s: HSTS present = %v, want %v", tc.origin, got, tc.hsts)
		}
	}
}

func TestRequestLogHasPatternNotPath(t *testing.T) {
	var buf bytes.Buffer
	r := NewRouter(slog.New(slog.NewTextHandler(&buf, nil)), "", false, RouterOptions{})
	r.Handle(Route{Pattern: "GET /{$}", Access: AccessPublic, Handler: http.HandlerFunc(ok)})
	get(r, "/?token=abc")
	out := buf.String()
	if !strings.Contains(out, `pattern="GET /{$}"`) {
		t.Errorf("no pattern in log: %s", out)
	}
	for _, want := range []string{"method=GET", "status=200", "dur_ms="} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s: %s", want, out)
		}
	}
	if strings.Contains(out, "abc") || strings.Contains(out, "token") {
		t.Errorf("log leaks the query: %s", out)
	}
}

func TestStaticServes(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	u, err := a.URL("vendor/patchbay/patchbay.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, "/static/vendor/patchbay/patchbay.css?v=") || len(u) != len("/static/vendor/patchbay/patchbay.css?v=")+12 {
		t.Fatalf("URL = %q", u)
	}
	rec := get(a.Handler(), u)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/css; charset=utf-8" {
		t.Errorf("content type %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Errorf("cache control %q", cc)
	}
	// Without the hash the file must revalidate.
	if cc := get(a.Handler(), "/static/vendor/patchbay/patchbay.css").Header().Get("Cache-Control"); strings.Contains(cc, "immutable") {
		t.Errorf("unversioned cache control %q", cc)
	}
	if _, err := a.URL("nope.js"); err == nil {
		t.Error("unknown asset has a URL")
	}
}

func TestStaticNotFound(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	r := NewRouter(discard(), "", false, RouterOptions{})
	r.Handle(Route{Pattern: "GET /static/", Access: AccessPublic, Handler: a.Handler()})
	r.Handle(Route{Pattern: "/", Access: AccessPublic, Handler: http.NotFoundHandler()})
	srv := httptest.NewServer(r)
	defer srv.Close()
	// Raw paths are sent as written (no client-side cleaning). Redirects are not
	// followed: the mux must never answer 301/307 under /static/.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, p := range []string{"/static/nope.js", "/static/../go.mod", "/static/%2e%2e/go.mod", "/static/vendor/patchbay/../../../go.mod", "/static/vendor/VENDOR.md", "/static/vendor/patchbay/", "/static//x", "/static/../x", "/static/./css/app.css", "/static//css/app.css", "/static/css//app.css", "/static/%2e/css/app.css", "/static/css/../css/app.css", "/static"} {
		req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.URL.Opaque = p
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: status %d, want 404", p, resp.StatusCode)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Errorf("%s: Location %q, want none", p, loc)
		}
		if strings.Contains(string(body), "module github.com") {
			t.Errorf("%s leaked go.mod", p)
		}
	}
}

func TestRecover(t *testing.T) {
	var buf bytes.Buffer
	r := NewRouter(slog.New(slog.NewJSONHandler(&buf, nil)), "csp-x", false, RouterOptions{})
	r.Handle(Route{Pattern: "GET /boom", Access: AccessPublic, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })})
	r.Handle(Route{Pattern: "GET /ok", Access: AccessPublic, Handler: http.HandlerFunc(ok)})
	srv := httptest.NewServer(r)
	defer srv.Close()
	for path, want := range map[string]int{"/boom": 500, "/ok": 200} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.Header.Get("Content-Security-Policy") != "csp-x" {
			t.Errorf("%s: missing CSP header", path)
		}
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	// The panicking route must also leave a request-log record with status 500.
	found := false
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		if rec["msg"] == "request" && rec["pattern"] == "GET /boom" && rec["status"] == float64(500) {
			found = true
		}
	}
	if !found {
		t.Errorf("no request-log record with status 500 for GET /boom in:\n%s", buf.String())
	}
}

func TestNonPublicRoutesDenied(t *testing.T) {
	r := NewRouter(discard(), "", false, RouterOptions{})
	called := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called++; _, _ = w.Write([]byte("secret")) })
	r.Handle(Route{Pattern: "GET /pub", Access: AccessPublic, Handler: http.HandlerFunc(ok)})
	r.Handle(Route{Pattern: "GET /reader", Access: AccessReader, Handler: h})
	r.Handle(Route{Pattern: "GET /admin", Access: AccessAdmin, Handler: h})
	srv := httptest.NewServer(r)
	defer srv.Close()
	for path, want := range map[string]int{"/pub": 200, "/reader": 403, "/admin": 403} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
		if strings.Contains(string(body), "secret") {
			t.Errorf("%s: handler output leaked", path)
		}
	}
	if called != 0 {
		t.Fatalf("non-public handlers ran %d times", called)
	}
}
