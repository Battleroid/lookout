package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/version"
)

var testSecret = []byte(strings.Repeat("s", 32))

func csrfRouter(p *auth.Principal) (*Router, *CSRF) {
	c := NewCSRF(testSecret)
	r := NewRouter(discard(), "", false, RouterOptions{CSRF: c})
	r.SetAuthenticator(stubAuthn{p: p})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	r.Handle(Route{Pattern: "POST /act", Access: AccessReader, Handler: h})
	r.Handle(Route{Pattern: "POST /pub", Access: AccessPublic, Handler: h})
	r.Handle(Route{Pattern: "/any", Access: AccessReader, Handler: h})
	r.Handle(Route{Pattern: "POST /api/act", Access: AccessReader, Handler: h})
	return r, c
}

func post(r http.Handler, target string, hdr map[string]string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestCSRF(t *testing.T) {
	p := &auth.Principal{UserID: "u", Role: auth.RoleReader, SessionID: "sess1"}
	r, c := csrfRouter(p)
	good := c.Token("sess1")
	for _, tc := range []struct {
		name string
		path string
		hdr  map[string]string
		form url.Values
		want int
	}{
		{"no token", "/act", nil, nil, 403},
		{"header", "/act", map[string]string{"X-CSRF-Token": good}, nil, 204},
		{"form field", "/act", nil, url.Values{"csrf": {good}}, 204},
		{"other session", "/act", map[string]string{"X-CSRF-Token": c.Token("sess2")}, nil, 403},
		{"garbage", "/act", map[string]string{"X-CSRF-Token": "x"}, nil, 403},
		{"public route needs it too", "/pub", nil, nil, 403},
		{"public route with token", "/pub", map[string]string{"X-CSRF-Token": good}, nil, 204},
	} {
		if got := post(r, tc.path, tc.hdr, tc.form).Code; got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
	// A safe method needs no token.
	r.Handle(Route{Pattern: "GET /safe", Access: AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })})
	if w := do(r, "GET", "/safe", ""); w.Code != 204 {
		t.Errorf("GET: %d", w.Code)
	}
	// An API refusal is JSON with code csrf.
	w := post(r, "/api/act", nil, nil)
	if w.Code != 403 || !strings.Contains(w.Body.String(), `"csrf"`) {
		t.Errorf("api: %d %q", w.Code, w.Body.String())
	}
}

func TestCSRFAnonymousNeedsNoToken(t *testing.T) {
	r, _ := csrfRouter(nil)
	if got := post(r, "/pub", nil, nil).Code; got != 204 {
		t.Fatalf("anonymous POST: %d", got)
	}
}

func TestCSRFWithoutKeyFailsClosed(t *testing.T) {
	r := NewRouter(discard(), "", false, RouterOptions{})
	r.SetAuthenticator(stubAuthn{p: &auth.Principal{Role: auth.RoleReader, SessionID: "s"}})
	r.Handle(Route{Pattern: "POST /act", Access: AccessReader, Handler: http.HandlerFunc(ok)})
	if got := post(r, "/act", map[string]string{"X-CSRF-Token": "anything"}, nil).Code; got != 403 {
		t.Fatalf("got %d", got)
	}
}

func TestCSRFTokenShape(t *testing.T) {
	a, b := NewCSRF(testSecret), NewCSRF([]byte(strings.Repeat("t", 32)))
	if a.Token("s") == a.Token("t") || a.Token("s") == b.Token("s") {
		t.Fatal("token is not a keyed function of the session")
	}
	if a.Valid("", a.Token("")) || a.Valid("s", "") {
		t.Fatal("empty values accepted")
	}
}

func TestCrossOrigin(t *testing.T) {
	p := &auth.Principal{UserID: "u", Role: auth.RoleReader, SessionID: "sess1"}
	r, c := csrfRouter(p)
	hdr := map[string]string{"X-CSRF-Token": c.Token("sess1"), "Sec-Fetch-Site": "cross-site"}
	if got := post(r, "/act", hdr, nil).Code; got != 403 {
		t.Fatalf("cross-site with a valid token: %d", got)
	}
	hdr["Sec-Fetch-Site"] = "same-origin"
	if got := post(r, "/act", hdr, nil).Code; got != 204 {
		t.Fatalf("same-origin: %d", got)
	}
	tok := c.Token("sess1")
	for name, h := range map[string]map[string]string{
		"same-site":   {"Sec-Fetch-Site": "same-site", "X-CSRF-Token": tok},
		"evil origin": {"Origin": "https://evil.example", "X-CSRF-Token": tok},
	} {
		w := post(r, "/act", h, nil)
		if w.Code != 403 {
			t.Errorf("%s: %d, want 403", name, w.Code)
		}
	}
	if w := post(r, "/api/act", map[string]string{"Sec-Fetch-Site": "same-site", "X-CSRF-Token": tok}, nil); w.Code != 403 || !strings.Contains(w.Body.String(), `"cross_origin"`) {
		t.Errorf("api same-site: %d %q", w.Code, w.Body.String())
	}
	if got := post(r, "/pub", map[string]string{"Sec-Fetch-Site": "cross-site"}, nil).Code; got != 403 {
		t.Fatalf("session-less cross-site: %d", got)
	}
}

func TestRequestID(t *testing.T) {
	var buf bytes.Buffer
	r := NewRouter(slog.New(slog.NewTextHandler(&buf, nil)), "", false, RouterOptions{})
	r.Handle(Route{Pattern: "GET /{$}", Access: AccessPublic, Handler: http.HandlerFunc(ok)})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Request-ID", "evil")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	id := w.Header().Get("X-Request-ID")
	if id == "" || id == "evil" {
		t.Fatalf("X-Request-ID %q", id)
	}
	if !strings.Contains(buf.String(), "request_id="+id) {
		t.Errorf("log lacks request_id=%s: %q", id, buf.String())
	}
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest("GET", "/", nil))
	if w2.Header().Get("X-Request-ID") == id {
		t.Error("request ids repeat")
	}
}

func homeRouter(t *testing.T, p *auth.Principal) *Router {
	t.Helper()
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := NewRenderer(a, discard())
	if err != nil {
		t.Fatal(err)
	}
	r := NewRouter(discard(), "", false, RouterOptions{CSRF: NewCSRF(testSecret)})
	r.SetAuthenticator(stubAuthn{p: p})
	r.Handle(Route{Pattern: "GET /{$}", Access: AccessPublic, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rd.Page(w, req, 200, "pages/loading", View{Path: req.URL.Path})
	})})
	return r
}

func TestFooterHiddenSignedOut(t *testing.T) {
	old := version.Version
	version.Version = "9.8.7-footer"
	t.Cleanup(func() { version.Version = old })

	out := do(homeRouter(t, nil), "GET", "/", "").Body.String()
	if strings.Contains(out, version.Version) || strings.Contains(out, "csrf-token") || strings.Contains(out, "/logout") {
		t.Error("signed-out page shows signed-in chrome")
	}
	in := do(homeRouter(t, &auth.Principal{Username: "ann", Role: auth.RoleAdmin, SessionID: "s1"}), "GET", "/", "").Body.String()
	for _, want := range []string{version.Version, `<meta name="csrf-token" content="` + NewCSRF(testSecret).Token("s1") + `"`, `action="/logout"`, `name="csrf" value="` + NewCSRF(testSecret).Token("s1") + `"`, "/admin", "/settings"} {
		if !strings.Contains(in, want) {
			t.Errorf("signed-in page lacks %q", want)
		}
	}
	rd := do(homeRouter(t, &auth.Principal{Username: "bob", Role: auth.RoleReader, SessionID: "s2"}), "GET", "/", "").Body.String()
	if strings.Contains(rd, `href="/admin"`) {
		t.Error("reader sees the Admin link")
	}
}

func TestLibJSSendsCSRF(t *testing.T) {
	b, err := os.ReadFile("static/js/lib.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"X-CSRF-Token", "new URL(", "target.origin !== location.origin", "data.error.message"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("lib.js lacks %q", want)
		}
	}
}

func TestCSRFFieldOnlyFromUrlencoded(t *testing.T) {
	p := &auth.Principal{Role: auth.RoleReader, SessionID: "sess1"}
	r, c := csrfRouter(p)
	req := httptest.NewRequest("POST", "/act", strings.NewReader("csrf="+c.Token("sess1")))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("token in a non-form body: %d", w.Code)
	}
	if w := do(r, "TRACE", "/any", ""); w.Code != 403 {
		t.Fatalf("TRACE without a token: %d, want 403", w.Code)
	}
}
