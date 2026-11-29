package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/auth"
)

type stubAuthn struct{ p *auth.Principal }

func (s stubAuthn) Authenticate(*http.Request) (*auth.Principal, error) { return s.p, nil }

func authzRouter(p *auth.Principal) *Router {
	r := NewRouter(discard(), "", false)
	r.SetAuthenticator(stubAuthn{p})
	ok := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(200) })
	for _, rt := range []Route{
		{Pattern: "/x", Access: AccessReader, Handler: ok},
		{Pattern: "/api/x", Access: AccessReader, Handler: ok},
		{Pattern: "/admin", Access: AccessAdmin, Handler: ok},
		{Pattern: "/mfa", Access: AccessReader, Handler: ok, MFASetup: true},
		{Pattern: "/password", Access: AccessReader, Handler: ok, PasswordChange: true},
		{Pattern: "/pub", Access: AccessPublic, Handler: ok},
		{Pattern: "POST /api/j", Access: AccessReader, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var v struct{ A string }
			if DecodeJSON(w, req, &v) {
				w.WriteHeader(200)
			}
		})},
	} {
		r.Handle(rt)
	}
	return r
}

func do(r http.Handler, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAnonymousPageRedirects(t *testing.T) {
	w := do(authzRouter(nil), "GET", "/x?y=1", "")
	if w.Code != 303 || w.Header().Get("Location") != "/login?next=%2Fx%3Fy%3D1" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Location"))
	}
	if do(authzRouter(nil), "GET", "/pub", "").Code != 200 {
		t.Fatal("public blocked")
	}
}

func TestAnonymousAPI401(t *testing.T) {
	w := do(authzRouter(nil), "GET", "/api/x", "")
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"unauthenticated"`) {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestReaderOnAdmin403(t *testing.T) {
	r := authzRouter(&auth.Principal{Role: auth.RoleReader})
	if w := do(r, "GET", "/admin", ""); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := do(r, "GET", "/x", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestAdminOnAdmin200(t *testing.T) {
	if w := do(authzRouter(&auth.Principal{Role: auth.RoleAdmin}), "GET", "/admin", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestPasswordChangeGate(t *testing.T) {
	r := authzRouter(&auth.Principal{Role: auth.RoleReader, MustChangePassword: true})
	if w := do(r, "GET", "/x", ""); w.Code != 303 || w.Header().Get("Location") != "/password" {
		t.Fatalf("page %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(r, "GET", "/api/x", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "password_change_required") {
		t.Fatalf("api %d %s", w.Code, w.Body)
	}
	if w := do(r, "GET", "/password", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestMFAGate(t *testing.T) {
	r := authzRouter(&auth.Principal{Role: auth.RoleReader, MustEnrollMFA: true})
	if w := do(r, "GET", "/x", ""); w.Code != 303 || w.Header().Get("Location") != "/settings#2fa" {
		t.Fatalf("page %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(r, "GET", "/api/x", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "mfa_required") {
		t.Fatalf("api %d %s", w.Code, w.Body)
	}
	if w := do(r, "GET", "/mfa", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestSafeNext(t *testing.T) {
	for _, bad := range []string{"//evil.com", "https://evil.com", `/\evil.com`, "javascript:x", ""} {
		if got := SafeNext(bad); got != "/" {
			t.Errorf("SafeNext(%q) = %q", bad, got)
		}
	}
	if got := SafeNext("/stacks/a?b=1"); got != "/stacks/a?b=1" {
		t.Fatal(got)
	}
}

func TestDecodeJSONLimits(t *testing.T) {
	r := authzRouter(&auth.Principal{Role: auth.RoleReader})
	big := `{"A":"` + strings.Repeat("a", 65<<10) + `"}`
	if w := do(r, "POST", "/api/j", big); w.Code != 413 {
		t.Fatal("big", w.Code)
	}
	if w := do(r, "POST", "/api/j", `{"B":1}`); w.Code != 400 {
		t.Fatal("unknown", w.Code)
	}
	if w := do(r, "POST", "/api/j", `{"A":"x"}`); w.Code != 200 {
		t.Fatal("ok", w.Code)
	}
}

func TestMultipartRefused(t *testing.T) {
	r := authzRouter(&auth.Principal{Role: auth.RoleReader})
	req := httptest.NewRequest("POST", "/api/j", strings.NewReader("x"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 415 {
		t.Fatal(w.Code)
	}
}

func TestErrorPagesHTMLAndJSON(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := NewRenderer(a, discard())
	if err != nil {
		t.Fatal(err)
	}
	e := &ErrorPages{R: rd}
	w := httptest.NewRecorder()
	e.Forbidden(w, httptest.NewRequest("GET", "/x", nil))
	if w.Code != 403 || !strings.Contains(w.Body.String(), "<html") || !strings.Contains(w.Body.String(), "Forbidden") {
		t.Fatalf("html %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	e.BadRequest(w, httptest.NewRequest("GET", "/api/x", nil), "nope")
	if w.Code != 400 || !strings.Contains(w.Body.String(), `"message":"nope"`) {
		t.Fatalf("json %d %s", w.Code, w.Body)
	}
}
