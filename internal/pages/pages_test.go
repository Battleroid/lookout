package pages_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/web"
)

type snapInv struct{ s inventory.Snapshot }

func (i snapInv) Snapshot() inventory.Snapshot { return i.s }
func (i snapInv) FiringCount() int             { return pages.FiringCount(i.s) }

type authn struct{ p *auth.Principal }

func (a authn) Authenticate(*http.Request) (*auth.Principal, error) { return a.p, nil }

func newRouter(t *testing.T, snap inventory.Snapshot, signedIn bool) *web.Router {
	t.Helper()
	return newRouterGrafana(t, snap, signedIn, nil)
}

func newRouterGrafana(t *testing.T, snap inventory.Snapshot, signedIn bool, links *grafana.Links) *web.Router {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	assets, err := web.NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		t.Fatal(err)
	}
	errs := &web.ErrorPages{R: rd}
	rt := web.NewRouter(log, "", false, web.RouterOptions{CSRF: web.NewCSRF([]byte(strings.Repeat("k", 32)))})
	rt.SetErrorPages(errs)
	var p *auth.Principal
	if signedIn {
		p = &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1"}
	}
	rt.SetAuthenticator(authn{p: p})
	pages.New(pages.Deps{Render: rd, Errors: errs, Inv: snapInv{snap}, Grafana: links, History: history.NewStore(histDB(t), nil, nil)}).Register(rt)
	return rt
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestLoadingPage(t *testing.T) {
	rt := newRouter(t, inventory.Snapshot{}, true)
	for _, p := range []string{"/", "/stacks/shop", "/stacks/shop/c/shop-api"} {
		rec := get(rt, p)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, `http-equiv="refresh"`) || !strings.Contains(body, `content="5"`) || !strings.Contains(body, "Reading the host") {
			t.Errorf("%s: %d, no loading page:\n%s", p, rec.Code, body)
		}
	}
	// Built pages do not refresh.
	if body := get(newRouter(t, builtSnap(), true), "/").Body.String(); strings.Contains(body, "http-equiv") || strings.Contains(body, "Reading the host") {
		t.Errorf("built host page still loading")
	}
}

func TestPagesRoutesDeclareReader(t *testing.T) {
	rt := newRouter(t, inventory.Snapshot{}, false)
	want := map[string]bool{"GET /{$}": true, "GET /stacks/{name}": true, "GET /stacks/{name}/c/{container}": true,
		"GET /api/stacks/{name}/logs": true, "GET /api/stacks/{name}/logs/tail": true,
		"GET /api/stacks/{name}/metrics": true, "GET /api/stacks/{name}/c/{container}/metrics": true}
	for _, r := range rt.Routes() {
		if want[r.Pattern] {
			delete(want, r.Pattern)
			if r.Access != web.AccessReader {
				t.Errorf("%s is not reader access", r.Pattern)
			}
		}
	}
	if len(want) != 0 {
		t.Errorf("routes not registered: %v", want)
	}
	for _, p := range []string{"/", "/stacks/shop", "/stacks/shop/c/shop-api"} {
		rec := get(rt, p)
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("%s signed out: %d %s", p, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func builtSnap() inventory.Snapshot {
	c := func(name string) inventory.Container { return inventory.Container{Name: name, State: "running"} }
	return inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks: []inventory.Stack{
			{Name: "shop", Containers: []inventory.Container{c("shop-api")}},
			{Name: "wiki", Containers: []inventory.Container{c("wiki-web")}},
			{Name: "my.app_2"}, {Name: "a-b"},
		},
		Unmanaged: []inventory.Container{c("loose-one")},
		Sources:   []inventory.SourceStatus{{Name: "docker", State: inventory.StateDown, Error: "unreachable"}},
	}
}

func TestBuiltPlaceholders(t *testing.T) {
	rt := newRouter(t, builtSnap(), true)
	for _, tc := range []struct {
		path string
		code int
		want string
	}{
		{"/", 200, "Lookout"},
		{"/stacks/shop", 200, `<h1 class="pb-pagehead__title">shop</h1>`},
		{"/stacks/my.app_2", 200, "my.app_2"},
		{"/stacks/a-b", 200, "a-b"},
		{"/stacks/_unmanaged", 200, "_unmanaged"},
		{"/stacks/shop/c/shop-api", 200, `aria-current="page">shop-api<`},
		{"/stacks/_unmanaged/c/loose-one", 200, "loose-one"},
		{"/stacks/nope", 404, ""},
		{"/stacks/UPPER", 404, ""},
		{"/stacks/..%2Fx", 404, ""},
		{"/stacks/%2e%2e", 404, ""},
		{"/stacks/" + strings.Repeat("a", 256), 404, ""},
		{"/stacks/shop/c/nope", 404, ""},
		{"/stacks/shop/c/wiki-web", 404, ""},
		{"/stacks/shop/c/-bad", 404, ""},
		{"/stacks/wiki/c/shop-api", 404, ""},
	} {
		rec := get(rt, tc.path)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: %d, want %d containing %q", tc.path, rec.Code, tc.code, tc.want)
		}
	}
	// The source-down notice rides on every built page.
	if body := get(rt, "/stacks/shop").Body.String(); !strings.Contains(body, "Some sources are down.") || !strings.Contains(body, "docker: unreachable") {
		t.Errorf("no source notice")
	}
}
