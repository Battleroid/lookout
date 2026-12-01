package pages_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/web"
)

type searchItemT struct{ Label, Href, Keywords, Hint, Icon string }
type searchSecT struct {
	Label string
	Items []searchItemT
}

func searchRouter(t *testing.T, snap inventory.Snapshot, p *auth.Principal) *web.Router {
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
	rt.SetAuthenticator(authn{p: p})
	pages.New(pages.Deps{Render: rd, Errors: errs, Inv: snapInv{snap}, History: history.NewStore(histDB(t), nil, nil)}).Register(rt)
	return rt
}

func reader() *auth.Principal {
	return &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1"}
}

func searchGet(t *testing.T, rt *web.Router) ([]searchSecT, string, http.Header) {
	t.Helper()
	rec := get(rt, "/api/search")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out struct{ Sections []searchSecT }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Sections, rec.Body.String(), rec.Header()
}

func searchSnap() inventory.Snapshot {
	shop := inventory.Stack{
		Name: "shop", Health: "ok",
		Containers: []inventory.Container{
			{Name: "shop-web", Image: "nginx:1.27", Service: "web", Labels: map[string]string{"secret.label": "LABELSECRET"}, EnvKeys: []string{"ENVSECRETKEY"}},
			{Name: "shop-db", Image: "postgres:16"},
			{Name: "bad name!", Image: "x:1"},
		},
		Routes:   []inventory.Route{{FQDN: "shop.example.test", Exposure: "public"}, {FQDN: "bad host.example", Exposure: "lan"}, {FQDN: "xné.example", Exposure: "lan"}, {FQDN: "shop.example.test", Exposure: "public", Path: "/api"}},
		Networks: []inventory.NetworkRef{{Name: "shop_default"}},
		Volumes:  []inventory.Volume{{Name: "data", Dataset: "tank/shop"}},
	}
	wiki := inventory.Stack{
		Name:       "wiki",
		Containers: []inventory.Container{{Name: "wiki-web", Image: "nginx:1.27"}},
		Networks:   []inventory.NetworkRef{{Name: "shop_default"}},
	}
	return inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{wiki, shop, {Name: "Bad Stack"}}}
}

func findSec(secs []searchSecT, label string) *searchSecT {
	for i := range secs {
		if secs[i].Label == label {
			return &secs[i]
		}
	}
	return nil
}

func TestSearchIndex(t *testing.T) {
	secs, _, hdr := searchGet(t, searchRouter(t, searchSnap(), reader()))
	var got []string
	for _, s := range secs {
		got = append(got, s.Label)
	}
	if want := "Pages Stacks Containers Hostnames Images Networks Datasets"; strings.Join(got, " ") != want {
		t.Fatalf("sections %v, want %s", got, want)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", hdr.Get("Cache-Control"))
	}
	has := func(sec, label, href string) searchItemT {
		t.Helper()
		for _, it := range findSec(secs, sec).Items {
			if it.Label == label {
				if it.Href != href {
					t.Errorf("%s/%s href %q, want %q", sec, label, it.Href, href)
				}
				return it
			}
		}
		t.Errorf("%s has no %q", sec, label)
		return searchItemT{}
	}
	has("Containers", "shop-web", "/stacks/shop/c/shop-web")
	if it := has("Hostnames", "shop.example.test", "/stacks/shop"); it.Hint != "public" {
		t.Errorf("hostname hint %q", it.Hint)
	}
	if it := has("Images", "nginx:1.27", "/stacks/shop#panel-containers"); it.Hint != "shop, wiki" {
		t.Errorf("image hint %q", it.Hint)
	}
	has("Networks", "shop_default", "/stacks/shop#panel-networks")
	has("Datasets", "tank/shop", "/stacks/shop#panel-storage")
	for _, bad := range []struct{ sec, label string }{{"Containers", "bad name!"}, {"Hostnames", "bad host.example"}, {"Hostnames", "xné.example"}, {"Stacks", "Bad Stack"}} {
		for _, it := range findSec(secs, bad.sec).Items {
			if it.Label == bad.label {
				t.Errorf("%s kept %q", bad.sec, bad.label)
			}
		}
	}
	if n := len(findSec(secs, "Hostnames").Items); n != 1 {
		t.Errorf("%d hostnames, want the one valid FQDN once", n)
	}
	for _, s := range secs {
		for i := 1; i < len(s.Items); i++ {
			if s.Items[i-1].Label > s.Items[i].Label {
				t.Errorf("%s not sorted at %q", s.Label, s.Items[i].Label)
			}
		}
	}
}

func TestSearchNoSecrets(t *testing.T) {
	_, body, _ := searchGet(t, searchRouter(t, searchSnap(), reader()))
	for _, s := range []string{"LABELSECRET", "secret.label", "ENVSECRETKEY"} {
		if strings.Contains(body, s) {
			t.Errorf("index leaks %q", s)
		}
	}
}

func TestSearchHrefsSafe(t *testing.T) {
	snap := searchSnap()
	snap.Stacks = append(snap.Stacks, inventory.Stack{Name: "a.b_c-d", Containers: []inventory.Container{{Name: "x.y_z-1", Image: "//evil/x"}}, Networks: []inventory.NetworkRef{{Name: "javascript:alert(1)"}}})
	secs, _, _ := searchGet(t, searchRouter(t, snap, &auth.Principal{Username: "root", Role: auth.RoleAdmin, SessionID: "s"}))
	n := 0
	for _, s := range secs {
		for _, it := range s.Items {
			n++
			if !strings.HasPrefix(it.Href, "/") || strings.HasPrefix(it.Href, "//") || strings.Contains(it.Href, "://") || strings.Contains(it.Href, "\\") {
				t.Errorf("unsafe href %q", it.Href)
			}
		}
	}
	if n == 0 {
		t.Fatal("no items")
	}
}

func TestSearchCap(t *testing.T) {
	var cs []inventory.Container
	for i := 0; i < 5000; i++ {
		cs = append(cs, inventory.Container{Name: fmt.Sprintf("c%05d", i), Image: fmt.Sprintf("img%d", i)})
	}
	snap := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{Name: "big", Containers: cs, Routes: []inventory.Route{{FQDN: "big.example.test"}}}}}
	secs, _, _ := searchGet(t, searchRouter(t, snap, reader()))
	n := 0
	for _, s := range secs {
		n += len(s.Items)
	}
	if n != 2000 {
		t.Errorf("%d items, want 2000", n)
	}
	if findSec(secs, "Hostnames") != nil || findSec(secs, "Images") != nil {
		t.Errorf("later sections survived the cap")
	}
	if len(findSec(secs, "Pages").Items) != 4 || len(findSec(secs, "Stacks").Items) != 1 {
		t.Errorf("early sections trimmed")
	}
}

func TestSearchAccess(t *testing.T) {
	rec := get(searchRouter(t, searchSnap(), nil), "/api/search")
	if rec.Code != 401 || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("signed out: %d %s %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	mfa := reader()
	mfa.MustEnrollMFA = true
	rec = get(searchRouter(t, searchSnap(), mfa), "/api/search")
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "mfa_required") {
		t.Errorf("mfa pending: %d %s", rec.Code, rec.Body)
	}
	if rec = get(searchRouter(t, searchSnap(), reader()), "/api/search"); rec.Code != 200 {
		t.Errorf("reader: %d", rec.Code)
	}
}

func TestSearchAdminPages(t *testing.T) {
	has := func(p *auth.Principal) (users, audit bool) {
		secs, _, _ := searchGet(t, searchRouter(t, searchSnap(), p))
		for _, it := range findSec(secs, "Pages").Items {
			users = users || it.Href == "/admin/users"
			audit = audit || it.Href == "/admin/audit"
		}
		return
	}
	if u, a := has(reader()); u || a {
		t.Errorf("reader sees admin pages: %v %v", u, a)
	}
	if u, a := has(&auth.Principal{Username: "root", Role: auth.RoleAdmin, SessionID: "s"}); !u || !a {
		t.Errorf("admin misses pages: %v %v", u, a)
	}
}

func TestSearchIconsExistInKit(t *testing.T) {
	css, err := os.ReadFile("../web/static/vendor/patchbay/patchbay.css")
	if err != nil {
		t.Fatal(err)
	}
	secs, _, _ := searchGet(t, searchRouter(t, searchSnap(), &auth.Principal{Username: "root", Role: auth.RoleAdmin, SessionID: "s"}))
	for _, s := range secs {
		for _, it := range s.Items {
			if !strings.Contains(string(css), ".pb-icon--"+it.Icon) {
				t.Errorf("%s: icon %q is not in patchbay.css", s.Label, it.Icon)
			}
		}
	}
}

func TestPaletteInLayout(t *testing.T) {
	in := get(newRouter(t, builtSnap(), true), "/").Body.String()
	for _, want := range []string{`data-cmd-src="/api/search"`, `data-pb-open="#cmd"`, `data-kbd="mod+K"`} {
		if !strings.Contains(in, want) {
			t.Errorf("signed-in page lacks %s", want)
		}
	}
	out := get(newRouter(t, builtSnap(), false), "/").Body.String()
	if strings.Contains(out, "data-cmd-src") {
		t.Errorf("palette on a signed-out response")
	}
}
