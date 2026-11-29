package pages_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/testutil"
)

var planted = []string{"hunter2", "$2y$", "requirepass", "curl -u", "fakehash"}

func containerSnap() inventory.Snapshot {
	return inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{
		Name: "shop",
		Containers: []inventory.Container{
			{
				Name: "shop-api", Service: "api", State: "exited", ExitCode: 3, Image: "registry.example.com/shop/api:1", ImageID: "sha256:abcdef0123456789",
				DependsOn: []string{"db", "cache"}, EnvKeys: []string{"DB_URL", "TZ"},
				Labels:   map[string]string{"org.opencontainers.image.version": "1", "com.docker.compose.service": "api"},
				Ports:    []inventory.Port{{Private: 9000}, {Private: 80, Public: 8080, Type: "tcp", IP: "192.0.2.1"}},
				Networks: []inventory.NetAttach{{Name: "shop_default", IP: "192.0.2.5", Aliases: []string{"api"}}},
			},
			{Name: "shop-db", Service: "db", State: "running"},
		},
		Mounts: []inventory.MountRef{
			{Container: "shop-api", Type: "bind", Source: "/srv/shop/cfg", Destination: "/cfg"},
			{Container: "shop-api", Type: "tmpfs", Destination: "/tmp", RW: true},
		},
	}}, Unmanaged: []inventory.Container{{Name: "loose-one", State: "running", NanoCPUs: 1_500_000_000, MemLimit: 1 << 30}}}
}

func TestContainerView(t *testing.T) {
	s := containerSnap()
	if _, ok := pages.ContainerView(s, readings.Readings{}, "wiki", "shop-api"); ok {
		t.Errorf("unknown stack found")
	}
	if _, ok := pages.ContainerView(s, readings.Readings{}, "shop", "loose-one"); ok {
		t.Errorf("container found under the wrong stack")
	}
	if _, ok := pages.ContainerView(s, readings.Readings{}, "shop", "nope"); ok {
		t.Errorf("unknown container found")
	}
	if cp, ok := pages.ContainerView(s, readings.Readings{}, "_unmanaged", "loose-one"); !ok || cp.Stack != "_unmanaged" || cp.Row.CPULimit() != 1.5 {
		t.Errorf("unmanaged = %+v, %v", cp, ok)
	}
	cp, ok := pages.ContainerView(s, readings.Readings{}, "shop", "shop-api")
	if !ok {
		t.Fatal("not found")
	}
	if len(cp.Labels) != 2 || cp.Labels[0][0] != "com.docker.compose.service" || cp.Labels[1][0] != "org.opencontainers.image.version" {
		t.Errorf("labels = %v", cp.Labels)
	}
	if len(cp.Mounts) != 2 || cp.Mounts[0].Destination != "/cfg" || cp.Mounts[1].Kind != "tmpfs" {
		t.Errorf("mounts = %+v", cp.Mounts)
	}
	if len(cp.Depends) != 2 || cp.Depends[0] != (pages.Dependency{Service: "db", Container: "shop-db"}) || cp.Depends[1] != (pages.Dependency{Service: "cache"}) {
		t.Errorf("depends = %+v", cp.Depends)
	}
}

func TestContainerPageNoLimits(t *testing.T) {
	body := get(newRouter(t, containerSnap(), true), "/stacks/shop/c/shop-db").Body.String()
	if strings.Count(body, "no limit") != 2 {
		t.Errorf("want two no-limit values, body:\n%s", body)
	}
	if strings.Contains(body, "NaN") || strings.Contains(body, "Inf") {
		t.Errorf("non-finite value")
	}
	for _, want := range []string{"No ports", "No networks", "No mounts", "No labels"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestContainerPageDetails(t *testing.T) {
	body := get(newRouter(t, containerSnap(), true), "/stacks/shop/c/shop-api").Body.String()
	for _, want := range []string{
		`href="/stacks/shop/c/shop-db">db</a>`, `<span class="pb-mono">cache</span>`, "(exit 3)", "exited 3",
		`href="/stacks/shop#panel-networks">shop_default`, "192.0.2.5", "8080", "Values are never read.",
		`<span class="pb-pill pb-mono">DB_URL</span>`, "org.opencontainers.image.version", "/cfg",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "style=") {
		t.Errorf("inline style")
	}
	if regexp.MustCompile(`<th>Container</th>`).MatchString(body) {
		t.Errorf("mounts table repeats the container column")
	}
}

func TestContainerPageRenders(t *testing.T) {
	s, c := hostServer(t)
	res, body := s.Get(t, c, "/stacks/shop/c/shop-api")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{"DB_PASSWORD", "URL", "TZ", "pb-spark--lg", "pb-reltime", `data-midtrunc`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, secret := range []string{"requirepass", "hunter2"} {
		if strings.Contains(body, secret) {
			t.Errorf("page contains %q", secret)
		}
	}
	if regexp.MustCompile(`d="[^"]*(NaN|Inf)`).MatchString(body) {
		t.Errorf("non-finite in a path")
	}
}

func TestContainerPagePromDown(t *testing.T) {
	s, c := hostServer(t, testutil.Env("PROMETHEUS_URL", "http://127.0.0.1:1"))
	res, body := s.Get(t, c, "/stacks/shop/c/shop-api")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if got := noticeTitles(t, body); len(got) != 1 || got[0] != "Metrics unavailable" {
		t.Errorf("notices = %q, want only the metrics notice", got)
	}
	if strings.Contains(body, `<svg class="pb-spark`) {
		t.Errorf("sparkline without metrics")
	}
}

func TestContainerPageNames(t *testing.T) {
	snap := builtSnap()
	snap.Sources = nil
	snap.Stacks = append(snap.Stacks, inventory.Stack{Name: "UPPERish"}) // never reachable: invalid name
	long := strings.Repeat("a", 256)
	rt := newRouter(t, snap, true)
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/stacks/shop/c/shop-api", 200},
		{"/stacks/_unmanaged/c/loose-one", 200},
		{"/stacks/shop/c/wiki-web", 404}, // another stack's container
		{"/stacks/wiki/c/shop-api", 404},
		{"/stacks/UPPER/c/shop-api", 404},
		{"/stacks/..%2Fx/c/shop-api", 404},
		{"/stacks/%2e%2e/c/shop-api", 404},
		{"/stacks/" + long + "/c/shop-api", 404},
		{"/stacks/shop/c/" + long, 404},
		{"/stacks/shop/c/..%2Fx", 404},
		{"/stacks/shop/c/%2e%2e", 404},
		{"/stacks/shop/c/-bad", 404},
	} {
		if rec := get(rt, tc.path); rec.Code != tc.code {
			t.Errorf("%s: %d, want %d", tc.path, rec.Code, tc.code)
		}
	}
	// A container named like one in another stack: valid names with dots and dashes.
	snap.Stacks = append(snap.Stacks, inventory.Stack{Name: "dotted-1", Containers: []inventory.Container{{Name: "my.app_2", State: "running"}}})
	rt = newRouter(t, snap, true)
	if rec := get(rt, "/stacks/dotted-1/c/my.app_2"); rec.Code != 200 {
		t.Errorf("dotted container: %d", rec.Code)
	}
	if rec := get(rt, "/stacks/shop/c/my.app_2"); rec.Code != 404 {
		t.Errorf("container of another stack: %d", rec.Code)
	}
}

// Every page of the fake world, none showing a planted secret.
func TestAllPagesNoSecrets(t *testing.T) {
	s, c := hostServer(t)
	snap := s.App.Inventory().Snapshot()
	paths := []string{"/"}
	stacks := make([]string, 0, len(snap.Stacks)+1)
	for _, st := range snap.Stacks {
		stacks = append(stacks, st.Name)
	}
	if len(snap.Unmanaged) > 0 {
		stacks = append(stacks, inventory.UnmanagedStack)
	}
	for _, name := range stacks {
		paths = append(paths, "/stacks/"+name)
		st, _ := snap.Stack(name)
		for _, ct := range st.Containers {
			paths = append(paths, "/stacks/"+name+"/c/"+ct.Name)
		}
	}
	if len(paths) < 8 {
		t.Fatalf("only %d pages: %v", len(paths), paths)
	}
	const api = "/stacks/shop/c/shop-api" // the container the secrets are planted on
	if !slices.Contains(paths, api) {
		t.Fatalf("%s not scanned: %v", api, paths)
	}
	for _, p := range paths {
		res, body := s.Get(t, c, p)
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", p, res.StatusCode)
		}
		if p == api {
			// Positive control: the page shows the env key and the kept
			// label, with the label's URL userinfo stripped.
			for _, want := range []string{"DB_PASSWORD", "org.opencontainers.image.source", "https://git.example.com/shop/api"} {
				if !strings.Contains(body, want) {
					t.Errorf("%s lacks %q", p, want)
				}
			}
			if strings.Contains(body, "@git.example.com") {
				t.Errorf("%s shows the label's userinfo", p)
			}
		}
		for _, secret := range planted {
			if strings.Contains(body, secret) {
				t.Errorf("%s contains %q", p, secret)
			}
		}
	}
}
