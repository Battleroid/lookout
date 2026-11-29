package pages_test

import (
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/testutil"
)

func TestStackView(t *testing.T) {
	nan := math.NaN()
	t0 := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	up, down := true, false
	snap := inventory.Snapshot{
		BuiltAt: t0,
		Stacks: []inventory.Stack{
			{Name: "shop", Health: "degraded", ReadmeURL: "https://git.example.com/x",
				Containers: []inventory.Container{
					{Name: "shop-api", State: "running", MemLimit: 1000},
					{Name: "shop-db", State: "exited"},
					{Name: "shop-x", State: "running", MemLimit: 100},
				},
				Routes: []inventory.Route{
					{FQDN: "A.example.com", Path: "/"},
					{FQDN: "a.example.com", Path: "/ws"},
					{FQDN: "b.example.com", Path: "/"},
					{FQDN: "none.example.com", Path: "/"},
				},
				Alerts: []inventory.Alert{
					{Name: "Late", Severity: "warning", State: "active", StartsAt: t0.Add(time.Hour)},
					{Name: "Early", Severity: "warning", State: "active", StartsAt: t0},
					{Name: "Quiet", Severity: "critical", State: "active", SilencedBy: []string{"s"}},
				}},
			{Name: "js", ReadmeURL: "javascript:alert(1)"},
			{Name: "nohost", ReadmeURL: "https:///x"},
			{Name: "ftp", ReadmeURL: "ftp://example.com/x"},
			{Name: "rel", ReadmeURL: "/docs/x"},
			{Name: "bad", ReadmeURL: "http://[::1"},
			{Name: "plain", ReadmeURL: "http://example.com/x"},
		},
		ManifestProblems: []inventory.ManifestProblem{{File: "other.json", Reason: "nope"}, {File: "shop.json", Reason: "bad route"}},
	}
	r := readings.Readings{
		Containers: map[string]readings.ContainerReading{
			"shop-api": {Mem: ser(100, 250), Restarts24h: fp(2)},
			"shop-db":  {Restarts24h: fp(1)},
			"shop-x":   {Mem: ser(5000)},
			"other":    {Restarts24h: fp(50)},
		},
		Hosts: map[string]readings.HostReading{
			"a.example.com":     {Requests: ser(1, 2, nan), ProbeUp: &up},
			"b.example.com":     {Requests: ser(10, nan, nan), ProbeUp: &down},
			"other.example.com": {Requests: ser(100, 100, 100)},
		},
	}

	sp, ok := pages.StackView(snap, r, "shop")
	if !ok {
		t.Fatal("no shop")
	}
	if sp.ReadmeURL != "https://git.example.com/x" {
		t.Errorf("readme = %q", sp.ReadmeURL)
	}
	for _, name := range []string{"js", "nohost", "ftp", "rel", "bad"} {
		if p, _ := pages.StackView(snap, r, name); p.ReadmeURL != "" {
			t.Errorf("%s: readme %q kept", name, p.ReadmeURL)
		}
	}
	if p, _ := pages.StackView(snap, r, "plain"); p.ReadmeURL != "http://example.com/x" {
		t.Errorf("http readme dropped: %q", p.ReadmeURL)
	}

	if len(sp.Containers) != 3 {
		t.Fatalf("containers = %+v", sp.Containers)
	}
	if m := sp.Containers[0].MemPct; m == nil || *m != 25 {
		t.Errorf("api MemPct = %v", m)
	}
	if sp.Containers[1].MemPct != nil {
		t.Errorf("limit 0: MemPct = %v", *sp.Containers[1].MemPct)
	}
	if m := sp.Containers[2].MemPct; m == nil || *m != 100 {
		t.Errorf("over limit MemPct = %v (want clamped 100)", m)
	}
	if sp.Containers[0].RecentRestarts() != 2 {
		t.Errorf("recent restarts = %d", sp.Containers[0].RecentRestarts())
	}

	// Requests/s: only this stack's hosts, each once, lowercased; a point is
	// NaN only when every input is.
	if len(sp.Tiles) != 3 {
		t.Fatalf("tiles = %+v", sp.Tiles)
	}
	if got := sp.Tiles[0]; got.Label != "Containers" || got.Text != "2/3" {
		t.Errorf("containers tile = %+v", got)
	}
	if got := sp.Tiles[1]; got.Label != "Restarts (24h)" || got.Text != "3" {
		t.Errorf("restarts tile = %+v", got)
	}
	if got := sp.Tiles[2]; got.Label != "Requests/s" || !sameSeries(got.Series.Points, []float64{11, 2, nan}) {
		t.Errorf("requests tile = %+v", got)
	}

	if len(sp.Routes) != 4 {
		t.Fatalf("routes = %+v", sp.Routes)
	}
	if a := sp.Routes[0]; a.Probe() != "up" || a.ReqRate == nil || *a.ReqRate != 2 {
		t.Errorf("a route = %+v", a)
	}
	if b := sp.Routes[2]; b.Probe() != "down" || b.ReqRate == nil || *b.ReqRate != 10 {
		t.Errorf("b route = %+v", b)
	}
	if n := sp.Routes[3]; n.Probe() != "unknown" || n.ReqRate != nil {
		t.Errorf("unread route = %+v", n)
	}

	if sp.Problem == nil || sp.Problem.Reason != "bad route" {
		t.Errorf("problem = %+v", sp.Problem)
	}
	if p, _ := pages.StackView(snap, r, "js"); p.Problem != nil {
		t.Errorf("js has a problem: %+v", p.Problem)
	}
	if len(sp.Firing) != 2 || sp.Firing[0].Name != "Early" || sp.Firing[1].Name != "Late" {
		t.Errorf("firing = %+v", sp.Firing)
	}
	var titles []string
	for _, n := range sp.Notices {
		titles = append(titles, n.Title)
	}
	if got := strings.Join(titles, "|"); got != "Manifest shop.json is invalid|2 alerts firing:" {
		t.Errorf("notices = %q", got)
	}
	if sp.Notices[1].Body != "Early, Late" {
		t.Errorf("firing body = %q", sp.Notices[1].Body)
	}

	if _, ok := pages.StackView(snap, r, "nope"); ok {
		t.Error("found a stack that does not exist")
	}
}

func TestStackViewDegraded(t *testing.T) {
	snap := inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks:  []inventory.Stack{{Name: "wiki", Containers: []inventory.Container{{Name: "wiki-app", State: "running"}}, Routes: []inventory.Route{{FQDN: "wiki.example.com", Path: "/"}}}},
		Sources: []inventory.SourceStatus{{Name: inventory.NameDocker, State: inventory.StateDown, Error: "unreachable"}},
	}
	sp, _ := pages.StackView(snap, readings.Readings{Problems: []string{"container metrics unavailable"}}, "wiki")
	if got := sp.Tiles[1].Text; got != "—" {
		t.Errorf("restarts with no readings = %q", got)
	}
	if len(sp.Tiles[2].Series.Points) != 0 {
		t.Errorf("requests series without readings: %v", sp.Tiles[2].Series.Points)
	}
	if len(sp.Notices) != 2 || !strings.Contains(sp.Notices[0].Body, "stale") || sp.Notices[1].Title != "Metrics unavailable" {
		t.Errorf("notices = %+v", sp.Notices)
	}
	if sp, _ = pages.StackView(snap, readings.Readings{Disabled: true}, "wiki"); len(sp.Notices) != 2 || !strings.Contains(sp.Notices[1].Title, "not configured") {
		t.Errorf("disabled notices = %+v", sp.Notices)
	}
}

func TestStackPageRenders(t *testing.T) {
	s, c := hostServer(t)
	res, body := s.Get(t, c, "/stacks/shop")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{
		`id="panel-overview"`, `id="panel-containers"`, `id="panel-networks"`, `id="panel-storage"`,
		`data-tab-hash`, `pb-count`, `href="/stacks/shop/c/shop-api"`, `href="/stacks/shop/c/shop-db"`,
		"unverified", `href="https://api.example.com/"`, `rel="noopener noreferrer"`,
		`href="https://example.com/docs/shop"`, "Synthetic shop stack", `data-keep="24"`, "no limit",
		"Containers", "Restarts (24h)", "Requests/s", `pb-tile__bg`, `<svg class="pb-spark`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "NaN") || regexp.MustCompile(`d="[^"]*(NaN|Inf)`).MatchString(body) {
		t.Errorf("non-finite value in the page")
	}
	if strings.Contains(body, "Metrics unavailable") || strings.Contains(body, "not configured") {
		t.Errorf("metrics notice with metrics up")
	}
}

func TestStackPageDownProbe(t *testing.T) {
	src, world := testutil.FakeSources(t)
	world.Stop("shop-api") // its route's probe goes down with it
	s := testutil.NewServer(t, src)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	var body string
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, body = s.Get(t, c, "/stacks/shop"); !strings.Contains(body, "Reading the host") || time.Now().After(deadline) {
			break
		}
	}
	if !regexp.MustCompile(`data-status="down"><span class="pb-icon"></span>down</span>`).MatchString(body) {
		t.Errorf("no down probe badge")
	}
}

func TestStackPageNames(t *testing.T) {
	snap := builtSnap()
	snap.Sources = nil
	rt := newRouter(t, snap, true)
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/stacks/shop", 200},
		{"/stacks/my.app_2", 200},
		{"/stacks/a-b", 200},
		{"/stacks/_unmanaged", 200},
		{"/stacks/UPPER", 404},
		{"/stacks/..%2Fx", 404},
		{"/stacks/%2e%2e", 404},
		{"/stacks/" + strings.Repeat("a", 256), 404},
		{"/stacks/gone", 404},
	} {
		rec := get(rt, tc.path)
		if rec.Code != tc.code {
			t.Errorf("%s: %d, want %d", tc.path, rec.Code, tc.code)
		}
	}
	// The pseudo-stack lists its containers, linked under it.
	if body := get(rt, "/stacks/_unmanaged").Body.String(); !strings.Contains(body, `href="/stacks/_unmanaged/c/loose-one"`) {
		t.Errorf("unmanaged page lacks the container link")
	}
	// With no unmanaged containers there is no such stack.
	snap.Unmanaged = nil
	if rec := get(newRouter(t, snap, true), "/stacks/_unmanaged"); rec.Code != 404 {
		t.Errorf("empty _unmanaged: %d", rec.Code)
	}
}

func TestStackPageManifestOnly(t *testing.T) {
	snap := inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks:  []inventory.Stack{{Name: "ghost", Source: inventory.SourceManifest, Health: "empty", Description: "declared only"}},
	}
	rec := get(newRouter(t, snap, true), "/stacks/ghost")
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, want := range []string{"No containers", "This stack is declared in a manifest but nothing is running.", "no containers</span>", "0/0", "No routes. Nothing in the Caddyfile or the manifest points here."} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "<tbody>") {
		t.Errorf("a table without rows")
	}
}

func TestStackPagePromDown(t *testing.T) {
	s, c := hostServer(t, testutil.Env("PROMETHEUS_URL", "http://127.0.0.1:1"))
	res, body := s.Get(t, c, "/stacks/shop")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if !strings.Contains(body, "—") {
		t.Errorf("no dash")
	}
	if strings.Contains(body, `<svg class="pb-spark`) || strings.Contains(body, "pb-tile__bg") {
		t.Errorf("sparkline without metrics")
	}
	if n := strings.Count(body, "Metrics unavailable"); n != 1 {
		t.Errorf("%d metrics notices, want 1", n)
	}
	if regexp.MustCompile(`d="[^"]*(NaN|Inf)`).MatchString(body) {
		t.Errorf("non-finite in a path")
	}
}

func TestStackPageNoSecrets(t *testing.T) {
	s, c := hostServer(t)
	for _, p := range []string{"/stacks/shop", "/stacks/wiki", "/stacks/_unmanaged"} {
		_, body := s.Get(t, c, p)
		for _, secret := range []string{"hunter2", "$2y$", "requirepass", "curl -u", "fakehash"} {
			if strings.Contains(body, secret) {
				t.Errorf("%s contains %q", p, secret)
			}
		}
	}
}

// Text from the world (alert names and summaries, a stack's description) is
// escaped on every page that shows it.
func TestPagesEscapeText(t *testing.T) {
	const evil = "<script>x</script>"
	snap := inventory.Snapshot{
		BuiltAt: time.Now(),
		HostAlerts: []inventory.Alert{{Name: evil, Severity: "warning", State: "active",
			Annotations: map[string]string{"summary": evil}}},
		Stacks: []inventory.Stack{{Name: "shop", Description: evil, Health: "ok",
			Alerts: []inventory.Alert{{Name: evil, Severity: "critical", State: "active",
				Annotations: map[string]string{"summary": evil}}}}},
	}
	rt := newRouter(t, snap, true)
	for _, p := range []string{"/", "/stacks/shop"} {
		body := get(rt, p).Body.String()
		if strings.Contains(body, "<script>x") {
			t.Errorf("%s: raw script text", p)
		}
		if !strings.Contains(body, "&lt;script&gt;x&lt;/script&gt;") {
			t.Errorf("%s: no escaped text", p)
		}
	}
	if body := get(rt, "/stacks/shop").Body.String(); strings.Count(body, "&lt;script&gt;") < 2 {
		t.Errorf("stack page: description and alert not both shown escaped")
	}
}
