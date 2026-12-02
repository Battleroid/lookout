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
	if len(sp.Notices) != 1 || sp.Notices[0].Title != "Metrics unavailable" {
		t.Errorf("notices = %+v", sp.Notices)
	}
	if sp, _ = pages.StackView(snap, readings.Readings{Disabled: true}, "wiki"); len(sp.Notices) != 1 || !strings.Contains(sp.Notices[0].Title, "not configured") {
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
	shop, _ := s.App.Inventory().Snapshot().Stack("shop")
	// The restarts and req/s tiles and the log errors tile (Loki is not
	// configured here), and every container's CPU and memory.
	if n := strings.Count(body, `<div class="pb-tile__value">—</div>`); n != 3 {
		t.Errorf("%d dashed tiles, want 3", n)
	}
	if n, want := strings.Count(body, `<span class="pb-metric__value">—</span>`), 2*len(shop.Containers); n != want {
		t.Errorf("%d dashed container metrics, want %d", n, want)
	}
	if strings.Contains(body, `<svg class="pb-spark`) || strings.Contains(body, "pb-tile__bg") {
		t.Errorf("sparkline without metrics")
	}
	// The outage is one notice; the shop's firing alerts keep theirs.
	var outage []string
	var titles []string
	alertsNotices := 0
	for _, ti := range noticeTitles(t, body) {
		if ti == "Source unavailable" { // the Alerts tab's own notice, one per failed source
			alertsNotices++
			continue
		}
		titles = append(titles, ti)
	}
	if alertsNotices != 1 {
		t.Errorf("%d Alerts tab notices, want 1 (Prometheus is down, Alertmanager is not configured)", alertsNotices)
	}
	if len(titles) != 2 {
		t.Errorf("notices = %q, want the metrics and firing-alerts notices", titles)
	}
	for _, title := range titles {
		if !strings.Contains(title, "firing:") {
			outage = append(outage, title)
		}
	}
	if len(outage) != 1 || outage[0] != "Metrics unavailable" {
		t.Errorf("outage notices = %q, want only the metrics notice", outage)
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
	const evilAttr = `img"><script>y</script>` // breaks out of an attribute unless escaped
	snap := inventory.Snapshot{
		BuiltAt: time.Now(),
		HostAlerts: []inventory.Alert{{Name: evil, Severity: "warning", State: "active",
			Annotations: map[string]string{"summary": evil}}},
		Stacks: []inventory.Stack{{Name: "shop", Description: evil, Health: "ok",
			Containers: []inventory.Container{{Name: "shop-api", State: "running", Image: evilAttr}},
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
	// The image name sits in the midtrunc's title attribute, too.
	for _, p := range []string{"/stacks/shop", "/stacks/shop/c/shop-api"} {
		body := get(rt, p).Body.String()
		if strings.Contains(body, `"><script>y`) || strings.Contains(body, "<script>y") {
			t.Errorf("%s: image name breaks out of its attribute", p)
		}
		if !strings.Contains(body, `title="img&#34;&gt;&lt;script&gt;y&lt;/script&gt;"`) {
			t.Errorf("%s: no escaped image title", p)
		}
	}
}

func TestRouteLink(t *testing.T) {
	snap := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{Name: "shop", Routes: []inventory.Route{
		{FQDN: "shop.example.com", Path: "@evil.example"},
		{FQDN: "shop.example.com", Path: "/a@b"},
		{FQDN: "shop.example.com", Path: "x"},
		{FQDN: "*.example.com", Path: "/"},
		{FQDN: "host:8443", Path: "/"},
		{FQDN: "u@shop.example.com", Path: "/"},
		{FQDN: "", Path: "/"},
		{FQDN: "shop.example.com", Path: "/docs"},
		{FQDN: "Shop.Example.com", Path: ""},
		{FQDN: "\u212Aitchen.example.com", Path: "/"}, // Kelvin sign: lowercases to ASCII k
		{FQDN: "shop.example.com.", Path: "/"},
		{FQDN: "shop.example.com", Path: "//x"},
		{FQDN: "shop.example.com", Path: "/a%40b"},
	}}}}
	sp, _ := pages.StackView(snap, readings.Readings{}, "shop")
	want := []string{"", "", "", "", "", "", "", "https://shop.example.com/docs", "https://shop.example.com",
		"", "", "https://shop.example.com//x", "https://shop.example.com/a%40b"}
	for i, w := range want {
		if sp.Routes[i].Link != w {
			t.Errorf("route %d (%q %q): link %q, want %q", i, sp.Routes[i].FQDN, sp.Routes[i].Path, sp.Routes[i].Link, w)
		}
	}
	if h := sp.Routes[8].Host; h != "shop.example.com" {
		t.Errorf("host of the mixed-case route = %q", h)
	}
	body := get(newRouter(t, snap, true), "/stacks/shop").Body.String()
	// The link text is the host the link points to, not the fqdn as written.
	if !strings.Contains(body, `href="https://shop.example.com" target="_blank" rel="noopener noreferrer">shop.example.com</a>`) {
		t.Errorf("link text is not the linked host")
	}
	// Only links matter: the Diagrams tab shows every route host as text, with a title.
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		if strings.HasSuffix(m[1], "evil.example") || strings.HasPrefix(m[1], "https://*") || strings.HasSuffix(m[1], "host:8443") {
			t.Errorf("unsafe route rendered as a link: %q", m[1])
		}
	}
}

// A route whose host has a non-ASCII byte gets no readings, not those of the
// ASCII host it would lowercase into.
func TestRouteReadingsASCIIKey(t *testing.T) {
	up := true
	snap := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{Name: "shop", Routes: []inventory.Route{
		{FQDN: "\u212Aitchen.example.com", Path: "/"},
		{FQDN: "Kitchen.example.com", Path: "/"},
	}}}}
	r := readings.Readings{Hosts: map[string]readings.HostReading{"kitchen.example.com": {Requests: ser(3), ProbeUp: &up}}}
	sp, _ := pages.StackView(snap, r, "shop")
	if k := sp.Routes[0]; k.ProbeUp != nil || k.ReqRate != nil {
		t.Errorf("Kelvin route has the ASCII host's readings: %+v", k)
	}
	if a := sp.Routes[1]; a.ProbeUp == nil || a.ReqRate == nil || *a.ReqRate != 3 {
		t.Errorf("ASCII route lacks its readings: %+v", a)
	}
}

func storageSnap() inventory.Snapshot {
	i64 := func(v int64) *int64 { return &v }
	return inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{
		{
			Name:       "shop",
			Containers: []inventory.Container{{Name: "shop-api", State: "running"}},
			Networks: []inventory.NetworkRef{
				{Name: "proxy", Driver: "bridge", Shared: true, Subnets: []string{"192.0.2.0/24"}, Members: []inventory.NetMember{
					{Container: "shop-api", Stack: "shop", IP: "192.0.2.2"},
					{Container: "wiki-web", Stack: "wiki", IP: "192.0.2.3"},
					{Container: "loose-one", IP: "192.0.2.4"},
				}},
				{Name: "shop_default", Driver: "bridge", Internal: true, Members: []inventory.NetMember{{Container: "shop-api", Stack: "shop"}}},
			},
			Mounts: []inventory.MountRef{
				{Container: "shop-api", Type: "bind", Source: "/srv/appdata/shop/db", Destination: "/var/lib/db", RW: true, Volume: "db", Dataset: "tank/appdata/shop/db", UsedBytes: i64(100)},
				{Container: "shop-api", Type: "bind", Source: "/srv/appdata/shop/cfg", Destination: "/etc/shop", Dataset: "tank/appdata/shop/cfg", Inferred: true},
				{Container: "shop-api", Type: "bind", Source: "/etc/localtime", Destination: "/etc/localtime"},
				{Container: "shop-api", Type: "volume", Source: "shop_cache", Destination: "/cache", RW: true},
				{Container: "shop-api", Type: "tmpfs", Destination: "/tmp", RW: true},
				{Source: "/srv/data/media", DataMount: true, ReadOnly: true, Dataset: "tank/media"},
			},
			Volumes: []inventory.Volume{
				{Name: "db", Dataset: "tank/appdata/shop/db", Path: "/srv/appdata/shop/db", QuotaBytes: 1000},
				{Name: "spare", Path: "/srv/appdata/shop/spare"},
				{Name: "ds-only", Dataset: "tank/appdata/shop/other"},
			},
		},
		{Name: "wiki"},
	}, Unmanaged: []inventory.Container{{Name: "loose-one", State: "running"}}}
}

func TestNetworkRows(t *testing.T) {
	sp, _ := pages.StackView(storageSnap(), readings.Readings{}, "shop")
	if len(sp.Networks) != 2 || sp.Networks[0].Name != "shop_default" || sp.Networks[1].Name != "proxy" {
		t.Fatalf("networks = %+v", sp.Networks)
	}
	proxy := sp.Networks[1]
	var own []string
	for _, m := range proxy.Members {
		if proxy.Own(m) {
			own = append(own, m.Container)
		}
	}
	if len(proxy.Members) != 3 || strings.Join(own, ",") != "shop-api" {
		t.Errorf("proxy members %+v, own %v", proxy.Members, own)
	}

}

func TestStorageRows(t *testing.T) {
	r := readings.Readings{Datasets: map[string]readings.DatasetReading{
		"tank/appdata/shop/db": {Used: fp(250), Quota: fp(500)},
		"tank/media":           {Used: fp(math.NaN()), Quota: fp(0)},
	}}
	sp, _ := pages.StackView(storageSnap(), r, "shop")
	if len(sp.Storage) != 6 {
		t.Fatalf("storage = %d rows", len(sp.Storage))
	}
	db := sp.Storage[0]
	if db.Quota == nil || *db.Quota != 500 || db.UsedPct == nil || *db.UsedPct != 50 || *db.Used != 250 {
		t.Errorf("db (reading quota beats the manifest's 1000, reading used beats 100) = %+v", db)
	}
	// Without a reading the manifest quota and the mount's used bytes apply.
	sp2, _ := pages.StackView(storageSnap(), readings.Readings{}, "shop")
	if q, p := sp2.Storage[0].Quota, sp2.Storage[0].UsedPct; q == nil || *q != 1000 || p == nil || *p != 10 {
		t.Errorf("manifest fallback: quota %v pct %v", q, p)
	}
	// Over quota clamps.
	sp3, _ := pages.StackView(storageSnap(), readings.Readings{Datasets: map[string]readings.DatasetReading{"tank/appdata/shop/db": {Used: fp(900), Quota: fp(500)}}}, "shop")
	if p := sp3.Storage[0].UsedPct; p == nil || *p != 100 {
		t.Errorf("clamp: %v", p)
	}
	cfg := sp.Storage[1]
	if cfg.Dataset == "" || cfg.Quota != nil || cfg.UsedPct != nil {
		t.Errorf("no quota: %+v", cfg)
	}
	if b := sp.Storage[2]; b.Dataset != "" || b.Quota != nil || b.Used != nil {
		t.Errorf("bind = %+v", b)
	}
	if v := sp.Storage[3]; v.Type != "volume" || v.Dataset != "" || v.Quota != nil {
		t.Errorf("volume = %+v", v)
	}
	if m := sp.Storage[4]; m.Type != "tmpfs" || m.Mode() != "rw" {
		t.Errorf("tmpfs = %+v", m)
	}
	if d := sp.Storage[5]; !d.DataMount || d.Mode() != "ro" || d.Quota != nil || d.Used != nil {
		t.Errorf("data mount (zero quota, NaN used ignored) = %+v", d)
	}
	var names []string
	for _, v := range sp.Volumes {
		names = append(names, v.Name)
	}
	if strings.Join(names, ",") != "spare,ds-only" {
		t.Errorf("unmounted volumes = %v", names)
	}
}

func TestStackPageNetworksStorageRender(t *testing.T) {
	snap := storageSnap()
	snap.Sources = []inventory.SourceStatus{{Name: inventory.NameDocker, State: inventory.StateDown, Error: "unreachable"}}
	body := get(newRouter(t, snap, true), "/stacks/shop").Body.String()
	for _, want := range []string{
		"192.0.2.0/24", `href="/stacks/wiki"`, "unmanaged", "this stack", "internal</span>", ">shared<",
		`data-vars="--w:10.0%`, "inferred", "Declared volumes not mounted", "spare", `data-storage`,
		"container data may be stale",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if regexp.MustCompile(`[\s"']style=`).MatchString(body) {
		t.Errorf("inline style in the page")
	}
	if strings.Contains(body, "Docker is unreachable") || strings.Count(body, "Some sources are down.") != 1 {
		t.Errorf("docker down is not one notice")
	}
	// The /etc/localtime bind has no dataset and no usage: both cells are dashes.
	var row string
	for _, tr := range strings.Split(body, "<tr>") {
		if strings.Contains(tr, "/etc/localtime") && strings.Contains(tr, "<td") {
			row = tr
		}
	}
	if row == "" || strings.Count(row, "—</td>") < 3 { // container is set; dataset, usage and snapshot are dashes
		t.Errorf("bind row = %s", row)
	}
	if strings.Contains(row, "pb-storage") || strings.Contains(row, "inferred") {
		t.Errorf("bind row has a bar or pill: %s", row)
	}
}

// A manifest data mount no container uses shows ro only when the manifest
// says read_only. One a container mounts is ro when either the manifest or
// Docker says so.
func TestDataMountMode(t *testing.T) {
	snap := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{Name: "shop", Mounts: []inventory.MountRef{
		{Source: "/srv/data/writable", DataMount: true},
		{Source: "/srv/data/media", DataMount: true, ReadOnly: true},
		{Container: "shop-api", Type: "bind", Source: "/srv/data/docker-ro", Destination: "/a", DataMount: true},
		{Container: "shop-api", Type: "bind", Source: "/srv/data/manifest-ro", Destination: "/b", DataMount: true, ReadOnly: true, RW: true},
		{Container: "shop-api", Type: "bind", Source: "/srv/data/both-rw", Destination: "/c", DataMount: true, RW: true},
	}}}}
	body := get(newRouter(t, snap, true), "/stacks/shop").Body.String()
	for src, mode := range map[string]string{
		"/srv/data/writable": "rw", "/srv/data/media": "ro",
		"/srv/data/docker-ro": "ro", "/srv/data/manifest-ro": "ro", "/srv/data/both-rw": "rw",
	} {
		var row string
		for _, tr := range strings.Split(body, "<tr>") {
			if strings.Contains(tr, `title="`+src+`"`) {
				row = tr
			}
		}
		if !strings.Contains(row, `<span class="pb-pill">`+mode+`</span>`) {
			t.Errorf("%s: mode is not %s: %s", src, mode, row)
		}
	}
}

func TestUnmountedVolumeMatchedByDataset(t *testing.T) {
	snap := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{{
		Name: "shop",
		Mounts: []inventory.MountRef{
			{Container: "shop-api", Type: "bind", Source: "/elsewhere/db", Destination: "/db", Dataset: "tank/appdata/shop/db"},
			{Container: "shop-api", Type: "tmpfs", Destination: "/tmp"},
		},
		Volumes: []inventory.Volume{
			{Name: "by-dataset", Dataset: "tank/appdata/shop/db", Path: "/srv/other"}, // path matches nothing, dataset does
			{Name: "orphan", Dataset: "tank/appdata/shop/orphan"},
		},
	}}}
	sp, _ := pages.StackView(snap, readings.Readings{}, "shop")
	if len(sp.Volumes) != 1 || sp.Volumes[0].Name != "orphan" {
		t.Errorf("unmounted = %+v, want only orphan", sp.Volumes)
	}
	// The tmpfs mount has no source: its cell is a dash, with no empty midtrunc.
	body := get(newRouter(t, snap, true), "/stacks/shop").Body.String()
	for _, tr := range strings.Split(body, "<tr>") {
		if strings.Contains(tr, ">/tmp<") && strings.Contains(tr, `title=""`) {
			t.Errorf("tmpfs row has an empty source: %s", tr)
		}
	}
	if !strings.Contains(body, `<td class="pb-mono">—</td>`) {
		t.Errorf("no dash for the tmpfs source")
	}
}

func TestSourcesNoticeStaleOnlyForDocker(t *testing.T) {
	snap := builtSnap()
	snap.Sources = []inventory.SourceStatus{{Name: inventory.NameAlertmanager, State: inventory.StateDown, Error: "timeout"}}
	if body := get(newRouter(t, snap, true), "/stacks/shop").Body.String(); !strings.Contains(body, "alertmanager: timeout") || strings.Contains(body, "may be stale") {
		t.Errorf("non-docker source marked stale")
	}
}
