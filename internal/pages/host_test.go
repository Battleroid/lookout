package pages_test

import (
	"math"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/testutil"
)

func fp(v float64) *float64 { return &v }

func ser(v ...float64) readings.Series { return readings.Series{Points: v} }

func sameSeries(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if math.IsNaN(a[i]) != math.IsNaN(b[i]) || (!math.IsNaN(a[i]) && a[i] != b[i]) {
			return false
		}
	}
	return true
}

func TestHostView(t *testing.T) {
	nan := math.NaN()
	t0 := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	alert := func(name, sev, state string, at time.Time) inventory.Alert {
		return inventory.Alert{Name: name, Severity: sev, State: state, StartsAt: t0.Add(at.Sub(t0)),
			Annotations: map[string]string{"summary": name + " summary"}}
	}
	silenced := alert("Silenced", "critical", "active", t0)
	silenced.SilencedBy = []string{"s1"}
	inhibited := alert("Inhibited", "critical", "active", t0)
	inhibited.InhibitedBy = []string{"i1"}
	snap := inventory.Snapshot{
		BuiltAt: t0,
		Stacks: []inventory.Stack{
			{Name: "shop", Health: "degraded",
				Containers: []inventory.Container{{Name: "shop-api", State: "running"}, {Name: "shop-db", State: "exited"}, {Name: "shop-x", State: "running"}},
				Routes:     []inventory.Route{{Exposure: "public"}, {Exposure: "lan_only"}, {Exposure: "public"}},
				Alerts:     []inventory.Alert{alert("ShopCritical", "critical", "active", t0.Add(2*time.Hour)), silenced}},
			{Name: "wiki", Health: "ok",
				Containers: []inventory.Container{{Name: "wiki-web", State: "running"}},
				Alerts:     []inventory.Alert{alert("WikiCritical", "critical", "active", t0.Add(30*time.Minute)), inhibited, alert("Gone", "critical", "suppressed", t0)}},
			{Name: "empty", Health: "empty"},
		},
		Unmanaged: []inventory.Container{{Name: "loose", State: "running"}},
		HostAlerts: []inventory.Alert{
			alert("HostInfo", "info", "active", t0),
			alert("HostWarn", "warning", "active", t0.Add(time.Hour)),
			alert("HostOld", "warning", "active", t0.Add(10*time.Minute)),
		},
		HostTargets: []inventory.MetricTarget{{Job: "node", Instance: "192.0.2.1:9100", Health: "up"}},
	}
	r := readings.Readings{
		Host: readings.Host{
			CPU: ser(0.1, 0.2), Mem: ser(0.5), Load1: ser(1), MemTotal: fp(16 << 30),
			Pools: []readings.Pool{
				{Name: "fast", Health: "ONLINE", Healthy: true, Size: fp(1000), Allocated: fp(250)},
				{Name: "bad", Health: "DEGRADED", Size: fp(1000), Allocated: fp(1500), ScrubErrors: fp(2)},
				{Name: "none", Health: "ONLINE", Healthy: true},
			},
			Disks: []readings.Disk{{Device: "sda", Passed: true}, {Device: "sdb"}, {Device: "sdc", Passed: true}},
		},
		Containers: map[string]readings.ContainerReading{
			"shop-api": {CPU: ser(1, nan, nan), Mem: ser(100, 100, nan)},
			"shop-db":  {CPU: ser(2, nan, 3), Mem: ser(50, nan, nan)},
			"loose":    {CPU: ser(4, 4, 4)},
		},
	}
	hp := pages.HostView(snap, r)

	var names []string
	for _, a := range hp.Firing {
		names = append(names, a.Name)
	}
	want := "WikiCritical ShopCritical HostOld HostWarn HostInfo"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("firing = %q, want %q", got, want)
	}
	for _, a := range hp.Firing {
		switch a.Name {
		case "ShopCritical":
			if a.Stack != "shop" || a.Summary != "ShopCritical summary" {
				t.Errorf("shop alert = %+v", a)
			}
		case "HostOld":
			if a.Stack != "" {
				t.Errorf("host alert has stack %q", a.Stack)
			}
		}
	}

	if n := len(hp.Stacks); n != 4 || hp.Stacks[3].Name != inventory.UnmanagedStack {
		t.Fatalf("stacks = %+v", hp.Stacks)
	}
	shop := hp.Stacks[0]
	if shop.Running != 2 || shop.Total != 3 || shop.Routes != 3 || strings.Join(shop.Exposures, ",") != "lan_only,public" || shop.Health != "degraded" {
		t.Errorf("shop row = %+v", shop)
	}
	if !sameSeries(shop.CPU.Points, []float64{3, nan, 3}) || !sameSeries(shop.Mem.Points, []float64{150, 100, nan}) {
		t.Errorf("shop cpu %v mem %v", shop.CPU.Points, shop.Mem.Points)
	}
	if e := hp.Stacks[2]; e.Name != "empty" || e.Total != 0 || len(e.CPU.Points) != 0 {
		t.Errorf("empty row = %+v", e)
	}
	if u := hp.Stacks[3]; u.Total != 1 || u.Running != 1 || !sameSeries(u.CPU.Points, []float64{4, 4, 4}) {
		t.Errorf("unmanaged row = %+v", u)
	}

	if len(hp.Pools) != 3 {
		t.Fatalf("pools = %+v", hp.Pools)
	}
	if p := hp.Pools[0]; p.UsedPct != 25 || !p.Healthy {
		t.Errorf("fast = %+v", p)
	}
	if p := hp.Pools[1]; p.UsedPct != 100 || p.Healthy || p.ScrubErrors != 2 {
		t.Errorf("bad (clamped) = %+v", p)
	}
	if p := hp.Pools[2]; p.UsedPct != 0 {
		t.Errorf("no sizes = %+v", p)
	}
	if hp.Disks.PassedCount != 2 || strings.Join(hp.Disks.FailedDisks, ",") != "sdb" {
		t.Errorf("disks = %+v", hp.Disks)
	}
	if len(hp.Agents) != 1 || len(hp.Notices) != 0 || !hp.BuiltAt.Equal(t0) {
		t.Errorf("agents %d notices %+v built %v", len(hp.Agents), hp.Notices, hp.BuiltAt)
	}
	if len(hp.Tiles) != 3 {
		t.Errorf("tiles = %+v", hp.Tiles)
	}
}

func TestHostViewNotices(t *testing.T) {
	snap := inventory.Snapshot{BuiltAt: time.Now()}
	hp := pages.HostView(snap, readings.Readings{Disabled: true})
	if len(hp.Notices) != 1 || !strings.Contains(hp.Notices[0].Title, "not configured") {
		t.Errorf("disabled: %+v", hp.Notices)
	}
	hp = pages.HostView(snap, readings.Readings{Problems: []string{"host metrics unavailable", "route metrics unavailable"}})
	if len(hp.Notices) != 1 || hp.Notices[0].Body != "host metrics unavailable; route metrics unavailable" {
		t.Errorf("problems: %+v", hp.Notices)
	}
}

// hostServer starts the app on the fake world and waits for the first build.
func hostServer(t *testing.T, opts ...testutil.Option) (*testutil.Server, *http.Client) {
	t.Helper()
	src, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, append([]testutil.Option{src}, opts...)...)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, body := s.Get(t, c, "/"); !strings.Contains(body, "Reading the host") {
			return s, c
		}
		if time.Now().After(deadline) {
			t.Fatal("inventory never built")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHostPageRenders(t *testing.T) {
	s, c := hostServer(t)
	res, body := s.Get(t, c, "/")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{
		`href="/stacks/shop"`, `href="/stacks/wiki"`, `href="/stacks/_unmanaged"`,
		"sdb", `data-vars="--w:`, `pb-storage--compact`, "pb-tile__bg", `<svg class="pb-spark`,
		"ProbeFailed", "shop error rate above 5%", "Firing alerts", `aria-sort="none"`, "pb-th-sort",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "DiskSpaceLow") {
		t.Errorf("silenced alert shown")
	}
	if strings.Contains(body, "Metrics unavailable") || strings.Contains(body, "not configured") {
		t.Errorf("metrics notice with metrics up")
	}
	if strings.Contains(body, "NaN") {
		t.Errorf("NaN in page")
	}
}

func TestHostPagePromDown(t *testing.T) {
	s, c := hostServer(t, testutil.Env("PROMETHEUS_URL", "http://127.0.0.1:1"))
	res, body := s.Get(t, c, "/")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if !strings.Contains(body, "—") {
		t.Errorf("no dash")
	}
	if strings.Contains(body, `<svg class="pb-spark`) || strings.Contains(body, "pb-tile__bg") {
		t.Errorf("sparkline without metrics")
	}
	if got := noticeTitles(t, body); len(got) != 1 || got[0] != "Metrics unavailable" {
		t.Errorf("notices = %q, want only the metrics notice", got)
	}
	if strings.Contains(body, "d=\"M") && regexp.MustCompile(`d="[^"]*(NaN|Inf)`).MatchString(body) {
		t.Errorf("non-finite in a path")
	}
}

var noticeRE = regexp.MustCompile(`(?s)<div class="pb-notice"[^>]*>.*?<p class="pb-notice__title">([^<]*)</p>`)

// noticeTitles lists the title of every Notice element on a page, in order.
func noticeTitles(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, m := range noticeRE.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	if n := strings.Count(body, `class="pb-notice"`); n != len(out) {
		t.Fatalf("%d notice elements but %d titles", n, len(out))
	}
	return out
}

// One outage, one notice: with the metrics notice up, the Prometheus-backed
// sources are not listed again as down. Other sources still are.
func TestOneNoticePerOutage(t *testing.T) {
	snap := builtSnap()
	snap.Sources = []inventory.SourceStatus{
		{Name: inventory.NameDocker, State: inventory.StateDown, Error: "unreachable"},
		{Name: inventory.NamePrometheus, State: inventory.StateDown, Error: "timeout"},
		{Name: inventory.NameDatasets, State: inventory.StateDown, Error: "timeout"},
		{Name: inventory.NameAlertmanager, State: inventory.StateOK},
	}
	rt := newRouter(t, snap, true) // no Reader: the metrics notice is up
	for _, p := range []string{"/", "/stacks/shop", "/stacks/shop/c/shop-api"} {
		body := get(rt, p).Body.String()
		if got := noticeTitles(t, body); len(got) != 2 || got[0] != "Some sources are down." || got[1] != "Metrics are not configured" {
			t.Errorf("%s: notices = %q, want the sources and metrics notices", p, got)
		}
		if !strings.Contains(body, "docker: unreachable") || strings.Contains(body, "prometheus: timeout") || strings.Contains(body, "prometheus_datasets: timeout") {
			t.Errorf("%s: sources notice lists the wrong sources", p)
		}
	}
}

func TestHostPageNoSecrets(t *testing.T) {
	s, c := hostServer(t)
	_, body := s.Get(t, c, "/")
	for _, secret := range []string{"hunter2", "$2y$", "requirepass", "curl -u", "fakehash"} {
		if strings.Contains(body, secret) {
			t.Errorf("page contains %q", secret)
		}
	}
}
