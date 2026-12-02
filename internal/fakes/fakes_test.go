package fakes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

type rig struct {
	w       *World
	dockerS string // raw base URL
	dc      *docker.Client
	pc      *prom.Client
	lc      *loki.Client
	ac      *alertmanager.Client
	promS   string
	lokiS   string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	w := New()
	d, p, l, a := w.Handlers()
	ds, ps, ls, as := httptest.NewServer(d), httptest.NewServer(p), httptest.NewServer(l), httptest.NewServer(a)
	t.Cleanup(func() { ds.CloseClientConnections(); ds.Close(); ps.Close(); ls.Close(); as.Close() })
	dc, err := docker.New("tcp://"+strings.TrimPrefix(ds.URL, "http://"), nil)
	if err != nil {
		t.Fatal(err)
	}
	hc := httpx.New(5*time.Second, 16<<20)
	return &rig{w: w, dockerS: ds.URL, dc: dc, pc: prom.New(ps.URL, hc), lc: loki.New(ls.URL, hc), ac: alertmanager.New(as.URL, hc), promS: ps.URL, lokiS: ls.URL}
}

func (r *rig) idOf(t *testing.T, name string) string {
	t.Helper()
	cs, err := r.dc.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Names[0] == name {
			return c.ID
		}
	}
	t.Fatalf("no container %s", name)
	return ""
}

func TestDockerWorld(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	v, err := r.dc.Version(ctx)
	if err != nil || v.APIVersion != "1.47" {
		t.Fatalf("version %+v %v", v, err)
	}
	cs, err := r.dc.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	projects := map[string][]string{}
	for _, c := range cs {
		projects[c.Project] = append(projects[c.Project], c.Names[0])
	}
	if len(projects["shop"]) != 4 || len(projects["wiki"]) != 1 || len(projects["edge"]) != 1 || len(projects[""]) != 1 {
		t.Fatalf("projects %v", projects)
	}
	c, err := r.dc.Inspect(ctx, r.idOf(t, "shop-api"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Cmd != docker.Hidden || c.Healthcheck != docker.Hidden || c.Service != "api" || len(c.DependsOn) != 1 || c.DependsOn[0] != "db" {
		t.Fatalf("inspect %+v", c)
	}
	if len(c.Networks) != 2 || len(c.Mounts) == 0 {
		t.Fatalf("networks/mounts %+v", c)
	}
	if strings.Contains(strings.ReplaceAll(strings.Join(c.EnvKeys, ","), "DB_PASSWORD", ""), "hunter2") {
		t.Fatal("env value leaked")
	}
	ns, err := r.dc.Networks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, n := range ns {
		names[n.Name] = n.ID
	}
	for _, want := range []string{"proxy", "monitoring", "shop_default", "wiki_default"} {
		if names[want] == "" {
			t.Fatalf("missing network %s in %v", want, names)
		}
	}
	n, err := r.dc.Network(ctx, names["proxy"])
	if err != nil || len(n.Containers) < 3 {
		t.Fatalf("network %+v %v", n, err)
	}
	if imgs, err := r.dc.Images(ctx); err != nil || len(imgs) == 0 {
		t.Fatalf("images %v %v", imgs, err)
	}
}

// The fake serves raw Docker JSON, secrets included, so the client's
// redaction is what actually protects them.
func TestDockerRawCarriesPlantedSecrets(t *testing.T) {
	r := newRig(t)
	id := r.idOf(t, "shop-api")
	resp, err := http.Get(r.dockerS + "/v1.47/containers/" + id + "/json")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, s := range []string{"DB_PASSWORD=hunter2", "--requirepass", "curl -u u:hunter2", "x.basicauth.users", "$2y$05$fakehash", "postgres://u:hunter2@db"} {
		if !strings.Contains(string(b), s) {
			t.Errorf("raw inspect lacks %q", s)
		}
	}
	// ...and nothing that leaves the client keeps them.
	c, err := r.dc.Inspect(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(append(c.EnvKeys, c.Cmd, c.Healthcheck, c.Labels["x.basicauth.users"]), "|"); strings.Contains(got, "hunter2") || strings.Contains(got, "fakehash") {
		t.Fatalf("leak: %s", got)
	}
}

func TestDockerProtocol(t *testing.T) {
	r := newRig(t)
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(m, r.dockerS+"/v1.47/containers/json", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", m, resp.StatusCode)
		}
	}
	// HEAD behaves like GET without a body on allowed paths.
	for p, want := range map[string]int{"/v1.47/containers/json": 200, "/v1.47/events": 200, "/v1.47/nope": 404} {
		resp, err := http.Head(r.dockerS + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("HEAD %s: %d", p, resp.StatusCode)
		}
	}
	// /networks omits Containers; /networks/{id} has them.
	var list []map[string]any
	resp, err := http.Get(r.dockerS + "/v1.47/networks")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	for _, n := range list {
		if _, has := n["Containers"]; has {
			t.Errorf("network %v lists containers", n["Name"])
		}
	}
	resp, err = http.Get(r.dockerS + "/v1.47/networks/" + hexID("network:proxy"))
	if err != nil {
		t.Fatal(err)
	}
	var one map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&one)
	_ = resp.Body.Close()
	if _, has := one["Containers"]; !has {
		t.Error("network by id lacks containers")
	}
	for _, p := range []string{"/v1.47/nope", "/containers/json", "/v1.47/containers/abc/json", "/v1.47/exec"} {
		resp, err := http.Get(r.dockerS + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func (w *World) waitSubs(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 500; i++ {
		w.mu.Lock()
		got := len(w.subs)
		w.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("events subscriber never connected")
}

func next(t *testing.T, ch <-chan docker.Event) docker.Event {
	t.Helper()
	select {
	case e, ok := <-ch:
		if !ok {
			t.Fatal("event stream closed")
		}
		return e
	case <-time.After(3 * time.Second):
		t.Fatal("no event")
	}
	return docker.Event{}
}

func TestStopEmitsDie(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evs, _ := r.dc.Events(ctx, time.Time{})
	r.w.waitSubs(t, 1)
	id := r.idOf(t, "shop-api")
	r.w.Stop("shop-api")
	k, e, st := next(t, evs), next(t, evs), next(t, evs)
	if k.Action != "kill" || st.Action != "stop" || k.ID != id || st.ID != id {
		t.Fatalf("order %s %s %s", k.Action, e.Action, st.Action)
	}
	if e.Type != "container" || e.Action != "die" || e.ID != id || e.Project != "shop" {
		t.Fatalf("event %+v", e)
	}
	for k, v := range e.Attributes {
		if strings.Contains(v, "hunter2") || strings.Contains(v, "fakehash") {
			t.Fatalf("attribute %s leaked", k)
		}
	}
	if e.Attributes["x.basicauth.users"] != docker.Hidden {
		t.Fatalf("attributes %v", e.Attributes)
	}
	cs, _ := r.dc.Containers(context.Background())
	for _, c := range cs {
		if c.Names[0] == "shop-api" && c.State != "exited" {
			t.Fatalf("state %s", c.State)
		}
	}
	tg, err := r.pc.Targets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range tg {
		if x.ScrapeURL == "shop-api:9090" && x.Health != "down" {
			t.Fatalf("target %+v", x)
		}
	}
}

func TestAddStackEmitsCreateStart(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evs, _ := r.dc.Events(ctx, time.Time{})
	r.w.waitSubs(t, 1)
	r.w.AddStack("blog")
	a, b := next(t, evs), next(t, evs)
	if a.Action != "create" || b.Action != "start" || a.Project != "blog" || a.ID != b.ID {
		t.Fatalf("events %+v %+v", a, b)
	}
	cs, _ := r.dc.Containers(context.Background())
	found := false
	for _, c := range cs {
		found = found || (c.Project == "blog" && c.ID == a.ID && c.State == "running")
	}
	if !found {
		t.Fatal("new stack not listed")
	}
}

func TestDropEventsClosesStream(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evs, errs := r.dc.Events(ctx, time.Time{})
	r.w.waitSubs(t, 1)
	r.w.DropEvents()
	select {
	case _, ok := <-evs:
		if ok {
			t.Fatal("unexpected event")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream not closed")
	}
	if err := <-errs; !errors.Is(err, docker.ErrStreamEnded) {
		t.Fatalf("err %v", err)
	}
	// A new connection works again.
	evs, _ = r.dc.Events(ctx, time.Time{})
	r.w.waitSubs(t, 1)
	r.w.Stop("wiki-app")
	if e := next(t, evs); e.Action != "kill" {
		t.Fatalf("%+v", e)
	}
}

func TestPrometheus(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	tg, err := r.pc.Targets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	health := map[string]string{}
	for _, x := range tg {
		health[x.ScrapeURL] = x.Health
	}
	if health["shop-api:9090"] != "up" || health["wiki:8080"] != "down" || health["host.docker.internal:9100"] != "up" {
		t.Fatalf("targets %v", health)
	}
	for _, x := range tg {
		if x.Job == "blackbox" && (x.ScrapeURL != "edge-proxy:9115" || x.Labels["instance"] != "https://wiki.example.com/" || x.Health != "up") {
			t.Fatalf("blackbox target %+v", x)
		}
	}
	at := time.Now()
	for _, m := range []string{
		"zfs_dataset_used_bytes", "zfs_dataset_available_bytes", "zfs_dataset_quota_bytes", "zfs_newest_snapshot_timestamp_seconds",
		"zpool_size_bytes", "zpool_allocated_bytes", "zpool_free_bytes", "zpool_healthy",
		"container_memory_working_set_bytes", "container_cpu_usage_seconds_total", "caddy_http_requests_total", "probe_success", "up",
	} {
		v, err := r.pc.Query(ctx, `sum by (x) (`+m+`{a="b"})`, at)
		if err != nil || len(v.Samples) == 0 {
			t.Errorf("%s: %v %v", m, v, err)
		}
	}
	v, _ := r.pc.Query(ctx, "zfs_dataset_used_bytes", at)
	got := map[string]bool{}
	for _, s := range v.Samples {
		got[s.Metric["dataset"]] = true
	}
	if !got["fast/appdata/shop/data"] || got["oldpool/appdata/shop/data"] {
		t.Fatalf("instant datasets %v", got)
	}
	// The stale series is only visible in history.
	m, err := r.pc.QueryRange(ctx, "zfs_dataset_used_bytes", at.Add(-time.Hour), at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	stale := false
	for _, s := range m.Series {
		stale = stale || s.Metric["dataset"] == "oldpool/appdata/shop/data"
	}
	if !stale || len(m.Series[0].Points) < 2 {
		t.Fatalf("range %+v", m)
	}
	// A metric name inside a label value does not select that metric.
	v, err = r.pc.Query(ctx, `unknown_metric{job="zpool_healthy"}`, at)
	if err != nil || len(v.Samples) != 0 {
		t.Fatalf("unknown query: %v %v", v, err)
	}
	pr, _ := http.Post(r.promS+"/api/v1/query", "text/plain", nil)
	_ = pr.Body.Close()
	if pr.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("post: %d", pr.StatusCode)
	}
}

func TestPrometheusCadvisorLabels(t *testing.T) {
	r := newRig(t)
	v, err := r.pc.Query(context.Background(), "container_memory_working_set_bytes", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, s := range v.Samples {
		seen[s.Metric["name"]] = s.Metric["container_label_com_docker_compose_project"]
	}
	if seen["shop-api"] != "shop" || seen["wiki-app"] != "wiki" {
		t.Fatalf("%v", seen)
	}
	if _, ok := seen["metrics-ui"]; !ok {
		t.Fatal("unmanaged container missing from cadvisor")
	}
	r.w.Stop("wiki-app")
	v, _ = r.pc.Query(context.Background(), "container_memory_working_set_bytes", time.Now())
	for _, s := range v.Samples {
		if s.Metric["name"] == "wiki-app" {
			t.Fatal("stopped container still in cadvisor")
		}
	}
}

func TestAlertmanagerAndLoki(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	as, err := r.ac.Alerts(ctx)
	if err != nil || len(as) != 4 {
		t.Fatalf("alerts %v %v", as, err)
	}
	var proj, inst, name, hostOnly bool
	for _, a := range as {
		proj = proj || a.Labels["compose_project"] == "shop"
		inst = inst || a.Labels["instance"] == "https://wiki.example.com/"
		name = name || a.Labels["name"] == "shop-web"
		hostOnly = hostOnly || (a.Labels["compose_project"] == "" && a.Labels["name"] == "" && a.Labels["instance"] == "host.docker.internal:9100")
	}
	if !proj || !inst || !name || !hostOnly {
		t.Fatalf("alerts %+v", as)
	}
	ss, err := r.ac.Silences(ctx)
	if err != nil || len(ss) == 0 {
		t.Fatalf("silences %v %v", ss, err)
	}

	sel, err := loki.Selector("shop", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.lc.QueryRange(ctx, sel, time.Now().Add(-time.Hour), time.Now(), 100)
	if err != nil || len(res.Streams) == 0 {
		t.Fatalf("loki %v %v", res, err)
	}
	levels := map[string]bool{}
	for _, s := range res.Streams {
		if s.Labels["compose_project"] != "shop" || len(s.Entries) == 0 {
			t.Fatalf("stream %+v", s)
		}
		levels[s.Labels["level"]] = true
	}
	if !levels["info"] || !levels["error"] {
		t.Fatalf("levels %v", levels)
	}
	vals, err := r.lc.LabelValues(ctx, "compose_project", time.Now().Add(-time.Hour), time.Now())
	if err != nil || len(vals) != 3 {
		t.Fatalf("label values %v %v", vals, err)
	}
}

func TestManifestAndCaddyfile(t *testing.T) {
	w := New()
	dir := t.TempDir()
	if err := w.WriteManifestDir(dir); err != nil {
		t.Fatal(err)
	}
	ms, probs, err := manifest.Load(dir)
	if err != nil || len(probs) != 0 {
		t.Fatalf("%v %v", probs, err)
	}
	if len(ms["shop"].Volumes) == 0 || ms["shop"].Volumes[0].Dataset != "fast/appdata/shop/data" {
		t.Fatalf("%+v", ms)
	}
	cf := filepath.Join(dir, "Caddyfile")
	if err := WriteCaddyfile(cf); err != nil {
		t.Fatal(err)
	}
	p := caddyfile.NewPoller(cf, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	routes, _, _ := p.Snapshot()
	if len(routes) == 0 {
		t.Fatal("no routes")
	}
	// Every verified route upstream names a container or alias in the Docker world.
	r := newRig(t)
	known := map[string]bool{}
	cs, _ := r.dc.Containers(context.Background())
	for _, s := range cs {
		c, err := r.dc.Inspect(context.Background(), s.ID)
		if err != nil {
			t.Fatal(err)
		}
		known[c.Name] = true
		for _, n := range c.Networks {
			for _, a := range n.Aliases {
				known[a] = true
			}
		}
	}
	for _, rt := range routes {
		if rt.Upstream == "" {
			continue
		}
		host, _, _ := strings.Cut(rt.Upstream, ":")
		if !known[host] {
			t.Errorf("route %s upstream %s has no container", rt.FQDN, rt.Upstream)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "shop.json")); err != nil {
		t.Fatal(err)
	}
}

func TestLokiTimeBasedLevelsAndHostile(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	base := time.Now().Truncate(time.Minute)
	clock := base
	r.w.now = func() time.Time { return clock }
	sel, _ := loki.Selector("shop", nil)

	count := func() (int, map[string]bool) {
		res, err := r.lc.QueryRange(ctx, sel, clock.Add(-time.Hour), clock, 1000)
		if err != nil {
			t.Fatal(err)
		}
		n, levels := 0, map[string]bool{}
		for _, s := range res.Streams {
			n += len(s.Entries)
			levels[s.Labels["level"]] = true
		}
		return n, levels
	}
	n1, levels := count()
	for _, l := range []string{"info", "warn", "warning", "error"} {
		if !levels[l] {
			t.Errorf("no %s stream: %v", l, levels)
		}
	}
	clock = clock.Add(2 * time.Minute)
	if n2, _ := count(); n2 == 0 || n1 == 0 {
		t.Fatalf("empty: %d %d", n1, n2)
	}
	// New lines appear as the clock advances: the newest entry moves forward.
	newest := func() int64 {
		res, err := r.lc.QueryRange(ctx, sel, clock.Add(-time.Hour), clock, 1)
		if err != nil || len(res.Streams) != 1 {
			t.Fatalf("%v %v", res, err)
		}
		return res.Streams[0].Entries[0].Time.UnixNano()
	}
	a := newest()
	clock = clock.Add(30 * time.Second)
	if b := newest(); b <= a {
		t.Fatalf("clock advanced but newest %d <= %d", b, a)
	}

	// Level and line filters are honoured.
	res, err := r.lc.QueryRange(ctx, `{compose_project="shop",level="error"} |= "timeout"`, clock.Add(-time.Hour), clock, 50)
	if err != nil || len(res.Streams) == 0 {
		t.Fatalf("%v %v", res, err)
	}
	for _, s := range res.Streams {
		if s.Labels["level"] != "error" || !strings.Contains(s.Entries[0].Line, "timeout") {
			t.Fatalf("%+v", s)
		}
	}

	// The hostile content is planted: over two hours every kind appears.
	clock = base.Add(30 * time.Minute)
	res, err = r.lc.QueryRange(ctx, sel, clock.Add(-2*time.Hour), clock, 5000)
	if err != nil {
		t.Fatal(err)
	}
	var img, ansi, big, nul, label bool
	for _, s := range res.Streams {
		label = label || strings.Contains(s.Labels["unit"], `"><script>`)
		for _, e := range s.Entries {
			img = img || strings.Contains(e.Line, "<img src=x onerror=alert(1)>")
			ansi = ansi || strings.Contains(e.Line, "\x1b[31m")
			big = big || len(e.Line) >= 1<<20
			nul = nul || strings.Contains(e.Line, "\x00")
		}
	}
	if !img || !ansi || !big || !nul || !label {
		t.Fatalf("hostile img=%v ansi=%v big=%v nul=%v label=%v", img, ansi, big, nul, label)
	}

	// The error-rate matrix counts error lines per minute.
	m, err := r.lc.QueryMatrix(ctx, `sum(count_over_time({compose_project="shop",level="error"}[1m]))`, clock.Add(-time.Hour), clock, time.Minute)
	if err != nil || len(m.Series) != 1 || len(m.Series[0].Points) < 30 {
		t.Fatalf("%+v %v", m, err)
	}
	for _, p := range m.Series[0].Points {
		if p.V < 1 {
			t.Fatalf("point %+v", p)
		}
	}
	if m, err := r.lc.QueryMatrix(ctx, `sum(count_over_time({compose_project="nope",level="error"}[1m]))`, clock.Add(-time.Hour), clock, time.Minute); err != nil || len(m.Series) != 0 {
		t.Fatalf("%+v %v", m, err)
	}

	// The per-container rates query is one instant: a series per container
	// and level with the count over 5 minutes.
	rq := `sum by (container, level) (count_over_time({compose_project="shop"}[5m]))`
	m, err = r.lc.QueryMatrix(ctx, rq, clock, clock, time.Minute)
	if err != nil || len(m.Series) < 8 {
		t.Fatalf("%+v %v", m, err)
	}
	got := map[string]float64{}
	for _, s := range m.Series {
		if len(s.Points) != 1 {
			t.Fatalf("%+v", s)
		}
		got[s.Labels["container"]+"/"+s.Labels["level"]] = s.Points[0].V
	}
	if v := got["shop-api/error"]; v < 2 || v > 3 {
		t.Fatalf("shop-api errors = %v", v)
	}
	if v := got["shop-api/info"]; v < 30 {
		t.Fatalf("shop-api info = %v", v)
	}
	rq = `sum by (container, level) (count_over_time({compose_project="nope"}[5m]))`
	if m, err = r.lc.QueryMatrix(ctx, rq, clock, clock, time.Minute); err != nil || len(m.Series) != 0 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestCrowd(t *testing.T) {
	r := newRig(t)
	r.w.AddCrowd()
	ctx := context.Background()
	cs, err := r.dc.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	crowd := map[string]bool{}
	for _, c := range cs {
		if c.Project == "crowd" {
			crowd[c.Names[0]] = true
		}
	}
	if len(cs) != 13 || len(crowd) != 6 {
		t.Fatalf("containers %d, crowd %v", len(cs), crowd)
	}
	// Every crowd container has CPU and memory series: more than a chart shows.
	now := time.Now()
	for _, q := range []string{"container_cpu_usage_seconds_total", "container_memory_working_set_bytes"} {
		m, err := r.pc.QueryRange(ctx, q, now.Add(-time.Hour), now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range m.Series {
			if crowd[s.Metric["name"]] {
				n++
			}
		}
		if n != 6 {
			t.Fatalf("%s: %d crowd series", q, n)
		}
	}
	// The hostile route host has Caddy series, as the crowd zone's routes do.
	m, err := r.pc.QueryRange(ctx, "caddy_http_requests_total", now.Add(-time.Hour), now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]bool{}
	for _, s := range m.Series {
		hosts[s.Metric["host"]] = true
	}
	if !hosts["crowd.example.com"] || !hosts[hostileHost] {
		t.Fatalf("caddy hosts %v", hosts)
	}
	// Without AddCrowd, they are not served.
	m, _ = newRig(t).pc.QueryRange(ctx, "caddy_http_requests_total", now.Add(-time.Hour), now, time.Minute)
	for _, s := range m.Series {
		if strings.Contains(s.Metric["host"], "crowd") {
			t.Fatalf("crowd host %s in the standard world", s.Metric["host"])
		}
	}

	// The crowd zone appends to the standard Caddyfile, and both its routes
	// parse, verify and name a crowd container.
	routes, st := caddyfile.Parse(strings.NewReader(string(Caddyfile())+string(CrowdCaddyfile())), nil)
	base, _ := caddyfile.Parse(strings.NewReader(string(Caddyfile())), nil)
	got := map[string]caddyfile.Route{}
	for _, rt := range routes {
		if rt.Stack == "crowd" {
			got[rt.FQDN] = rt
		}
	}
	if st.Routes != len(base)+2 || len(got) != 2 {
		t.Fatalf("stats %+v, crowd routes %+v", st, got)
	}
	for fqdn, up := range map[string]string{"crowd.example.com": "crowd-web:8080", hostileHost: "crowd-api:9000"} {
		name, _, _ := strings.Cut(up, ":")
		if rt := got[fqdn]; !rt.Verified || rt.Upstream != up || !crowd[name] {
			t.Errorf("route %s: %+v", fqdn, rt)
		}
	}
}

func TestPromRetention(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	now := time.Now()
	// A window past the fake's 15 days of history has no series at all.
	m, err := r.pc.QueryRange(ctx, "container_cpu_usage_seconds_total", now.Add(-21*24*time.Hour), now.Add(-20*24*time.Hour), time.Hour)
	if err != nil || len(m.Series) != 0 {
		t.Fatalf("old window %+v %v", m, err)
	}
	// One that straddles the edge keeps only the points inside it.
	m, err = r.pc.QueryRange(ctx, "container_cpu_usage_seconds_total", now.Add(-16*24*time.Hour), now.Add(-14*24*time.Hour), time.Hour)
	if err != nil || len(m.Series) == 0 {
		t.Fatalf("edge window %+v %v", m, err)
	}
	for _, p := range m.Series[0].Points {
		if p.Time.Before(now.Add(-promRetention - time.Minute)) {
			t.Fatalf("point %v past retention", p.Time)
		}
	}
}

func TestPromOutage(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	toggle := func(v string) int {
		t.Helper()
		resp, err := http.Post(r.promS+outagePath+"?down="+v, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := toggle("1"); code != http.StatusNoContent {
		t.Fatalf("down: %d", code)
	}
	if _, err := r.pc.Query(ctx, "up", time.Now()); err == nil {
		t.Fatal("query answered during the outage")
	}
	if _, err := r.pc.Targets(ctx); err == nil {
		t.Fatal("targets answered during the outage")
	}
	if code := toggle("0"); code != http.StatusNoContent {
		t.Fatalf("up: %d", code)
	}
	if v, err := r.pc.Query(ctx, "up", time.Now()); err != nil || len(v.Samples) == 0 {
		t.Fatalf("after the outage %v %v", v, err)
	}
	if code := toggle("x"); code != http.StatusBadRequest {
		t.Fatalf("bad value: %d", code)
	}
	resp, err := http.Get(r.promS + outagePath)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("get: %d", resp.StatusCode)
	}
}

// The burst switch adds n shop-api lines with distinct timestamps in the
// last n milliseconds, for the e2e case of a large tail batch; n=0 clears it.
func TestLokiBurst(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	post := func(q string) int {
		t.Helper()
		resp, err := http.Post(r.lokiS+burstPath+q, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	burst := func() []loki.Entry {
		t.Helper()
		now := time.Now()
		res, err := r.lc.QueryRangeForward(ctx, `{compose_project="shop",container=~"shop\\-api"} |= "burst"`, now.Add(-time.Minute), now.Add(time.Second), 5000)
		if err != nil {
			t.Fatal(err)
		}
		var es []loki.Entry
		for _, st := range res.Streams {
			if st.Labels["compose_project"] != "shop" || st.Labels["container"] != "shop-api" || st.Labels["level"] != "info" {
				t.Fatalf("burst labels %v", st.Labels)
			}
			es = append(es, st.Entries...)
		}
		return es
	}
	before := time.Now()
	if code := post("?n=600"); code != http.StatusNoContent {
		t.Fatalf("burst: %d", code)
	}
	es := burst()
	seen := map[int64]bool{}
	for _, e := range es {
		ns := e.Time.UnixNano()
		if seen[ns] || e.Time.After(time.Now()) || e.Time.Before(before.Add(-time.Second)) {
			t.Fatalf("burst entry at %v (repeat %v)", e.Time, seen[ns])
		}
		seen[ns] = true
	}
	if len(es) != 600 {
		t.Fatalf("%d burst lines, want 600", len(es))
	}
	if code := post("?n=0"); code != http.StatusNoContent {
		t.Fatalf("clear: %d", code)
	}
	if es := burst(); len(es) != 0 {
		t.Fatalf("%d burst lines after clearing", len(es))
	}
	for _, bad := range []string{"", "?n=x", "?n=-1", "?n=5001"} {
		if code := post(bad); code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, code)
		}
	}
	resp, err := http.Get(r.lokiS + burstPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("get: %d", resp.StatusCode)
	}
}

// One raw log line carries a planted secret, for the e2e secret scan to
// prove it leaves line text out: shop-api's warn line, and only that one.
func TestLokiPlantedSecretLine(t *testing.T) {
	r := newRig(t)
	res, err := r.lc.QueryRange(context.Background(), `{compose_project="shop"} |= "hunter2"`, time.Now().Add(-time.Hour), time.Now(), 1000)
	if err != nil || len(res.Streams) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	s := res.Streams[0]
	if s.Labels["container"] != "shop-api" || s.Labels["level"] != "warn" || len(s.Entries) < 30 {
		t.Fatalf("stream %+v", s.Labels)
	}
	for k, v := range s.Labels {
		if strings.Contains(v, "hunter2") {
			t.Fatalf("label %s carries the secret", k)
		}
	}
}

func TestFakeDockerMutations(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	inspect := func() docker.Container {
		t.Helper()
		c, err := r.dc.Inspect(ctx, r.idOf(t, "shop-api"))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	post := func(srv, body string) int {
		t.Helper()
		resp, err := http.Post(srv+dockerSwitchPath, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	mutate := func(op string) {
		t.Helper()
		if code := post(r.dockerS, `{"op":"`+op+`","name":"shop-api"}`); code != http.StatusNoContent {
			t.Fatalf("%s: %d", op, code)
		}
	}
	events := make(chan string, 64)
	evCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	evs, _ := r.dc.Events(evCtx, time.Time{})
	go func() {
		for e := range evs {
			events <- e.Action
		}
	}()
	time.Sleep(200 * time.Millisecond)

	before := inspect()
	mutate("restart")
	after := inspect()
	if after.RestartCount != before.RestartCount+1 || after.State != "running" || after.ID != before.ID {
		t.Fatalf("restart: %+v -> %+v", before, after)
	}
	mutate("recreate")
	re := inspect()
	if re.ID == before.ID || len(re.ID) != 64 || re.RestartCount != 0 || re.Name != "shop-api" {
		t.Fatalf("recreate: %+v", re)
	}
	// actions waits for the next n events and lists their actions.
	actions := func(n int) []string {
		t.Helper()
		var got []string
		for len(got) < n {
			select {
			case a := <-events:
				got = append(got, a)
			case <-time.After(5 * time.Second):
				t.Fatalf("events: got %v, want %d", got, n)
			}
		}
		return got
	}
	for len(events) > 0 { // the restart's and recreate's
		<-events
	}
	time.Sleep(100 * time.Millisecond)
	for len(events) > 0 {
		<-events
	}
	// A new image is a new container, as a compose deploy makes one.
	mutate("image")
	img := inspect()
	if img.ImageID == re.ImageID || img.Image == re.Image || img.ID == re.ID || len(img.ID) != 64 || img.State != "running" || img.RestartCount != 0 {
		t.Fatalf("image: %+v -> %+v", re, img)
	}
	if got := strings.Join(actions(3), ","); got != "destroy,create,start" {
		t.Fatalf("image events %s", got)
	}
	// An OOM kill under a restart policy: the daemon restarts the container,
	// which clears State.OOMKilled before anyone inspects it.
	mutate("oom_restart")
	oomr := inspect()
	if oomr.OOMKilled || oomr.State != "running" || oomr.ID != img.ID || oomr.RestartCount != img.RestartCount+1 || oomr.ExitCode != 0 {
		t.Fatalf("oom_restart: %+v -> %+v", img, oomr)
	}
	if got := strings.Join(actions(3), ","); got != "oom,die,start" {
		t.Fatalf("oom_restart events %s", got)
	}
	mutate("oom")
	oom := inspect()
	if !oom.OOMKilled || oom.State != "exited" || oom.ExitCode != 137 {
		t.Fatalf("oom: %+v", oom)
	}
	mutate("start")
	if st := inspect(); st.OOMKilled || st.State != "running" || st.ExitCode != 0 {
		t.Fatalf("start: %+v", st)
	}
	mutate("stop")
	if st := inspect(); st.State != "exited" || st.OOMKilled {
		t.Fatalf("stop: %+v", st)
	}
	time.Sleep(100 * time.Millisecond)
	if len(events) == 0 {
		t.Fatal("mutations emitted no Docker events")
	}
	for _, bad := range []string{`{"op":"nuke","name":"shop-api"}`, `{"op":"restart","name":"nope"}`, `not json`, `{"op":"restart"}`} {
		if code := post(r.dockerS, bad); code != http.StatusBadRequest {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	// The e2e suite reaches the switch over TCP, through the Prometheus fake's port.
	if code := post(r.promS, `{"op":"restart","name":"shop-api"}`); code != http.StatusNoContent {
		t.Fatalf("via prom port: %d", code)
	}
	resp, err := http.Get(r.dockerS + dockerSwitchPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET switch: %d", resp.StatusCode)
	}
}

func TestFakeRules(t *testing.T) {
	r := newRig(t)
	rs, err := r.pc.Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	alerting, recording := 0, 0
	var shop, host bool
	for _, x := range rs {
		switch x.Type {
		case "alerting":
			alerting++
		case "recording":
			recording++
		}
		shop = shop || (x.Name == "ShopApiDown" && strings.Contains(x.Expr, `compose_project="shop"`))
		host = host || x.Name == "HostDiskFull"
	}
	if alerting != 2 || recording != 1 || !shop || !host {
		t.Fatalf("%+v", rs)
	}
}
