package readings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 30, 0, time.UTC)

// fakeProm answers by exact query string; a query in fail errors.
type fakeProm struct {
	mu      sync.Mutex
	calls   atomic.Int64
	vectors map[string][]prom.Sample
	ranges  map[string][]prom.Series
	fail    map[string]bool
	errs    map[string]error // a query here fails with this error
	delay   time.Duration
}

func (f *fakeProm) Query(_ context.Context, q string, _ time.Time) (prom.Vector, error) {
	f.calls.Add(1)
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[q]; err != nil {
		return prom.Vector{}, err
	}
	if f.fail[q] {
		return prom.Vector{}, errors.New("prometheus: unavailable")
	}
	return prom.Vector{Samples: f.vectors[q]}, nil
}

func (f *fakeProm) QueryRange(_ context.Context, q string, _, _ time.Time, _ time.Duration) (prom.Matrix, error) {
	f.calls.Add(1)
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.errs[q]; err != nil {
		return prom.Matrix{}, err
	}
	if f.fail[q] {
		return prom.Matrix{}, errors.New("prometheus: unavailable")
	}
	return prom.Matrix{Series: f.ranges[q]}, nil
}

func smp(v float64, kv ...string) prom.Sample {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return prom.Sample{Metric: m, Value: v}
}

func rng(v float64, kv ...string) prom.Series {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	end := t0.Truncate(time.Minute)
	var pts []prom.Point
	for i := 0; i < 60; i++ {
		pts = append(pts, prom.Point{Time: end.Add(time.Duration(i-59) * time.Minute), Value: v})
	}
	return prom.Series{Metric: m, Points: pts}
}

func newFake() *fakeProm {
	q, _ := newQueries("")
	return &fakeProm{
		fail: map[string]bool{},
		ranges: map[string][]prom.Series{
			hostCPU: {rng(0.25)}, hostMem: {rng(0.5)}, hostLoad: {rng(1.5)},
			containerCPU: {rng(0.1, "name", "shop-web")}, containerMem: {rng(1e8, "name", "shop-web")},
			routeRequests: {rng(2, "host", "Shop.Example.com")},
		},
		vectors: map[string][]prom.Sample{
			hostMemTotal:      {smp(16e9)},
			q.poolSize:        {smp(100, "pool", "tank"), smp(50, "pool", "rpool")},
			q.poolAllocated:   {smp(40, "pool", "tank"), smp(10, "pool", "rpool")},
			q.poolFree:        {smp(60, "pool", "tank"), smp(40, "pool", "rpool")},
			q.poolHealthy:     {smp(1, "pool", "tank", "health", "ONLINE"), smp(0, "pool", "rpool", "health", "DEGRADED")},
			q.poolScrubEnd:    {smp(1767225600, "pool", "tank")},
			q.poolScrubErrors: {smp(0, "pool", "tank")},
			q.datasetUsed:     {smp(5, "dataset", "tank/appdata/shop")},
			smartStatus:       {smp(0, "device", "sdb"), smp(1, "device", "sda")},
			containerRestarts: {smp(2, "name", "shop-web")},
			routeProbes:       {smp(1, "instance", "https://Shop.Example.com/")},
		},
	}
}

func reader(t *testing.T, f *fakeProm, now func() time.Time) *Reader {
	t.Helper()
	r, err := New(f, "", now, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func fixed() time.Time { return t0 }

func TestReadHostAndPools(t *testing.T) {
	got := reader(t, newFake(), fixed).Read(context.Background())
	if len(got.Problems) != 0 {
		t.Fatalf("problems %v", got.Problems)
	}
	if v, ok := got.Host.CPU.Last(); !ok || v != 0.25 || len(got.Host.CPU.Points) != 60 {
		t.Fatalf("cpu %v %v", v, ok)
	}
	if got.Host.MemTotal == nil || *got.Host.MemTotal != 16e9 {
		t.Fatal("mem total")
	}
	if len(got.Host.Pools) != 2 || got.Host.Pools[0].Name != "rpool" || got.Host.Pools[1].Name != "tank" {
		t.Fatalf("pools %+v", got.Host.Pools)
	}
	rp, tk := got.Host.Pools[0], got.Host.Pools[1]
	if rp.Health != "DEGRADED" || rp.Healthy || !tk.Healthy || tk.Health != "ONLINE" {
		t.Fatalf("health %+v %+v", rp, tk)
	}
	if tk.LastScrubEnd == nil || !tk.LastScrubEnd.Equal(time.Unix(1767225600, 0)) || rp.LastScrubEnd != nil {
		t.Fatalf("scrub %v %v", tk.LastScrubEnd, rp.LastScrubEnd)
	}
	if tk.Size == nil || *tk.Size != 100 || tk.Fragmentation != nil {
		t.Fatalf("tank %+v", tk)
	}
	if !rp.HealthKnown || !tk.HealthKnown {
		t.Fatalf("health known %+v %+v", rp, tk)
	}
	if d := got.Host.Disks; len(d) != 2 || d[0].Device != "sda" || !d[0].Passed || d[1].Passed {
		t.Fatalf("disks %+v", d)
	}
	if c := got.Containers["shop-web"]; c.Restarts24h == nil || *c.Restarts24h != 2 {
		t.Fatalf("container %+v", c)
	}
	if ds := got.Datasets["tank/appdata/shop"]; ds.Used == nil || *ds.Used != 5 || ds.Quota != nil {
		t.Fatalf("dataset %+v", ds)
	}
}

// A pool with no zpool_healthy sample has no known health.
func TestPoolHealthUnknownWithoutSample(t *testing.T) {
	f := newFake()
	q, _ := newQueries("")
	f.vectors[q.poolSize] = append(f.vectors[q.poolSize], smp(10, "pool", "nosample"))
	got := newReader(t, f).Read(context.Background())
	var found bool
	for _, p := range got.Host.Pools {
		if p.Name == "nosample" {
			found = true
			if p.HealthKnown || p.Healthy {
				t.Errorf("nosample = %+v, want unknown health", p)
			}
		}
	}
	if !found {
		t.Fatalf("pools %+v", got.Host.Pools)
	}
}

func TestReadPartialFailure(t *testing.T) {
	f := newFake()
	q, _ := newQueries("")
	f.fail[q.poolSize] = true
	got := newReader(t, f).Read(context.Background())
	if len(got.Host.Pools) != 0 || len(got.Problems) != 1 || got.Problems[0] != "zfs pool metrics unavailable" {
		t.Fatalf("pools %v problems %v", got.Host.Pools, got.Problems)
	}
	if _, ok := got.Containers["shop-web"]; !ok {
		t.Fatal("containers should still be filled")
	}
}

func newReader(t *testing.T, f *fakeProm) *Reader { return reader(t, f, fixed) }

func TestReadCaches(t *testing.T) {
	f := newFake()
	now := t0
	r := reader(t, f, func() time.Time { return now })
	r.Read(context.Background())
	n := f.calls.Load()
	if n == 0 {
		t.Fatal("no calls")
	}
	now = t0.Add(14 * time.Second)
	r.Read(context.Background())
	if f.calls.Load() != n {
		t.Fatal("second read within 15s refetched")
	}
	now = t0.Add(16 * time.Second)
	r.Read(context.Background())
	if f.calls.Load() != 2*n {
		t.Fatalf("calls %d, want %d", f.calls.Load(), 2*n)
	}
}

func TestReadCachesFailure(t *testing.T) {
	f := newFake()
	for _, q := range []string{hostCPU, hostMem, hostLoad, hostMemTotal, containerCPU, routeRequests, smartStatus} {
		f.fail[q] = true
	}
	now := t0
	r := reader(t, f, func() time.Time { return now })
	first := r.Read(context.Background())
	if len(first.Problems) == 0 {
		t.Fatal("expected problems")
	}
	n := f.calls.Load()
	now = t0.Add(5 * time.Second)
	if second := r.Read(context.Background()); len(second.Problems) != len(first.Problems) || f.calls.Load() != n {
		t.Fatal("a failed fetch must be cached for 15s")
	}
}

func TestReadConcurrentSharesFetch(t *testing.T) {
	f := newFake()
	f.delay = 20 * time.Millisecond
	r := newReader(t, f)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { r.Read(context.Background()) })
	}
	wg.Wait()
	one := f.calls.Load()
	f2 := newFake()
	newReader(t, f2).Read(context.Background())
	if one != f2.calls.Load() {
		t.Fatalf("calls %d, want one set of %d", one, f2.calls.Load())
	}
}

func TestProbeHostMapping(t *testing.T) {
	f := newFake()
	f.vectors[routeProbes] = []prom.Sample{
		smp(1, "instance", "https://Shop.Example.com/"),
		smp(1, "instance", "dns:example.com"),
		smp(1, "instance", "http://wiki.example.com:8080/x"),
		smp(1, "instance", "https://api.example.com/"),
		smp(0, "instance", "https://api.example.com/health"),
	}
	got := newReader(t, f).Read(context.Background())
	if p := got.Hosts["shop.example.com"].ProbeUp; p == nil || !*p {
		t.Fatalf("shop %v", p)
	}
	if p := got.Hosts["api.example.com"].ProbeUp; p == nil || *p {
		t.Fatalf("api %v", p)
	}
	if p := got.Hosts["wiki.example.com"].ProbeUp; p == nil || !*p {
		t.Fatalf("wiki %v", p)
	}
	for h, hr := range got.Hosts {
		if len(hr.Requests.Points) != 60 {
			t.Errorf("%s: %d request points", h, len(hr.Requests.Points))
		}
	}
	if _, ok := got.Hosts["example.com"]; ok || len(got.Hosts) != 3 {
		t.Fatalf("hosts %v", got.Hosts)
	}
	if got.Hosts["shop.example.com"].Requests.Points == nil {
		t.Fatal("requests series missing")
	}
}

func TestSeriesNaN(t *testing.T) {
	s := Series{Points: []float64{1, math.NaN(), math.Inf(1), 2}}
	if v, ok := s.Last(); !ok || v != 2 {
		t.Fatalf("%v %v", v, ok)
	}
	if v, ok := (Series{Points: []float64{math.NaN(), math.Inf(-1)}}).Last(); ok || v != 0 {
		t.Fatalf("%v %v", v, ok)
	}
}

func TestAlignGaps(t *testing.T) {
	end := t0.Truncate(time.Minute)
	start := end.Add(-59 * time.Minute)
	s := align(prom.Series{Points: []prom.Point{
		{Time: end, Value: 7}, {Time: end.Add(-10 * time.Minute), Value: math.Inf(1)}, {Time: end.Add(time.Hour), Value: 1},
	}}, start)
	if len(s.Points) != 60 || s.Points[59] != 7 || !math.IsNaN(s.Points[49]) || !math.IsNaN(s.Points[0]) {
		t.Fatalf("%v", s.Points)
	}
}

func TestDisabled(t *testing.T) {
	var r *Reader
	if got := r.Read(context.Background()); !got.Disabled {
		t.Fatal("nil reader must be disabled")
	}
}

func TestNewRejectsBadPrefix(t *testing.T) {
	for _, p := range []string{"a{b}", "1x", `a"b`, "a b"} {
		if _, err := New(newFake(), p, nil, nil); err == nil {
			t.Errorf("prefix %q accepted", p)
		}
	}
	if _, err := New(newFake(), "node_", nil, nil); err != nil {
		t.Fatal(err)
	}
}

// TestQueriesAreConstants fails on any string built at run time in
// queries.go, other than the prefix joined to a constant name.
func TestQueriesAreConstants(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "queries.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]bool{}
	for _, d := range file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, v := range vs.Values {
				if lit, ok := v.(*ast.BasicLit); !ok || lit.Kind != token.STRING {
					t.Errorf("%s: const %s is not a string literal", fset.Position(v.Pos()), vs.Names[i].Name)
				}
				consts[vs.Names[i].Name] = true
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			xi, ok1 := x.X.(*ast.Ident)
			yi, ok2 := x.Y.(*ast.Ident)
			if x.Op != token.ADD || !ok1 || !ok2 || xi.Name != "prefix" || !consts[yi.Name] {
				t.Errorf("%s: only prefix + constant is allowed", fset.Position(x.Pos()))
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				t.Errorf("%s: call not allowed in queries.go", fset.Position(x.Pos()))
				return true
			}
			id, _ := sel.X.(*ast.Ident)
			name := ""
			if id != nil {
				name = id.Name + "." + sel.Sel.Name
			}
			if name != "errors.New" && name != "inventory.ValidMetricPrefix" {
				t.Errorf("%s: call not allowed in queries.go", fset.Position(x.Pos()))
			}
		}
		return true
	})
	if strings.Contains(hostCPU, "%") {
		t.Fatal("format verb in a query")
	}
}

func TestPartialSeriesFullLength(t *testing.T) {
	f := newFake()
	f.vectors[containerRestarts] = []prom.Sample{smp(1, "name", "restart-only")}
	f.ranges[containerMem] = append(f.ranges[containerMem], rng(5, "name", "mem-only"))
	got := newReader(t, f).Read(context.Background())
	for _, n := range []string{"shop-web", "mem-only", "restart-only"} {
		c, ok := got.Containers[n]
		if !ok || len(c.CPU.Points) != 60 || len(c.Mem.Points) != 60 {
			t.Errorf("%s: %+v", n, c)
		}
	}
	if _, ok := got.Containers["mem-only"].CPU.Last(); ok {
		t.Error("mem-only should have no CPU values")
	}
}

type blockProm struct {
	*fakeProm
	gate chan struct{}
}

func (b *blockProm) Query(ctx context.Context, q string, at time.Time) (prom.Vector, error) {
	<-b.gate
	return b.fakeProm.Query(ctx, q, at)
}

func TestReadCancelledCallerDoesNotAbortFetch(t *testing.T) {
	b := &blockProm{fakeProm: newFake(), gate: make(chan struct{})}
	r, err := New(b, "", fixed, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Readings)
	go func() { done <- r.Read(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if got := <-done; len(got.Problems) != 1 || got.Problems[0] != "metrics unavailable" {
		t.Fatalf("cancelled read: %v", got.Problems)
	}
	close(b.gate)
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.mu.Lock()
		have := r.have
		r.mu.Unlock()
		if have {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fetch never completed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	n := b.calls.Load()
	if got := r.Read(context.Background()); len(got.Problems) != 0 || b.calls.Load() != n {
		t.Fatalf("second read: problems %v, calls %d -> %d", got.Problems, n, b.calls.Load())
	}
}

type panicProm struct{ *fakeProm }

func (panicProm) Query(context.Context, string, time.Time) (prom.Vector, error) { panic("boom") }

func TestReadRecoversFromPanic(t *testing.T) {
	r, err := New(panicProm{newFake()}, "", fixed, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := r.Read(context.Background())
	if len(got.Problems) != 6 {
		t.Fatalf("problems %v", got.Problems)
	}
}

// A host with a byte >= 0x80 is dropped, never lowercased into an ASCII host's
// key: Unicode lowercasing turns the Kelvin sign into an ASCII "k".
func TestHostKeysASCIIOnly(t *testing.T) {
	f := newFake()
	f.ranges[routeRequests] = []prom.Series{rng(2, "host", "Kitchen.example.com"), rng(9, "host", "\u212Aitchen.example.com")}
	f.vectors[routeProbes] = []prom.Sample{
		smp(1, "instance", "https://kitchen.example.com/"),
		smp(0, "instance", "https://\u212Aitchen.example.com/"),
	}
	got := newReader(t, f).Read(context.Background())
	h, ok := got.Hosts["kitchen.example.com"]
	if !ok || h.ProbeUp == nil || !*h.ProbeUp {
		t.Errorf("kitchen probe = %+v (the Kelvin host's probe leaked in)", h)
	}
	if v, ok := h.Requests.Last(); !ok || v != 2 {
		t.Errorf("kitchen req/s = %v %v, want 2 (the Kelvin host's series leaked in)", v, ok)
	}
	if len(got.Hosts) != 1 {
		t.Errorf("hosts = %v, want only kitchen.example.com", got.Hosts)
	}
}

func TestHostKey(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"Shop.Example.COM", "shop.example.com", true},
		{"\u212Aitchen.example.com", "", false},
		{"caf\u00e9.example.com", "", false},
		{"", "", true},
	} {
		if got, ok := HostKey(tc.in); got != tc.want || ok != tc.ok {
			t.Errorf("HostKey(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

// logRecords decodes a JSON log buffer into its records.
func logRecords(t *testing.T, b *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(b.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// The per-fetch warning names each failed group with a fixed error kind, and
// never the error's own text.
func TestFetchLogsErrorKinds(t *testing.T) {
	f := newFake()
	q, _ := newQueries("")
	f.errs = map[string]error{
		hostCPU:         fmt.Errorf("prometheus: %w", httpx.ErrTimeout),
		containerCPU:    context.DeadlineExceeded,
		q.poolSize:      fmt.Errorf("prometheus: %w", httpx.ErrUnreachable),
		q.datasetQuota:  fmt.Errorf("prometheus: %w", httpx.ErrRequest),
		smartStatus:     errors.New("prometheus: query failed: secret_in_text"),
		routeProbes:     fmt.Errorf("prometheus: %w: status_in_text", httpx.ErrStatus),
		q.datasetUsed:   fmt.Errorf("prometheus: %w", httpx.ErrTimeout), // a second, different kind in one group
		q.poolAllocated: fmt.Errorf("prometheus: %w", httpx.ErrUnreachable),
	}
	var buf bytes.Buffer
	r, err := New(f, "", fixed, slog.New(slog.NewJSONHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r.Read(context.Background())
	if strings.Contains(buf.String(), "secret_in_text") || strings.Contains(buf.String(), "status_in_text") {
		t.Errorf("raw error text logged: %s", buf.String())
	}
	var warn map[string]any
	for _, rec := range logRecords(t, &buf) {
		if rec["msg"] == "readings fetch had failed groups" {
			warn = rec
		}
	}
	if warn == nil {
		t.Fatalf("no fetch warning: %s", buf.String())
	}
	kinds, _ := warn["errors"].(map[string]any)
	want := map[string]string{
		"host": "timeout", "containers": "timeout", "pools": "unreachable",
		"smart": "bad response", "routes": "bad response",
	}
	for g, k := range want {
		if kinds[g] != k {
			t.Errorf("group %s kind = %v, want %q (all: %v)", g, kinds[g], k, kinds)
		}
	}
	// Two kinds in one group: the group's first failed query by key ("quota"
	// before "used") wins, the same on every fetch.
	if kinds["datasets"] != "unreachable" {
		t.Errorf("datasets kind = %v, want unreachable", kinds["datasets"])
	}
	if len(kinds) != 6 {
		t.Errorf("kinds = %v, want six groups", kinds)
	}
}

// A recovered query panic is logged with its group, never with its value.
func TestRecoveredPanicLogsGroup(t *testing.T) {
	var buf bytes.Buffer
	r, err := New(panicProm{newFake()}, "", fixed, slog.New(slog.NewJSONHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r.Read(context.Background())
	if strings.Contains(buf.String(), "boom") {
		t.Errorf("panic value logged: %s", buf.String())
	}
	groups := map[any]bool{}
	for _, rec := range logRecords(t, &buf) {
		if rec["msg"] == "readings query panicked" {
			groups[rec["group"]] = true
		}
	}
	for _, g := range []string{"host", "pools", "datasets", "smart", "containers", "routes"} {
		if !groups[g] {
			t.Errorf("no panic logged for group %s (logged: %v)", g, groups)
		}
	}
}

func TestReadingsUnreachable(t *testing.T) {
	all := []string{hostProblem, poolProblem, datasetProblem, smartProblem, containerProblem, routeProblem}
	for _, tc := range []struct {
		r    Readings
		want bool
	}{
		{Readings{}, false},
		{Readings{Disabled: true, Problems: []string{allProblem}}, false},
		{Readings{Problems: []string{allProblem}}, true},
		{Readings{Problems: all}, true},
		{Readings{Problems: all[1:]}, false}, // the host group answered
	} {
		if got := tc.r.Unreachable(); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.r, got, tc.want)
		}
	}
}
