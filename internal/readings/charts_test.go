package readings

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

var cw = Window{From: t0.Add(-time.Hour), To: t0, Step: 15 * time.Second}

// mser is a range series at 15s steps with the given values and labels.
func mser(vals []float64, kv ...string) prom.Series {
	s := rng(0, kv...)
	s.Points = nil
	for i, v := range vals {
		s.Points = append(s.Points, prom.Point{Time: t0.Add(time.Duration(i) * 15 * time.Second), Value: v})
	}
	return s
}

func flat(v float64, n int) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = v
	}
	return out
}

func stack(names ...string) inventory.Stack {
	st := inventory.Stack{Name: "shop"}
	for _, n := range names {
		st.Containers = append(st.Containers, inventory.Container{Name: n})
	}
	return st
}

func chartByID(t *testing.T, cs []Chart, id string) Chart {
	t.Helper()
	for _, c := range cs {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no chart %q in %v", id, ids(cs))
	return Chart{}
}

func ids(cs []Chart) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return out
}

func seriesNames(c Chart) []string {
	var out []string
	for _, s := range c.Series {
		out = append(out, s.Name)
	}
	return out
}

func TestStackChartsTop4(t *testing.T) {
	f := newFake()
	var cpu []prom.Series
	var names []string
	for i := range 7 {
		n := fmt.Sprintf("c%d", i)
		names = append(names, n)
		cpu = append(cpu, mser(flat(float64(i+1), 4), "name", n))
	}
	cpu = append(cpu, mser(flat(100, 4), "name", "outsider")) // not in the stack
	f.ranges[chartCPU] = cpu
	cs, problems := newReader(t, f).StackCharts(context.Background(), stack(names...), cw)
	if len(problems) != 0 {
		t.Fatalf("problems %v", problems)
	}
	c := chartByID(t, cs, "cpu")
	if got := seriesNames(c); fmt.Sprint(got) != "[c6 c5 c4 c3]" || c.More != 3 {
		t.Fatalf("series %v more %d", got, c.More)
	}
	if c.Unit != "cores" || len(c.Series[0].Points) != 4 || c.Series[0].Points[0][0] != float64(t0.UnixMilli()) {
		t.Fatalf("chart %+v", c)
	}
	if got := ids(cs); fmt.Sprint(got) != "[cpu memory network blockio]" {
		t.Fatalf("charts %v", got) // no routes: no request charts
	}
}

func TestRankIgnoresNonFinite(t *testing.T) {
	f := newFake()
	nan := math.NaN()
	f.ranges[chartCPU] = []prom.Series{
		mser([]float64{nan, nan}, "name", "allnan"),
		mser([]float64{1, nan, math.Inf(1), 3}, "name", "gappy"), // mean 2 over finite points
		mser([]float64{1.5, 1.5}, "name", "steady"),
	}
	cs, _ := newReader(t, f).StackCharts(context.Background(), stack("allnan", "gappy", "steady"), cw)
	c := chartByID(t, cs, "cpu")
	if got := seriesNames(c); fmt.Sprint(got) != "[gappy steady allnan]" {
		t.Fatalf("order %v", got)
	}
	if len(c.Series[0].Points) != 2 || c.Series[2].Points == nil || len(c.Series[2].Points) != 0 {
		t.Fatalf("points %+v", c.Series)
	}
}

func TestNetworkSumsStackOnly(t *testing.T) {
	f := newFake()
	f.ranges[chartNetRx] = []prom.Series{mser([]float64{1, 2}, "name", "a"), mser([]float64{10, 20}, "name", "b"), mser([]float64{999, 999}, "name", "other")}
	f.ranges[chartNetTx] = []prom.Series{mser([]float64{5, 5}, "name", "a")}
	f.ranges[chartDiskRead] = []prom.Series{mser([]float64{7, 7}, "name", "b")}
	cs, problems := newReader(t, f).StackCharts(context.Background(), stack("a", "b"), cw)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	n := chartByID(t, cs, "network")
	if fmt.Sprint(seriesNames(n)) != "[receive transmit]" || n.Unit != "bytes/s" {
		t.Fatalf("network %+v", n)
	}
	if p := n.Series[0].Points; len(p) != 2 || p[0][1] != 11 || p[1][1] != 22 {
		t.Fatalf("rx %v", p)
	}
	b := chartByID(t, cs, "blockio")
	if fmt.Sprint(seriesNames(b)) != "[read write]" || len(b.Series[0].Points) != 2 || len(b.Series[1].Points) != 0 {
		t.Fatalf("blockio %+v", b)
	}
}

func hostStack() inventory.Stack {
	st := stack("web")
	st.Routes = []inventory.Route{{FQDN: "Shop.Example.com"}, {FQDN: "shop.example.com"}, {FQDN: "api.example.com"}}
	return st
}

func TestRequestsByHost(t *testing.T) {
	f := newFake()
	f.ranges[chartRequests] = []prom.Series{
		mser([]float64{1, 1}, "host", "SHOP.example.com"),
		mser([]float64{2, 2}, "host", "shop.example.com"), // same host, summed
		mser([]float64{9, 9}, "host", "api.example.com"),
		mser([]float64{50, 50}, "host", "elsewhere.example.com"),
	}
	cs, _ := newReader(t, f).StackCharts(context.Background(), hostStack(), cw)
	c := chartByID(t, cs, "requests")
	if fmt.Sprint(seriesNames(c)) != "[api.example.com Shop.Example.com]" || c.Unit != "req/s" {
		t.Fatalf("requests %+v", c)
	}
	if c.Series[1].Points[0][1] != 3 {
		t.Fatalf("summed %v", c.Series[1].Points)
	}
}

func TestStatusClasses(t *testing.T) {
	f := newFake()
	f.ranges[chartStatus] = []prom.Series{
		mser([]float64{1000, 1000}, "host", "shop.example.com", "code", "101"),
		mser([]float64{1, 1}, "host", "shop.example.com", "code", "200"),
		mser([]float64{2, 2}, "host", "api.example.com", "code", "204"),
		mser([]float64{4, 4}, "host", "shop.example.com", "code", "302"),
		mser([]float64{8, 8}, "host", "shop.example.com", "code", "404"),
		mser([]float64{16, 16}, "host", "shop.example.com", "code", "503"),
		mser([]float64{1000, 1000}, "host", "shop.example.com", "code", "abc"),
		mser([]float64{1000, 1000}, "host", "shop.example.com", "code", "20"),
		mser([]float64{1000, 1000}, "host", "elsewhere.example.com", "code", "200"),
	}
	cs, _ := newReader(t, f).StackCharts(context.Background(), hostStack(), cw)
	c := chartByID(t, cs, "status")
	if fmt.Sprint(seriesNames(c)) != "[2xx 3xx 4xx 5xx]" {
		t.Fatalf("classes %v", seriesNames(c))
	}
	for i, want := range []float64{3, 4, 8, 16} {
		if p := c.Series[i].Points; len(p) != 2 || p[0][1] != want {
			t.Errorf("%s = %v, want %v", c.Series[i].Name, p, want)
		}
	}
}

func TestContainerChartsLimit(t *testing.T) {
	f := newFake()
	f.ranges[chartMem] = []prom.Series{mser([]float64{5, 6}, "name", "web"), mser([]float64{99, 99}, "name", "db")}
	r := newReader(t, f)
	cs, problems := r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, cw)
	if len(problems) != 0 || fmt.Sprint(ids(cs)) != "[cpu memory network blockio]" {
		t.Fatalf("charts %v problems %v", ids(cs), problems)
	}
	m := chartByID(t, cs, "memory")
	if m.Limit != nil || len(m.Series) != 1 || m.Series[0].Name != "web" {
		t.Fatalf("no-limit memory %+v", m)
	}
	cs, _ = r.ContainerCharts(context.Background(), inventory.Container{Name: "web", MemLimit: 256 << 20}, cw)
	if m := chartByID(t, cs, "memory"); m.Limit == nil || *m.Limit != 256<<20 {
		t.Fatalf("limit %v", m.Limit)
	}
	if chartByID(t, cs, "cpu").Limit != nil {
		t.Fatal("cpu has a limit")
	}
}

func TestChartsPartialFailure(t *testing.T) {
	f := newFake()
	f.fail[chartNetTx] = true
	cs, problems := newReader(t, f).StackCharts(context.Background(), hostStack(), cw)
	if fmt.Sprint(problems) != "["+networkChartProblem+"]" {
		t.Fatalf("problems %v", problems)
	}
	if fmt.Sprint(ids(cs)) != "[cpu memory blockio requests status]" {
		t.Fatalf("charts %v", ids(cs))
	}
}

func TestChartsPromDown(t *testing.T) {
	f := newFake()
	for _, q := range []string{chartCPU, chartMem, chartNetRx, chartNetTx, chartDiskRead, chartDiskWrite, chartRequests, chartStatus} {
		f.fail[q] = true
	}
	r := newReader(t, f)
	cs, problems := r.StackCharts(context.Background(), hostStack(), cw)
	if len(cs) != 0 || len(problems) != 6 {
		t.Fatalf("charts %v problems %v", ids(cs), problems)
	}
	cs, problems = r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, cw)
	if len(cs) != 0 || len(problems) != 4 {
		t.Fatalf("container charts %v problems %v", ids(cs), problems)
	}
	// A disabled Reader has no Prometheus at all.
	var off *Reader
	cs, problems = off.StackCharts(context.Background(), hostStack(), cw)
	if len(cs) != 0 || fmt.Sprint(problems) != "[metrics unavailable]" {
		t.Fatalf("nil reader: %v %v", cs, problems)
	}
	cs, problems = off.ContainerCharts(context.Background(), inventory.Container{}, cw)
	if len(cs) != 0 || fmt.Sprint(problems) != "[metrics unavailable]" {
		t.Fatalf("nil reader: %v %v", cs, problems)
	}
}

type rangePanicProm struct{ *fakeProm }

func (rangePanicProm) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) (prom.Matrix, error) {
	panic("boom")
}

func TestChartsPanicIsAProblem(t *testing.T) {
	r, err := New(rangePanicProm{newFake()}, "", fixed, nil)
	if err != nil {
		t.Fatal(err)
	}
	cs, problems := r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, cw)
	if len(cs) != 0 || len(problems) != 4 {
		t.Fatalf("charts %v problems %v", ids(cs), problems)
	}
}

func TestEmptyStackHasNoCharts(t *testing.T) {
	f := newFake()
	cs, problems := newReader(t, f).StackCharts(context.Background(), inventory.Stack{Name: "empty"}, cw)
	if len(cs) != 0 || len(problems) != 0 || f.calls.Load() != 0 {
		t.Fatalf("charts %v problems %v calls %d", ids(cs), problems, f.calls.Load())
	}
}

func TestChartCache(t *testing.T) {
	f := newFake()
	now := t0
	r := reader(t, f, func() time.Time { return now })
	c := inventory.Container{Name: "web"}
	r.ContainerCharts(context.Background(), c, cw)
	n := f.calls.Load()
	if n != 6 { // cpu, mem, rx, tx, read, write
		t.Fatalf("first call made %d queries", n)
	}
	now = t0.Add(14 * time.Second)
	r.ContainerCharts(context.Background(), c, cw)
	// The stack charts share the container charts' queries.
	r.StackCharts(context.Background(), stack("web"), cw)
	if f.calls.Load() != n {
		t.Fatalf("within 15s: %d calls, want %d", f.calls.Load(), n)
	}
	// A window that rounds down to the same step is the same key.
	r.ContainerCharts(context.Background(), c, Window{From: cw.From.Add(time.Second), To: cw.To.Add(time.Second), Step: cw.Step})
	if f.calls.Load() != n {
		t.Fatalf("same rounded window refetched: %d", f.calls.Load())
	}
	// A different window or step is a different key.
	r.ContainerCharts(context.Background(), c, Window{From: cw.From, To: cw.To, Step: 30 * time.Second})
	if f.calls.Load() != 2*n {
		t.Fatalf("different step: %d calls", f.calls.Load())
	}
	now = t0.Add(16 * time.Second)
	r.ContainerCharts(context.Background(), c, cw)
	if f.calls.Load() != 3*n {
		t.Fatalf("after 15s: %d calls", f.calls.Load())
	}
}

func TestChartCacheSingleFlight(t *testing.T) {
	f := newFake()
	f.delay = 50 * time.Millisecond
	r := newReader(t, f)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, cw) })
	}
	wg.Wait()
	if n := f.calls.Load(); n != 6 {
		t.Fatalf("%d queries for 8 concurrent callers, want 6", n)
	}
}

func TestChartCacheBounded(t *testing.T) {
	f := newFake()
	r := newReader(t, f)
	for i := range 100 {
		w := Window{From: cw.From, To: cw.To.Add(time.Duration(i) * time.Minute), Step: time.Minute}
		r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, w)
	}
	r.rmu.Lock()
	n := len(r.ranges)
	r.rmu.Unlock()
	if n > rangeCacheMax {
		t.Fatalf("%d cache entries, max %d", n, rangeCacheMax)
	}
}

func TestChartCanceledCallerGetsError(t *testing.T) {
	f := newFake()
	f.delay = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, problems := newReader(t, f).ContainerCharts(ctx, inventory.Container{Name: "web"}, cw)
	if len(problems) != 4 {
		t.Fatalf("problems %v", problems)
	}
}

// rangeBlockProm blocks every range query until release closes, counting how many
// run at once.
type rangeBlockProm struct {
	*fakeProm
	release   chan struct{}
	cur, peak atomic.Int64
	started   atomic.Int64
}

func (b *rangeBlockProm) QueryRange(ctx context.Context, q string, s, e time.Time, st time.Duration) (prom.Matrix, error) {
	n := b.cur.Add(1)
	defer b.cur.Add(-1)
	for {
		p := b.peak.Load()
		if n <= p || b.peak.CompareAndSwap(p, n) {
			break
		}
	}
	b.started.Add(1)
	select {
	case <-b.release:
	case <-ctx.Done():
		return prom.Matrix{}, ctx.Err()
	}
	return b.fakeProm.QueryRange(ctx, q, s, e, st)
}

func TestChartFetchesAreBounded(t *testing.T) {
	b := &rangeBlockProm{fakeProm: newFake(), release: make(chan struct{})}
	r, err := New(b, "", fixed, nil)
	if err != nil {
		t.Fatal(err)
	}
	const callers = 20
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := range callers {
		w := Window{From: cw.From, To: cw.To.Add(time.Duration(i) * time.Minute), Step: time.Minute}
		wg.Go(func() {
			cs, problems := r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, w)
			if len(cs)+len(problems) == 0 {
				bad.Add(1)
			}
		})
	}
	// Wait until the detached fetches are saturated and the rest are running bound to their callers.
	deadline := time.Now().Add(5 * time.Second)
	for b.started.Load() < callers*6 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		r.rmu.Lock()
		n, d := len(r.ranges), r.detached
		r.rmu.Unlock()
		if n > rangeCacheMax || d > maxDetached {
			t.Fatalf("entries %d detached %d", n, d)
		}
	}
	r.rmu.Lock()
	d := r.detached
	r.rmu.Unlock()
	if d != maxDetached {
		t.Fatalf("detached %d, want %d", d, maxDetached)
	}
	close(b.release)
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d callers got neither charts nor problems", bad.Load())
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.rmu.Lock()
		d = r.detached
		n := len(r.ranges)
		r.rmu.Unlock()
		if d == 0 && b.cur.Load() == 0 {
			if n > rangeCacheMax {
				t.Fatalf("%d entries", n)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	if b.cur.Load() != 0 || r.detached != 0 {
		t.Fatalf("leak: running %d detached %d", b.cur.Load(), r.detached)
	}
}

func TestChartFullCacheFallsBackToCallerContext(t *testing.T) {
	b := &rangeBlockProm{fakeProm: newFake(), release: make(chan struct{})}
	r, _ := New(b, "", fixed, nil)
	for i := range maxDetached {
		w := Window{From: cw.From, To: cw.To.Add(time.Duration(i) * time.Minute), Step: time.Minute}
		go r.ContainerCharts(context.Background(), inventory.Container{Name: "web"}, w)
	}
	for b.started.Load() < maxDetached {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	w := Window{From: cw.From, To: cw.To.Add(time.Hour), Step: time.Minute}
	_, problems := r.ContainerCharts(ctx, inventory.Container{Name: "web"}, w)
	if len(problems) != 4 {
		t.Fatalf("problems %v", problems)
	}
	r.rmu.Lock()
	n := len(r.ranges)
	r.rmu.Unlock()
	if n > maxDetached {
		t.Fatalf("uncached query was cached: %d entries", n)
	}
	close(b.release)
}

func TestChartPointsClamped(t *testing.T) {
	f := newFake()
	vals := make([]float64, 1000)
	for i := range vals {
		vals[i] = float64(i)
	}
	f.ranges[chartCPU] = []prom.Series{mser(vals, "name", "web")}
	cs, _ := newReader(t, f).StackCharts(context.Background(), stack("web"), cw)
	p := chartByID(t, cs, "cpu").Series[0].Points
	if len(p) != 241 || p[len(p)-1][1] != 999 || p[0][1] != 759 {
		t.Fatalf("%d points, first %v last %v", len(p), p[0], p[len(p)-1])
	}
}
