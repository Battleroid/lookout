package readings

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

const (
	maxChartSeries = 4
	rangeCacheMax  = 64
	maxDetached    = 8   // detached range fetches in flight at once
	maxPoints      = 241 // points a series may carry, whatever Prometheus returns
	allProblem     = "metrics unavailable"
)

// Fixed problem strings, one per failed chart group.
const (
	cpuChartProblem      = "cpu chart metrics unavailable"
	memChartProblem      = "memory chart metrics unavailable"
	networkChartProblem  = "network chart metrics unavailable"
	blockIOChartProblem  = "block i/o chart metrics unavailable"
	requestChartProblem  = "request chart metrics unavailable"
	statusChartProblem   = "status chart metrics unavailable"
	chartQueryPanicLabel = "chart"
)

// Chart is one windowed chart. Series has at most four entries and More counts
// the ones dropped.
type Chart struct {
	ID, Title, Unit string // Unit: "cores", "bytes", "bytes/s", "req/s" or ""
	Series          []ChartSeries
	More            int
	Limit           *float64 // drawn as a threshold, e.g. a memory limit
	Grafana         string   // set by the page layer, empty here
}

// ChartSeries is one line: Points are [unix ms, value] with non-finite
// points omitted.
type ChartSeries struct {
	Name   string
	Points [][2]float64
}

// StackCharts returns the stack's charts for w and the fixed reasons of the
// chart groups that failed, which are left out. A stack with no containers has
// no container charts, and one with no routes has no route charts.
func (r *Reader) StackCharts(ctx context.Context, st inventory.Stack, w Window) ([]Chart, []string) {
	if r == nil {
		return nil, []string{allProblem}
	}
	names := map[string]bool{}
	for _, c := range st.Containers {
		names[c.Name] = true
	}
	hosts := map[string]string{} // HostKey -> display host
	for _, rt := range st.Routes {
		if k, ok := HostKey(rt.FQDN); ok && k != "" {
			if _, dup := hosts[k]; !dup {
				hosts[k] = rt.FQDN
			}
		}
	}
	var specs []chartSpec
	if len(names) > 0 {
		specs = append(specs,
			perName("cpu", "CPU", "cores", chartCPU, cpuChartProblem, names),
			perName("memory", "Memory", "bytes", chartMem, memChartProblem, names),
			pair("network", "Network", chartNetRx, chartNetTx, "receive", "transmit", networkChartProblem, names),
			pair("blockio", "Block I/O", chartDiskRead, chartDiskWrite, "read", "write", blockIOChartProblem, names),
		)
	}
	if len(hosts) > 0 {
		specs = append(specs, requestsSpec(hosts), statusSpec(hosts))
	}
	return r.build(ctx, w, specs)
}

// ContainerCharts returns one container's charts for w, as StackCharts does.
func (r *Reader) ContainerCharts(ctx context.Context, c inventory.Container, w Window) ([]Chart, []string) {
	if r == nil {
		return nil, []string{allProblem}
	}
	names := map[string]bool{c.Name: true}
	mem := perName("memory", "Memory", "bytes", chartMem, memChartProblem, names)
	if c.MemLimit > 0 {
		limit := float64(c.MemLimit)
		inner := mem.build
		mem.build = func(ms []prom.Matrix) Chart {
			ch := inner(ms)
			ch.Limit = &limit
			return ch
		}
	}
	return r.build(ctx, w, []chartSpec{
		perName("cpu", "CPU", "cores", chartCPU, cpuChartProblem, names),
		mem,
		pair("network", "Network", chartNetRx, chartNetTx, "receive", "transmit", networkChartProblem, names),
		pair("blockio", "Block I/O", chartDiskRead, chartDiskWrite, "read", "write", blockIOChartProblem, names),
	})
}

// chartSpec is one chart: the fetch queries it needs and how to turn their
// matrices into the chart.
type chartSpec struct {
	queries []string
	problem string
	build   func([]prom.Matrix) Chart
}

func perName(id, title, unit, query, problem string, names map[string]bool) chartSpec {
	return chartSpec{[]string{query}, problem, func(ms []prom.Matrix) Chart {
		return rank(Chart{ID: id, Title: title, Unit: unit}, groupSeries(ms[0], nameKey(names)))
	}}
}

// pair is a chart of two summed lines, such as receive and transmit.
func pair(id, title, qa, qb, na, nb, problem string, names map[string]bool) chartSpec {
	return chartSpec{[]string{qa, qb}, problem, func(ms []prom.Matrix) Chart {
		a := groupSeries(ms[0], func(s prom.Series) (string, bool) { return na, names[s.Metric["name"]] })
		b := groupSeries(ms[1], func(s prom.Series) (string, bool) { return nb, names[s.Metric["name"]] })
		return Chart{ID: id, Title: title, Unit: "bytes/s", Series: []ChartSeries{
			{Name: na, Points: pointsOf(a[na])}, {Name: nb, Points: pointsOf(b[nb])},
		}}
	}}
}

func requestsSpec(hosts map[string]string) chartSpec {
	return chartSpec{[]string{chartRequests}, requestChartProblem, func(ms []prom.Matrix) Chart {
		g := groupSeries(ms[0], func(s prom.Series) (string, bool) {
			k, ok := HostKey(s.Metric["host"])
			if !ok {
				return "", false
			}
			d, ok := hosts[k]
			return d, ok
		})
		return rank(Chart{ID: "requests", Title: "Requests", Unit: "req/s"}, g)
	}}
}

var statusClasses = [...]string{"2xx", "3xx", "4xx", "5xx"}

func statusSpec(hosts map[string]string) chartSpec {
	return chartSpec{[]string{chartStatus}, statusChartProblem, func(ms []prom.Matrix) Chart {
		g := groupSeries(ms[0], func(s prom.Series) (string, bool) {
			k, ok := HostKey(s.Metric["host"])
			if _, in := hosts[k]; !ok || !in {
				return "", false
			}
			return statusClass(s.Metric["code"])
		})
		ch := Chart{ID: "status", Title: "Status codes", Unit: "req/s"}
		for _, c := range statusClasses {
			ch.Series = append(ch.Series, ChartSeries{Name: c, Points: pointsOf(g[c])})
		}
		return ch
	}}
}

// statusClass maps a three-digit HTTP status code starting 2 to 5 to its class.
func statusClass(code string) (string, bool) {
	if len(code) != 3 || code[0] < '2' || code[0] > '5' {
		return "", false
	}
	for i := 1; i < 3; i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return statusClasses[code[0]-'2'], true
}

func nameKey(names map[string]bool) func(prom.Series) (string, bool) {
	return func(s prom.Series) (string, bool) {
		n := s.Metric["name"]
		return n, n != "" && names[n]
	}
}

// build fetches every chart's queries in parallel through the cache and
// assembles the charts whose queries all succeeded.
func (r *Reader) build(ctx context.Context, w Window, specs []chartSpec) ([]Chart, []string) {
	type res struct {
		mats []prom.Matrix
		errs []error
	}
	out := make([]res, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		out[i].mats = make([]prom.Matrix, len(sp.queries))
		out[i].errs = make([]error, len(sp.queries))
		for j, q := range sp.queries {
			wg.Go(func() {
				out[i].mats[j], out[i].errs[j] = r.rangeCached(ctx, q, w)
			})
		}
	}
	wg.Wait()
	var charts []Chart
	var problems []string
	for i, sp := range specs {
		if errors.Join(out[i].errs...) != nil {
			problems = append(problems, sp.problem)
			continue
		}
		charts = append(charts, sp.build(out[i].mats))
	}
	return charts, problems
}

// rank keeps the four series with the highest mean and counts the rest.
func rank(ch Chart, g map[string]map[int64]float64) Chart {
	type item struct {
		name string
		pts  [][2]float64
		mean float64
	}
	items := make([]item, 0, len(g))
	for name, m := range g {
		pts := pointsOf(m)
		mean := math.Inf(-1) // a series with no points ranks last
		if len(pts) > 0 {
			sum := 0.0
			for _, p := range pts {
				sum += p[1]
			}
			mean = sum / float64(len(pts))
		}
		items = append(items, item{name, pts, mean})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].mean != items[j].mean {
			return items[i].mean > items[j].mean
		}
		return items[i].name < items[j].name
	})
	if len(items) > maxChartSeries {
		ch.More = len(items) - maxChartSeries
		items = items[:maxChartSeries]
	}
	ch.Series = make([]ChartSeries, len(items))
	for i, it := range items {
		ch.Series[i] = ChartSeries{Name: it.name, Points: it.pts}
	}
	return ch
}

// groupSeries sums the finite points of the matrix series that key accepts,
// by key and then timestamp in unix ms.
func groupSeries(m prom.Matrix, key func(prom.Series) (string, bool)) map[string]map[int64]float64 {
	out := map[string]map[int64]float64{}
	for _, s := range m.Series {
		k, ok := key(s)
		if !ok {
			continue
		}
		pts := out[k]
		if pts == nil {
			pts = map[int64]float64{}
			out[k] = pts
		}
		for _, p := range s.Points {
			if finite(p.Value) {
				pts[p.Time.UnixMilli()] += p.Value
			}
		}
	}
	return out
}

// pointsOf orders points by time. It never returns nil, so JSON gets [].
func pointsOf(m map[int64]float64) [][2]float64 {
	ts := make([]int64, 0, len(m))
	for t := range m {
		ts = append(ts, t)
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	if len(ts) > maxPoints {
		ts = ts[len(ts)-maxPoints:] // drop the oldest
	}
	out := make([][2]float64, 0, len(ts))
	for _, t := range ts {
		if v := m[t]; finite(v) {
			out = append(out, [2]float64{float64(t), v})
		}
	}
	return out
}

// rangeKey keys the range cache: the query and the window rounded down to its step.
type rangeKey struct {
	query    string
	from, to int64 // unix ms
	step     time.Duration
}

// rangeEntry is one cached or in-flight range query. mat and err are read
// only after done closes.
type rangeEntry struct {
	done chan struct{}
	mat  prom.Matrix
	err  error
	at   time.Time
}

// rangeCached runs one range query for w, sharing the answer between callers
// of the same key for cacheTTL. The fetch is not bound to any caller's
// context, and a failure is cached like a success. The matrix is shared:
// treat it as read-only.
func (r *Reader) rangeCached(ctx context.Context, q string, w Window) (prom.Matrix, error) {
	from, to := w.aligned()
	key := rangeKey{q, from.UnixMilli(), to.UnixMilli(), w.Step}
	r.rmu.Lock()
	e := r.ranges[key]
	if e != nil && isDone(e) && r.now().Sub(e.at) >= cacheTTL {
		e = nil
	}
	if e == nil {
		if r.ranges == nil {
			r.ranges = map[rangeKey]*rangeEntry{}
		}
		r.evictRanges()
		if len(r.ranges) >= rangeCacheMax || r.detached >= maxDetached {
			// No room to cache or detach: run bound to this caller, uncached.
			r.rmu.Unlock()
			return r.queryRange(ctx, q, from, to, w.Step)
		}
		e = &rangeEntry{done: make(chan struct{})}
		r.ranges[key] = e
		r.detached++
		go r.fetchRange(context.WithoutCancel(ctx), e, q, from, to, w.Step)
	}
	r.rmu.Unlock()
	select {
	case <-e.done:
		return e.mat, e.err
	case <-ctx.Done():
		return prom.Matrix{}, ctx.Err()
	}
}

func isDone(e *rangeEntry) bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

// evictRanges makes room for one more entry: expired ones go first, then the
// oldest finished one. r.rmu must be held.
func (r *Reader) evictRanges() {
	if len(r.ranges) < rangeCacheMax {
		return
	}
	now := r.now()
	var oldest rangeKey
	var oldestAt time.Time
	found := false
	for k, e := range r.ranges {
		if !isDone(e) {
			continue
		}
		if now.Sub(e.at) >= cacheTTL {
			delete(r.ranges, k)
			continue
		}
		if !found || e.at.Before(oldestAt) {
			oldest, oldestAt, found = k, e.at, true
		}
	}
	if len(r.ranges) >= rangeCacheMax && found {
		delete(r.ranges, oldest)
	}
}

func (r *Reader) fetchRange(parent context.Context, e *rangeEntry, q string, from, to time.Time, step time.Duration) {
	e.mat, e.err = r.queryRange(parent, q, from, to, step)
	e.at = r.now()
	r.rmu.Lock()
	r.detached--
	r.rmu.Unlock()
	close(e.done)
}

// queryRange runs one range query with the fetch timeout, turning a panic
// into a failed call.
func (r *Reader) queryRange(parent context.Context, q string, from, to time.Time, step time.Duration) (mat prom.Matrix, err error) {
	ctx, cancel := context.WithTimeout(parent, fetchTimeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			r.log.Error("readings query panicked", slog.String("group", chartQueryPanicLabel))
			mat, err = prom.Matrix{}, errPanic
		}
	}()
	return r.p.QueryRange(ctx, q, from, to, step)
}
