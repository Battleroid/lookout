// Package readings is a cached, fixed-query layer over Prometheus: the host,
// ZFS, SMART, container and route numbers the pages show.
package readings

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

const (
	cacheTTL     = 15 * time.Second
	fetchTimeout = 5 * time.Second
)

// PromAPI is the part of the Prometheus client the Reader uses.
type PromAPI interface {
	Query(ctx context.Context, q string, at time.Time) (prom.Vector, error)
	QueryRange(ctx context.Context, q string, start, end time.Time, step time.Duration) (prom.Matrix, error)
}

// Readings is one snapshot of every group. A group that failed is empty and
// named in Problems.
type Readings struct {
	At         time.Time
	Disabled   bool
	Problems   []string // fixed reasons, one per failed group
	Host       Host
	Containers map[string]ContainerReading // by container name
	Hosts      map[string]HostReading      // by HostKey of the route FQDN
	Datasets   map[string]DatasetReading   // by dataset name
}

// Host is the host-wide readings.
type Host struct {
	CPU, Mem, Load1 Series // CPU and Mem as 0..1 fractions
	MemTotal        *float64
	Pools           []Pool // sorted by name
	Disks           []Disk // sorted by device
}

// Pool is one ZFS pool.
type Pool struct {
	Name, Health          string
	Healthy               bool
	HealthKnown           bool // a zpool_healthy sample exists; else Healthy means nothing
	Size, Allocated, Free *float64
	Fragmentation         *float64
	LastScrubEnd          *time.Time
	ScrubErrors           *float64
}

// Disk is one disk's SMART verdict.
type Disk struct {
	Device string
	Passed bool
}

// ContainerReading is one container's usage: CPU in cores, Mem in bytes.
type ContainerReading struct {
	CPU, Mem    Series
	Restarts24h *float64
}

// HostReading is one routed host: requests per second and its probe state.
type HostReading struct {
	Requests Series
	ProbeUp  *bool
}

// DatasetReading is one ZFS dataset.
type DatasetReading struct {
	Used, Available, Quota *float64
	NewestSnapshot         *time.Time
}

// Reader fetches and caches Readings.
type Reader struct {
	p   PromAPI
	q   queries
	now func() time.Time
	log *slog.Logger

	mu      sync.Mutex
	cur     Readings
	fetched time.Time
	have    bool
	flight  *flight

	rmu      sync.Mutex // guards ranges, the chart range cache (charts.go)
	ranges   map[rangeKey]*rangeEntry
	detached int // in-flight detached range fetches
}

type flight struct {
	done chan struct{}
	res  Readings
}

// New returns a Reader. It fails on a malformed ZFS metrics prefix.
func New(p PromAPI, zfsPrefix string, now func() time.Time, log *slog.Logger) (*Reader, error) {
	q, err := newQueries(zfsPrefix)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Reader{p: p, q: q, now: now, log: log}, nil
}

// Read returns the cached readings, fetching them when older than 15s.
// Concurrent callers share one fetch, which is not bound to any caller's
// context. A failed fetch is cached like a successful one. The result is
// shared between callers: treat it as read-only.
func (r *Reader) Read(ctx context.Context) Readings {
	if r == nil {
		return Readings{Disabled: true}
	}
	r.mu.Lock()
	if r.have && r.now().Sub(r.fetched) < cacheTTL {
		res := r.cur
		r.mu.Unlock()
		return res
	}
	f := r.flight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		r.flight = f
		go r.fetch(context.WithoutCancel(ctx), f)
	}
	stale, have := r.cur, r.have
	r.mu.Unlock()
	select {
	case <-f.done:
		return f.res
	case <-ctx.Done():
		if have {
			return stale
		}
		return Readings{At: r.now(), Problems: []string{allProblem}}
	}
}

func (r *Reader) fetch(parent context.Context, f *flight) {
	at := r.now()
	ctx, cancel := context.WithTimeout(parent, fetchTimeout)
	defer cancel()
	res := r.safeFetch(ctx, at)
	r.mu.Lock()
	r.cur, r.fetched, r.have, r.flight = res, at, true, nil
	r.mu.Unlock()
	f.res = res
	close(f.done)
}

// safeFetch turns a panic in a fetch into a Readings with every group failed,
// so waiters are never left blocked.
func (r *Reader) safeFetch(ctx context.Context, at time.Time) (res Readings) {
	defer func() {
		if recover() != nil {
			r.log.Error("readings fetch panicked")
			res = Readings{At: at, Problems: []string{
				hostProblem, poolProblem, datasetProblem, smartProblem, containerProblem, routeProblem,
			}, Containers: map[string]ContainerReading{}, Hosts: map[string]HostReading{}, Datasets: map[string]DatasetReading{}}
		}
	}()
	return r.fetchAll(ctx, at)
}

// Unreachable reports whether Prometheus answered none of the readings: every
// group failed. It is false when metrics are not configured.
func (r Readings) Unreachable() bool {
	if r.Disabled {
		return false
	}
	failed := map[string]bool{}
	for _, p := range r.Problems {
		failed[p] = true
	}
	if failed[allProblem] {
		return true
	}
	for _, p := range []string{hostProblem, poolProblem, datasetProblem, smartProblem, containerProblem, routeProblem} {
		if !failed[p] {
			return false
		}
	}
	return true
}

const (
	hostProblem      = "host metrics unavailable"
	poolProblem      = "zfs pool metrics unavailable"
	datasetProblem   = "zfs dataset metrics unavailable"
	smartProblem     = "disk health metrics unavailable"
	containerProblem = "container metrics unavailable"
	routeProblem     = "route metrics unavailable"
)

var errPanic = errors.New("readings: query panicked")

// recoverCall turns a panic in a query goroutine into a failed call. It logs
// the call's group only: the panic value could quote the query or a response.
func (r *Reader) recoverCall(c *call) {
	if recover() != nil {
		r.log.Error("readings query panicked", "group", c.group)
		c.err = errPanic
	}
}

type call struct {
	group string
	vec   prom.Vector
	mat   prom.Matrix
	err   error
}

// errKind reduces a query error to a fixed word for the log. Error text is
// never logged: it can quote the query or bytes of a response.
func errKind(err error) string {
	switch {
	case errors.Is(err, errPanic):
		return "panic"
	case errors.Is(err, httpx.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, httpx.ErrUnreachable), errors.Is(err, httpx.ErrRequest):
		return "unreachable"
	}
	return "bad response"
}

func (r *Reader) fetchAll(ctx context.Context, at time.Time) Readings {
	end := at.Truncate(time.Minute)
	start := end.Add(-(numPoints - 1) * step)
	var wg sync.WaitGroup
	instant := func(group, q string) *call {
		c := &call{group: group}
		wg.Go(func() {
			defer r.recoverCall(c)
			c.vec, c.err = r.p.Query(ctx, q, at)
		})
		return c
	}
	ranged := func(group, q string) *call {
		c := &call{group: group}
		wg.Go(func() {
			defer r.recoverCall(c)
			c.mat, c.err = r.p.QueryRange(ctx, q, start, end, step)
		})
		return c
	}
	q := r.q
	cpu, mem, load, memTotal := ranged("host", hostCPU), ranged("host", hostMem), ranged("host", hostLoad), instant("host", hostMemTotal)
	pools := map[string]*call{
		"size": instant("pools", q.poolSize), "alloc": instant("pools", q.poolAllocated), "free": instant("pools", q.poolFree),
		"healthy": instant("pools", q.poolHealthy), "frag": instant("pools", q.poolFragmentation),
		"scrubEnd": instant("pools", q.poolScrubEnd), "scrubErr": instant("pools", q.poolScrubErrors),
	}
	sets := map[string]*call{
		"used": instant("datasets", q.datasetUsed), "avail": instant("datasets", q.datasetAvailable),
		"quota": instant("datasets", q.datasetQuota), "snap": instant("datasets", q.datasetSnaps),
	}
	smart := instant("smart", smartStatus)
	cCPU, cMem, cRestarts := ranged("containers", containerCPU), ranged("containers", containerMem), instant("containers", containerRestarts)
	rReq, rProbe := ranged("routes", routeRequests), instant("routes", routeProbes)
	wg.Wait()

	res := Readings{At: at, Containers: map[string]ContainerReading{}, Hosts: map[string]HostReading{}, Datasets: map[string]DatasetReading{}}
	var kinds []any // slog attrs: one group name and error kind per failed group
	// group records a failure, with the kind of its first failed call, and
	// reports whether every call succeeded.
	group := func(name, problem string, calls ...*call) bool {
		for _, c := range calls {
			if c.err != nil {
				kinds = append(kinds, slog.String(name, errKind(c.err)))
				res.Problems = append(res.Problems, problem)
				return false
			}
		}
		return true
	}
	// vecs splits a group's calls into their vectors and the calls, in key
	// order, so the kind a group logs is the same on every fetch.
	vecs := func(m map[string]*call) (map[string]prom.Vector, []*call) {
		out, all := map[string]prom.Vector{}, make([]*call, 0, len(m))
		for _, k := range sortedKeys(m) {
			out[k] = m[k].vec
			all = append(all, m[k])
		}
		return out, all
	}

	if group("host", hostProblem, cpu, mem, load, memTotal) {
		res.Host.CPU, res.Host.Mem, res.Host.Load1 = firstSeries(cpu.mat, start), firstSeries(mem.mat, start), firstSeries(load.mat, start)
		res.Host.MemTotal = scalar(memTotal.vec)
	}
	pv, pc := vecs(pools)
	if group("pools", poolProblem, pc...) {
		res.Host.Pools = buildPools(pv)
	}
	dv, dc := vecs(sets)
	if group("datasets", datasetProblem, dc...) {
		res.Datasets = buildDatasets(dv)
	}
	if group("smart", smartProblem, smart) {
		res.Host.Disks = buildDisks(smart.vec)
	}
	if group("containers", containerProblem, cCPU, cMem, cRestarts) {
		cpus, mems := seriesByLabel(cCPU.mat, "name", start, false), seriesByLabel(cMem.mat, "name", start, false)
		restarts := valuesByLabel(cRestarts.vec, "name")
		for _, m := range []map[string]Series{cpus, mems} {
			for n := range m {
				res.Containers[n] = ContainerReading{}
			}
		}
		for n := range restarts {
			res.Containers[n] = ContainerReading{}
		}
		for n := range res.Containers {
			res.Containers[n] = ContainerReading{
				CPU: seriesOr(cpus, n, start), Mem: seriesOr(mems, n, start), Restarts24h: ptr(restarts, n),
			}
		}
	}
	if group("routes", routeProblem, rReq, rProbe) {
		reqs := seriesByLabel(rReq.mat, "host", start, true)
		probes := probeHosts(rProbe.vec)
		for h := range reqs {
			res.Hosts[h] = HostReading{}
		}
		for h := range probes {
			res.Hosts[h] = HostReading{}
		}
		for h := range res.Hosts {
			hr := HostReading{Requests: seriesOr(reqs, h, start)}
			if up, ok := probes[h]; ok {
				hr.ProbeUp = &up
			}
			res.Hosts[h] = hr
		}
	}
	if len(kinds) > 0 {
		r.log.Warn("readings fetch had failed groups", slog.Group("errors", kinds...))
	}
	return res
}
