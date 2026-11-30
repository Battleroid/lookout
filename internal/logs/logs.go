// Package logs is the only place LogQL is built. It runs fixed-shape Loki
// queries and caps what comes back: at most 1000 lines per fetch and 500 per
// tail poll, each line at most 8 KiB of valid UTF-8, and only allowlisted
// stream labels.
package logs

import (
	"context"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
)

const (
	// MaxFetch is the most lines one Fetch returns.
	MaxFetch = 1000
	// MaxSince is the most lines one Since returns.
	MaxSince = 500
	// MaxLineBytes is where a line is cut; the marker follows it.
	MaxLineBytes = 8 << 10

	truncMark    = "…"
	rateCacheTTL = 15 * time.Second
	rateTimeout  = 5 * time.Second
	ratesWindow  = 5 * time.Minute
	ratePoints   = 60
	rateCacheMax = 256

	sinceFresh  = 10 * time.Second
	sinceMaxAge = 10 * time.Minute
)

// allowedLabels are the stream labels a Line carries. compose_project is
// implied by the query.
var allowedLabels = map[string]bool{"container": true, "host": true, "job": true, "level": true, "unit": true}

// LokiAPI is the part of the Loki client the Service uses.
type LokiAPI interface {
	QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) (loki.QueryRangeResult, error)
	QueryRangeForward(ctx context.Context, logql string, start, end time.Time, limit int) (loki.QueryRangeResult, error)
	QueryMatrix(ctx context.Context, logql string, start, end time.Time, step time.Duration) (loki.Matrix, error)
}

// Line is one capped log line.
type Line struct {
	T      int64             `json:"t"`      // unix ms
	NS     string            `json:"ns"`     // unix ns as a string, for Last-Event-ID
	Labels map[string]string `json:"labels"` // allowlisted keys only
	Line   string            `json:"line"`   // ≤ 8 KiB plus the marker, valid UTF-8
}

// Service queries Loki. A nil *Service is the disabled service: every method
// returns ErrDisabled.
type Service struct {
	c   LokiAPI
	now func() time.Time

	mu    sync.Mutex
	rates map[string]*rateEntry
}

type rateEntry struct {
	at     time.Time
	have   bool
	series readings.Series
	err    error
	flight *rateFlight
	// rates is the ContainerRates result; those entries use their own key.
	rates map[string]Rate
}

type rateFlight struct {
	done   chan struct{}
	series readings.Series
	rates  map[string]Rate
	err    error
}

// Rate is one container's log rates, per minute. A nil field is unknown.
type Rate struct{ LinesPerMin, ErrorsPerMin *float64 }

// New returns a Service over c. now defaults to time.Now.
func New(c LokiAPI, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{c: c, now: now, rates: map[string]*rateEntry{}}
}

// FetchResult is one page of lines.
type FetchResult struct {
	Lines []Line
	// Truncated means the page is full, so older lines in the range may be
	// missing. It is judged against the limit actually queried, which is a
	// quarter of the requested one after a too-large retry.
	Truncated bool
	// Limit is the limit actually queried: the requested one, or a quarter
	// of it after a too-large retry.
	Limit int
}

// Fetch returns the newest q.Limit lines (at most 1000) in [From, To],
// oldest first.
func (s *Service) Fetch(ctx context.Context, q Query) (FetchResult, error) {
	if s == nil {
		return FetchResult{}, ErrDisabled
	}
	logql, err := buildLogQL(q)
	if err != nil {
		return FetchResult{}, err
	}
	limit := min(max(q.Limit, 1), MaxFetch)
	res, err := s.c.QueryRange(ctx, logql, q.From, q.To, limit)
	if errors.Is(err, httpx.ErrTooLarge) && limit > 1 {
		// The page of lines outgrew the body cap: retry once with a quarter.
		limit = max(limit/4, 1)
		res, err = s.c.QueryRange(ctx, logql, q.From, q.To, limit)
	}
	if err != nil {
		return FetchResult{}, err
	}
	lines := shape(res.Streams, 0)
	if len(lines) > limit {
		lines = lines[len(lines)-limit:] // keep the newest
	}
	return FetchResult{Lines: lines, Truncated: len(lines) >= limit, Limit: limit}, nil
}

// Since returns the oldest lines (at most 500) strictly after the cursor
// afterNS, oldest first, up to q.To (now when zero). It ignores q.From and
// q.Limit. The cursor comes from a client, so it is clamped: a missing (<= 0)
// or future cursor starts 10s ago, and a stale one starts no earlier than 10
// minutes ago. A cursor at or after To returns no lines without asking Loki.
// When the page outgrows the body cap it retries once with a quarter of the
// limit, so a burst of huge lines still makes progress.
func (s *Service) Since(ctx context.Context, q Query, afterNS int64) ([]Line, error) {
	if s == nil {
		return nil, ErrDisabled
	}
	logql, err := buildLogQL(q)
	if err != nil {
		return nil, err
	}
	end := q.To
	if end.IsZero() {
		end = s.now()
	}
	now := s.now()
	if afterNS <= 0 || afterNS > now.UnixNano() {
		afterNS = now.Add(-sinceFresh).UnixNano()
	} else {
		afterNS = max(afterNS, now.Add(-sinceMaxAge).UnixNano())
	}
	start := time.Unix(0, afterNS)
	if !end.After(start) {
		return nil, nil
	}
	limit := MaxSince
	res, err := s.c.QueryRangeForward(ctx, logql, start, end, limit)
	if errors.Is(err, httpx.ErrTooLarge) {
		limit = MaxSince / 4
		res, err = s.c.QueryRangeForward(ctx, logql, start, end, limit)
	}
	if err != nil {
		return nil, err
	}
	lines := shape(res.Streams, afterNS)
	if len(lines) > limit {
		lines = lines[:limit] // keep the oldest: the next call continues from them
	}
	return lines, nil
}

// shape flattens streams into capped lines, oldest first, dropping entries at
// or before afterNS.
func shape(streams []loki.Stream, afterNS int64) []Line {
	var out []Line
	for _, st := range streams {
		labels := map[string]string{}
		for k, v := range st.Labels {
			if allowedLabels[k] {
				labels[k] = strings.ToValidUTF8(v, "�")
			}
		}
		for _, e := range st.Entries {
			ns := e.Time.UnixNano()
			if ns <= afterNS {
				continue
			}
			l := make(map[string]string, len(labels)) // one map per line: callers may mutate
			for k, v := range labels {
				l[k] = v
			}
			out = append(out, Line{T: ns / 1e6, NS: strconv.FormatInt(ns, 10), Labels: l, Line: capLine(e.Line)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := strconv.ParseInt(out[i].NS, 10, 64)
		b, _ := strconv.ParseInt(out[j].NS, 10, 64)
		return a < b
	})
	return out
}

// capLine replaces invalid UTF-8, then cuts the line on a rune boundary at
// 8 KiB and appends the marker.
func capLine(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= MaxLineBytes {
		return s
	}
	cut := MaxLineBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncMark
}

// ErrorRate returns the stack's error-level lines per minute over the hour
// ending at end: 60 points, oldest first. Loki omits steps with no matching
// lines, so on success every point it didn't return is 0; only an error
// means the source is down.
// Results are cached per stack for 15s, failures included, and concurrent
// callers share one query that is not bound to any caller's context.
func (s *Service) ErrorRate(ctx context.Context, stack string, end time.Time) (readings.Series, error) {
	if s == nil {
		return readings.Series{}, ErrDisabled
	}
	s.mu.Lock()
	e := s.rates[stack]
	if e == nil {
		if len(s.rates) >= rateCacheMax {
			s.sweepLocked()
		}
		e = &rateEntry{}
		s.rates[stack] = e
	}
	if e.have && s.now().Sub(e.at) < rateCacheTTL {
		ser, err := e.series, e.err
		s.mu.Unlock()
		return cloneSeries(ser), err
	}
	f := e.flight
	if f == nil {
		f = &rateFlight{done: make(chan struct{})}
		e.flight = f
		go s.fetchRate(context.WithoutCancel(ctx), stack, end, e, f)
	}
	s.mu.Unlock()
	select {
	case <-f.done:
		return cloneSeries(f.series), f.err
	case <-ctx.Done():
		return readings.Series{}, ctx.Err()
	}
}

// cloneSeries copies the points, so a caller can't edit the cached series.
func cloneSeries(s readings.Series) readings.Series {
	if s.Points == nil {
		return s
	}
	return readings.Series{Points: append([]float64(nil), s.Points...)}
}

// sweepLocked drops expired entries that have no fetch in flight.
func (s *Service) sweepLocked() {
	now := s.now()
	for k, e := range s.rates {
		if e.flight == nil && now.Sub(e.at) >= rateCacheTTL {
			delete(s.rates, k)
		}
	}
}

func (s *Service) fetchRate(ctx context.Context, stack string, end time.Time, e *rateEntry, f *rateFlight) {
	ctx, cancel := context.WithTimeout(ctx, rateTimeout)
	defer cancel()
	f.series, f.err = s.queryRate(ctx, stack, end)
	s.mu.Lock()
	e.series, e.err, e.at, e.have, e.flight = f.series, f.err, s.now(), true, nil
	s.mu.Unlock()
	close(f.done)
}

func (s *Service) queryRate(ctx context.Context, stack string, end time.Time) (readings.Series, error) {
	sel, err := loki.ErrorSelector(stack)
	if err != nil {
		return readings.Series{}, err
	}
	end = end.Truncate(time.Minute)
	start := end.Add(-(ratePoints - 1) * time.Minute)
	m, err := s.c.QueryMatrix(ctx, "sum(count_over_time("+sel+"[1m]))", start, end, time.Minute)
	if err != nil {
		return readings.Series{}, err
	}
	pts := make([]float64, ratePoints)
	if len(m.Series) > 0 {
		for _, p := range m.Series[0].Points {
			i := int(math.Round(p.T.Sub(start).Minutes()))
			if i >= 0 && i < ratePoints && !math.IsNaN(p.V) && !math.IsInf(p.V, 0) {
				pts[i] = p.V
			}
		}
	}
	return readings.Series{Points: pts}, nil
}

// ContainerRates returns each container's log lines and error lines per
// minute over the ratesWindow (5 minutes) ending at end, keyed by the container label. It
// is one instant evaluation: QueryMatrix with start = end, whose single point
// is the count over the window; the count is divided by 5. Errors are the
// level="error" streams only. A container with lines but no error line has
// 0 errors; a container Loki returned nothing for has no entry. The result
// is not limited to the stack's containers; callers filter. Results are
// cached per stack for 15s, failures included, with one shared query like
// ErrorRate.
func (s *Service) ContainerRates(ctx context.Context, stack string, end time.Time) (map[string]Rate, error) {
	if s == nil {
		return nil, ErrDisabled
	}
	key := "\x00rates\x00" + stack
	s.mu.Lock()
	e := s.rates[key]
	if e == nil {
		if len(s.rates) >= rateCacheMax {
			s.sweepLocked()
		}
		e = &rateEntry{}
		s.rates[key] = e
	}
	if e.have && s.now().Sub(e.at) < rateCacheTTL {
		r, err := e.rates, e.err
		s.mu.Unlock()
		return cloneRates(r), err
	}
	f := e.flight
	if f == nil {
		f = &rateFlight{done: make(chan struct{})}
		e.flight = f
		go s.fetchContainerRates(context.WithoutCancel(ctx), stack, end, e, f)
	}
	s.mu.Unlock()
	select {
	case <-f.done:
		return cloneRates(f.rates), f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cloneRates copies the map, so a caller can't edit the cached one. The
// pointed-to values are never written after they are built.
func cloneRates(m map[string]Rate) map[string]Rate {
	if m == nil {
		return nil
	}
	out := make(map[string]Rate, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (s *Service) fetchContainerRates(ctx context.Context, stack string, end time.Time, e *rateEntry, f *rateFlight) {
	ctx, cancel := context.WithTimeout(ctx, rateTimeout)
	defer cancel()
	f.rates, f.err = s.queryContainerRates(ctx, stack, end)
	s.mu.Lock()
	e.rates, e.err, e.at, e.have, e.flight = f.rates, f.err, s.now(), true, nil
	s.mu.Unlock()
	close(f.done)
}

func (s *Service) queryContainerRates(ctx context.Context, stack string, end time.Time) (map[string]Rate, error) {
	sel, err := loki.Selector(stack, nil)
	if err != nil {
		return nil, err
	}
	q := "sum by (container, level) (count_over_time(" + sel + "[" + strconv.Itoa(int(ratesWindow/time.Minute)) + "m]))"
	m, err := s.c.QueryMatrix(ctx, q, end, end, time.Minute)
	if err != nil {
		return nil, err
	}
	lines, errs := map[string]float64{}, map[string]float64{}
	for _, ser := range m.Series {
		c := ser.Labels["container"]
		if c == "" || len(ser.Points) == 0 {
			continue
		}
		v := ser.Points[len(ser.Points)-1].V // the instant at end
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			continue
		}
		per := v / float64(ratesWindow/time.Minute)
		lines[c] += per
		if ser.Labels["level"] == "error" {
			errs[c] += per
		}
	}
	out := make(map[string]Rate, len(lines))
	for c, l := range lines {
		l, e := l, errs[c]
		out[c] = Rate{LinesPerMin: &l, ErrorsPerMin: &e}
	}
	return out, nil
}
