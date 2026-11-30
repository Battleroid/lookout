package logs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
)

type stubLoki struct {
	mu      sync.Mutex
	streams []loki.Stream
	matrix  loki.Matrix
	err     error
	delay   chan struct{}

	queries  []string
	lastFrom time.Time
	lastLim  int
	fwd      bool
	matrixN  atomic.Int32
}

func (s *stubLoki) rec(q string, start time.Time, limit int, fwd bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries = append(s.queries, q)
	s.lastFrom, s.lastLim, s.fwd = start, limit, fwd
}

func (s *stubLoki) QueryRange(_ context.Context, q string, start, _ time.Time, limit int) (loki.QueryRangeResult, error) {
	s.rec(q, start, limit, false)
	return loki.QueryRangeResult{Streams: s.streams}, s.err
}

func (s *stubLoki) QueryRangeForward(_ context.Context, q string, start, _ time.Time, limit int) (loki.QueryRangeResult, error) {
	s.rec(q, start, limit, true)
	return loki.QueryRangeResult{Streams: s.streams}, s.err
}

func (s *stubLoki) QueryMatrix(_ context.Context, q string, _, _ time.Time, _ time.Duration) (loki.Matrix, error) {
	s.matrixN.Add(1)
	s.mu.Lock()
	s.queries = append(s.queries, q)
	s.mu.Unlock()
	if s.delay != nil {
		<-s.delay
	}
	return s.matrix, s.err
}

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func newSvc(l *stubLoki) *Service { return New(l, func() time.Time { return t0 }) }

func TestLogQLBuild(t *testing.T) {
	s := newSvc(&stubLoki{})
	got, err := s.LogQL(Query{Stack: "shop"})
	if err != nil || got != `{compose_project="shop"}` {
		t.Fatalf("%q %v", got, err)
	}
	got, err = s.LogQL(Query{Stack: "shop", Containers: []string{"shop-web", "shop.api"}})
	if err != nil || got != `{compose_project="shop",container=~"shop-web|shop\\.api"}` {
		t.Fatalf("%q %v", got, err)
	}
	got, err = s.LogQL(Query{Stack: "shop", Line: `a"b\`})
	if err != nil || got != `{compose_project="shop"} |= `+strconv.Quote(`a"b\`) {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{strings.Repeat("x", 201), "a\x07b", "a\nb", "a\x00b", "a\xffb"} {
		if _, err := s.LogQL(Query{Stack: "shop", Line: bad}); !errors.Is(err, ErrBadLine) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := s.LogQL(Query{Stack: "shop", Line: strings.Repeat("é", 200)}); err != nil {
		t.Errorf("200 runes rejected: %v", err)
	}
	for _, bad := range []string{`a"}|{x="`, "a|b", "-x", "", strings.Repeat("a", 256)} {
		if _, err := s.LogQL(Query{Stack: "shop", Containers: []string{bad}}); !errors.Is(err, ErrBadContainer) {
			t.Errorf("container %q: %v", bad, err)
		}
	}
	if _, err := s.LogQL(Query{}); err == nil {
		t.Error("empty stack accepted")
	}
}

// The line filter is the one user-typed string in LogQL: for hostile input
// the built query must parse back to the fixed selector and one |= whose
// string unquotes to exactly the input.
func TestLogQLFilterRoundTrip(t *testing.T) {
	s := newSvc(&stubLoki{})
	// A double-quoted string with backslash escapes, as Loki's lexer reads it,
	// and nothing after it.
	filter := regexp.MustCompile(`^\{compose_project="shop"\} \|= ("(?:[^"\\]|\\.)*")$`)
	for _, in := range []string{
		`"`, `\`, "`", `|`, `}`, "\u202e", "\U0001F600", `\"`, `\\`, `"} |~ ".*`, `a"b\`,
		"` | line_format \"{{.x}}\"", `\u0041`, `%s`, "\u2028\u2029", "\ufffd", "é",
	} {
		q, err := s.LogQL(Query{Stack: "shop", Line: in})
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		m := filter.FindStringSubmatch(q)
		if m == nil {
			t.Errorf("%q: query %s does not parse as selector |= string", in, q)
			continue
		}
		if out, err := strconv.Unquote(m[1]); err != nil || out != in {
			t.Errorf("%q: filter %s unquotes to %q (%v)", in, m[1], out, err)
		}
	}
}

func entry(ns int64, line string) loki.Entry {
	return loki.Entry{Time: time.Unix(0, ns).UTC(), Line: line}
}

func TestFetchShapes(t *testing.T) {
	big := strings.Repeat("a", 1<<20)
	multi := strings.Repeat("é", 5000) // 10000 bytes; byte 8192 is mid-rune? 8192 is even, so use a 3-byte rune below
	tri := strings.Repeat("€", 4000)   // 12000 bytes, boundary at 8192 falls inside a rune
	l := &stubLoki{streams: []loki.Stream{
		{Labels: map[string]string{"compose_project": "shop", "container": "shop-web", "level": "info", "host": "h1", "job": "j", "unit": "u", "filename": "/secret", "evil": "x"},
			Entries: []loki.Entry{entry(3e9, "third"), entry(1e9, "first"), entry(5e9, big)}},
		{Labels: map[string]string{"container": "shop-api", "level": "error", "x\"><script>": "v"},
			Entries: []loki.Entry{entry(4e9, "fourth\xff\xfeend"), entry(2e9, "second"), entry(6e9, multi), entry(7e9, tri), entry(8e9, "nul\x00ansi\x1b[31m")}},
	}}
	s := newSvc(l)
	res, err := s.Fetch(context.Background(), Query{Stack: "shop", From: t0.Add(-time.Hour), To: t0, Limit: 5000})
	if err != nil {
		t.Fatal(err)
	}
	lines := res.Lines
	if res.Truncated {
		t.Fatal("8 of 1000 lines is not truncated")
	}
	if l.lastLim != 1000 || l.fwd {
		t.Fatalf("limit %d fwd %v", l.lastLim, l.fwd)
	}
	if len(lines) != 8 {
		t.Fatalf("%d lines", len(lines))
	}
	for i := 1; i < len(lines); i++ {
		if lines[i-1].T > lines[i].T {
			t.Fatalf("not oldest first at %d", i)
		}
	}
	if lines[0].Line != "first" || lines[0].T != 1000 || lines[0].NS != "1000000000" {
		t.Fatalf("%+v", lines[0])
	}
	if got := lines[0].Labels; len(got) != 5 || got["container"] != "shop-web" || got["filename"] != "" || got["compose_project"] != "" || got["evil"] != "" {
		t.Fatalf("labels %v", got)
	}
	if lines[1].Labels["level"] != "error" || len(lines[1].Labels) != 2 {
		t.Fatalf("labels %v", lines[1].Labels)
	}
	if lines[3].Line != "fourth\ufffdend" {
		t.Fatalf("%q", lines[3].Line)
	}
	for _, ln := range lines {
		if !utf8.ValidString(ln.Line) || len(ln.Line) > MaxLineBytes+len("…") {
			t.Fatalf("bad line shape: %d bytes", len(ln.Line))
		}
	}
	if b := lines[4].Line; len(b) != MaxLineBytes+3 || !strings.HasSuffix(b, "…") {
		t.Fatalf("1MiB line: %d", len(b))
	}
	if b := lines[5].Line; !strings.HasSuffix(b, "…") || len(b) != 8192+3 {
		t.Fatalf("2-byte rune line: %d", len(b))
	}
	if b := lines[6].Line; !strings.HasSuffix(b, "…") || len(b) != 8190+3 {
		t.Fatalf("3-byte rune line: %d", len(b))
	}
	if lines[7].Line != "nul\x00ansi\x1b[31m" {
		t.Fatalf("%q", lines[7].Line)
	}
	if q := l.queries[0]; q != `{compose_project="shop"}` {
		t.Fatal(q)
	}
}

func TestFetchLimitClamp(t *testing.T) {
	var es []loki.Entry
	for i := 1; i <= 30; i++ {
		es = append(es, entry(int64(i)*1e9, "l"+strconv.Itoa(i)))
	}
	l := &stubLoki{streams: []loki.Stream{{Labels: map[string]string{}, Entries: es}}}
	s := newSvc(l)
	res, err := s.Fetch(context.Background(), Query{Stack: "shop", Limit: 3})
	lines := res.Lines
	if err != nil || len(lines) != 3 || lines[2].Line != "l30" || lines[0].Line != "l28" || l.lastLim != 3 || !res.Truncated || res.Limit != 3 {
		t.Fatalf("%+v %v lim=%d truncated=%v", lines, err, l.lastLim, res.Truncated)
	}
	if _, err := s.Fetch(context.Background(), Query{Stack: "shop", Limit: -4}); err != nil || l.lastLim != 1 {
		t.Fatalf("%v lim=%d", err, l.lastLim)
	}
	if _, err := s.Fetch(context.Background(), Query{Stack: "shop", Containers: []string{"a|b"}}); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("%v", err)
	}
	if _, err := s.Fetch(context.Background(), Query{Stack: "shop", Line: "a\x07"}); !errors.Is(err, ErrBadLine) {
		t.Fatalf("%v", err)
	}
}

func TestSinceAfter(t *testing.T) {
	base := t0.Add(-time.Minute).UnixNano()
	var es []loki.Entry
	for i := 1; i <= 600; i++ {
		es = append(es, entry(base+int64(i), "l"))
	}
	l := &stubLoki{streams: []loki.Stream{{Labels: map[string]string{}, Entries: es}}}
	s := newSvc(l)
	lines, err := s.Since(context.Background(), Query{Stack: "shop", Limit: 1000}, base+100)
	if err != nil {
		t.Fatal(err)
	}
	if !l.fwd || l.lastLim != 500 || l.lastFrom.UnixNano() != base+100 {
		t.Fatalf("fwd=%v lim=%d from=%v", l.fwd, l.lastLim, l.lastFrom)
	}
	if len(lines) != 500 || lines[0].NS != strconv.FormatInt(base+101, 10) || lines[499].NS != strconv.FormatInt(base+600, 10) {
		t.Fatalf("%d %s %s", len(lines), lines[0].NS, lines[len(lines)-1].NS)
	}
	lines, _ = s.Since(context.Background(), Query{Stack: "shop"}, base+600)
	if len(lines) != 0 {
		t.Fatalf("%d", len(lines))
	}
	if _, err := s.Since(context.Background(), Query{Stack: "shop", Containers: []string{"x y"}}, 0); !errors.Is(err, ErrBadContainer) {
		t.Fatalf("%v", err)
	}
}

func TestErrorRate(t *testing.T) {
	end := t0
	endM := end.Truncate(time.Minute)
	start := endM.Add(-59 * time.Minute)
	pt := func(i int, v float64) loki.Point {
		return loki.Point{T: start.Add(time.Duration(i) * time.Minute), V: v}
	}
	l := &stubLoki{matrix: loki.Matrix{Series: []loki.MatrixSeries{{Points: []loki.Point{pt(0, 3), pt(5, 1), pt(59, 7), pt(60, 9), pt(-1, 9), pt(7, math.Inf(1))}}}}}
	s := newSvc(l)
	ser, err := s.ErrorRate(context.Background(), "shop", end)
	if err != nil {
		t.Fatal(err)
	}
	if len(ser.Points) != 60 {
		t.Fatalf("%d points", len(ser.Points))
	}
	for i, v := range ser.Points {
		switch i {
		case 0, 5, 59:
			want := map[int]float64{0: 3, 5: 1, 59: 7}[i]
			if v != want {
				t.Errorf("point %d = %v", i, v)
			}
		default:
			if v != 0 {
				t.Errorf("point %d = %v, want 0", i, v)
			}
		}
	}
	if l.queries[0] != `sum(count_over_time({compose_project="shop",level="error"}[1m]))` {
		t.Fatal(l.queries[0])
	}
	// A success with no series at all: 60 zeros, not NaN.
	ser, err = newSvc(&stubLoki{}).ErrorRate(context.Background(), "shop", end)
	if err != nil || len(ser.Points) != 60 {
		t.Fatalf("%v %v", ser, err)
	}
	for i, v := range ser.Points {
		if v != 0 {
			t.Fatalf("point %d = %v", i, v)
		}
	}
	// An error is the down signal, not zeros.
	if ser, err = newSvc(&stubLoki{err: errors.New("loki: down")}).ErrorRate(context.Background(), "shop", end); err == nil || len(ser.Points) != 0 {
		t.Fatalf("%v %v", ser, err)
	}
	// Callers get a copy of the cached points.
	s2 := newSvc(&stubLoki{})
	a, _ := s2.ErrorRate(context.Background(), "shop", end)
	a.Points[3] = 99
	if b, _ := s2.ErrorRate(context.Background(), "shop", end); b.Points[3] != 0 {
		t.Fatal("cache shares the points slice")
	}
}

func TestErrorRateCache(t *testing.T) {
	now := t0
	l := &stubLoki{}
	s := New(l, func() time.Time { return now })
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := s.ErrorRate(ctx, "shop", now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Second)
	}
	if n := l.matrixN.Load(); n != 1 {
		t.Fatalf("%d loki calls within 15s, want 1", n)
	}
	if _, err := s.ErrorRate(ctx, "wiki", now); err != nil || l.matrixN.Load() != 2 {
		t.Fatalf("other stack must fetch: %v %d", err, l.matrixN.Load())
	}
	now = now.Add(11 * time.Second) // 21s after the first fetch
	if _, err := s.ErrorRate(ctx, "shop", now); err != nil || l.matrixN.Load() != 3 {
		t.Fatalf("expired: %v %d", err, l.matrixN.Load())
	}
}

func TestErrorRateCachesFailures(t *testing.T) {
	l := &stubLoki{err: errors.New("loki: down")}
	s := newSvc(l)
	for i := 0; i < 3; i++ {
		if _, err := s.ErrorRate(context.Background(), "shop", t0); err == nil || err.Error() != "loki: down" {
			t.Fatalf("%v", err)
		}
	}
	if n := l.matrixN.Load(); n != 1 {
		t.Fatalf("%d loki calls, want 1", n)
	}
}

func TestErrorRateSingleflightAndCancel(t *testing.T) {
	l := &stubLoki{delay: make(chan struct{})}
	s := newSvc(l)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Go(func() { _, _ = s.ErrorRate(context.Background(), "shop", t0) })
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := s.ErrorRate(ctx, "shop", t0); done <- err }()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	close(l.delay)
	wg.Wait()
	if n := l.matrixN.Load(); n != 1 {
		t.Fatalf("%d loki calls, want 1", n)
	}
}

func TestDisabled(t *testing.T) {
	var s *Service
	ctx := context.Background()
	if _, err := s.Fetch(ctx, Query{}); !errors.Is(err, ErrDisabled) {
		t.Error(err)
	}
	if _, err := s.Since(ctx, Query{}, 0); !errors.Is(err, ErrDisabled) {
		t.Error(err)
	}
	if _, err := s.ErrorRate(ctx, "x", t0); !errors.Is(err, ErrDisabled) {
		t.Error(err)
	}
	if _, err := s.LogQL(Query{Stack: "x"}); !errors.Is(err, ErrDisabled) {
		t.Error(err)
	}
}

func TestSinceClampsCursor(t *testing.T) {
	now := t0
	e := entry(now.Add(-5*time.Second).UnixNano(), "recent")
	l := &stubLoki{streams: []loki.Stream{{Labels: map[string]string{}, Entries: []loki.Entry{
		entry(now.Add(-2*time.Hour).UnixNano(), "ancient"),
		entry(now.Add(-30*time.Minute).UnixNano(), "stale"),
		entry(now.Add(-9*time.Minute).UnixNano(), "nine"), e,
	}}}}
	s := newSvc(l)
	for _, tc := range []struct {
		name   string
		cursor int64
		from   time.Duration // expected start, relative to now
		first  string
	}{
		{"none", 0, -10 * time.Second, "recent"},
		{"negative", -5, -10 * time.Second, "recent"},
		{"one", 1, -10 * time.Minute, "nine"},
		{"stale 2h", now.Add(-2 * time.Hour).UnixNano(), -10 * time.Minute, "nine"},
		{"future", now.Add(time.Hour).UnixNano(), -10 * time.Second, "recent"},
		{"in range", now.Add(-9*time.Minute - time.Second).UnixNano(), -9*time.Minute - time.Second, "nine"},
	} {
		lines, err := s.Since(context.Background(), Query{Stack: "shop"}, tc.cursor)
		if err != nil {
			t.Fatal(err)
		}
		if got := l.lastFrom.Sub(now); got != tc.from {
			t.Errorf("%s: start %v, want %v", tc.name, got, tc.from)
		}
		if len(lines) == 0 || lines[0].Line != tc.first {
			t.Errorf("%s: %+v", tc.name, lines)
		}
		for _, ln := range lines {
			if ln.Line == "ancient" || ln.Line == "stale" {
				t.Errorf("%s replayed %q", tc.name, ln.Line)
			}
		}
	}
}

type tooLargeLoki struct {
	stubLoki
	limits []int
	n      int // lines returned once the limit fits (default 1)
}

func (s *tooLargeLoki) QueryRange(ctx context.Context, q string, a, b time.Time, limit int) (loki.QueryRangeResult, error) {
	s.limits = append(s.limits, limit)
	if limit > 250 {
		return loki.QueryRangeResult{}, fmt.Errorf("loki: %w", httpx.ErrTooLarge)
	}
	es := []loki.Entry{}
	for i := range max(s.n, 1) {
		es = append(es, entry(int64(i+1), "ok"))
	}
	return loki.QueryRangeResult{Streams: []loki.Stream{{Entries: es}}}, nil
}

func TestFetchRetriesTooLarge(t *testing.T) {
	l := &tooLargeLoki{}
	res, err := New(l, nil).Fetch(context.Background(), Query{Stack: "shop", Limit: 1000})
	if err != nil || len(res.Lines) != 1 || len(l.limits) != 2 || l.limits[1] != 250 || res.Limit != 250 {
		t.Fatalf("%v %v %v", res.Lines, err, l.limits)
	}
	if res.Truncated { // 1 line under the reduced limit of 250: nothing is missing
		t.Fatal("truncated")
	}
	// A full page at the reduced limit is truncated, though it is far below 1000.
	full := &tooLargeLoki{n: 250}
	if res, err := New(full, nil).Fetch(context.Background(), Query{Stack: "shop", Limit: 1000}); err != nil || len(res.Lines) != 250 || !res.Truncated {
		t.Fatalf("%d lines %v truncated=%v", len(res.Lines), err, res.Truncated)
	}
	l = &tooLargeLoki{}
	if _, err := New(l, nil).Fetch(context.Background(), Query{Stack: "shop", Limit: 2000 * 4}); err != nil {
		t.Fatal(err) // clamped to 1000, then 250 succeeds
	}
	// Still too large after the retry: the sentinel comes back.
	always := &alwaysLarge{}
	if _, err := New(always, nil).Fetch(context.Background(), Query{Stack: "shop", Limit: 1000}); !errors.Is(err, httpx.ErrTooLarge) || always.n != 2 {
		t.Fatalf("%v n=%d", err, always.n)
	}
}

type alwaysLarge struct {
	stubLoki
	n int
}

func (s *alwaysLarge) QueryRange(context.Context, string, time.Time, time.Time, int) (loki.QueryRangeResult, error) {
	s.n++
	return loki.QueryRangeResult{}, fmt.Errorf("loki: %w", httpx.ErrTooLarge)
}

// tooLargeFwd fails forward queries over 125 lines, like a page of huge raw
// lines that outgrows the body cap.
type tooLargeFwd struct {
	stubLoki
	limits []int
	always bool
}

func (s *tooLargeFwd) QueryRangeForward(_ context.Context, _ string, start, _ time.Time, limit int) (loki.QueryRangeResult, error) {
	s.limits = append(s.limits, limit)
	if s.always || limit > MaxSince/4 {
		return loki.QueryRangeResult{}, fmt.Errorf("loki: %w", httpx.ErrTooLarge)
	}
	var es []loki.Entry
	for i := 1; i <= 200; i++ { // more than the reduced limit: the oldest are kept
		es = append(es, entry(start.UnixNano()+int64(i), "l"+strconv.Itoa(i)))
	}
	return loki.QueryRangeResult{Streams: []loki.Stream{{Entries: es}}}, nil
}

func TestSinceRetriesTooLarge(t *testing.T) {
	l := &tooLargeFwd{}
	lines, err := New(l, func() time.Time { return t0 }).Since(context.Background(), Query{Stack: "shop"}, t0.Add(-5*time.Second).UnixNano())
	if err != nil || len(l.limits) != 2 || l.limits[0] != 500 || l.limits[1] != 125 {
		t.Fatalf("%v limits %v", err, l.limits)
	}
	if len(lines) != 125 || lines[0].Line != "l1" || lines[124].Line != "l125" {
		t.Fatalf("%d lines, %q..%q", len(lines), lines[0].Line, lines[len(lines)-1].Line)
	}
	// Still too large after the retry: the sentinel comes back.
	always := &tooLargeFwd{always: true}
	if _, err := New(always, func() time.Time { return t0 }).Since(context.Background(), Query{Stack: "shop"}, 0); !errors.Is(err, httpx.ErrTooLarge) || len(always.limits) != 2 {
		t.Fatalf("%v limits %v", err, always.limits)
	}
}

func TestSinceEmptyRange(t *testing.T) {
	l := &stubLoki{streams: []loki.Stream{{Entries: []loki.Entry{entry(t0.Add(-time.Second).UnixNano(), "x")}}}}
	s := newSvc(l)
	// A cursor at or after To leaves nothing to ask Loki for.
	for _, to := range []time.Time{t0.Add(-3 * time.Second), t0.Add(-4 * time.Second)} {
		lines, err := s.Since(context.Background(), Query{Stack: "shop", To: to}, t0.Add(-3*time.Second).UnixNano())
		if err != nil || len(lines) != 0 || len(l.queries) != 0 {
			t.Fatalf("to %v: %v %d lines, %d queries", to, err, len(lines), len(l.queries))
		}
	}
}

func rateSeries(container, level string, v float64) loki.MatrixSeries {
	return loki.MatrixSeries{Labels: map[string]string{"container": container, "level": level},
		Points: []loki.Point{{T: t0, V: v}}}
}

func TestContainerRates(t *testing.T) {
	l := &stubLoki{matrix: loki.Matrix{Series: []loki.MatrixSeries{
		rateSeries("shop-web", "info", 50), rateSeries("shop-web", "error", 10), rateSeries("shop-web", "warn", 5),
		rateSeries("shop-api", "info", 20),
		rateSeries("other", "error", 5),
		{Labels: map[string]string{"level": "info"}, Points: []loki.Point{{T: t0, V: 1}}}, // no container
		rateSeries("bad", "info", math.NaN()),
	}}}
	got, err := newSvc(l).ContainerRates(context.Background(), "shop", t0)
	if err != nil {
		t.Fatal(err)
	}
	if want := `sum by (container, level) (count_over_time({compose_project="shop"}[5m]))`; l.queries[0] != want {
		t.Fatalf("query %q", l.queries[0])
	}
	web := got["shop-web"]
	if web.LinesPerMin == nil || *web.LinesPerMin != 13 || web.ErrorsPerMin == nil || *web.ErrorsPerMin != 2 {
		t.Fatalf("web = %v %v", web.LinesPerMin, web.ErrorsPerMin)
	}
	api := got["shop-api"]
	if api.LinesPerMin == nil || *api.LinesPerMin != 4 || api.ErrorsPerMin == nil || *api.ErrorsPerMin != 0 {
		t.Fatalf("api = %v %v", api.LinesPerMin, api.ErrorsPerMin)
	}
	if o := got["other"]; o.LinesPerMin == nil || *o.ErrorsPerMin != 1 {
		t.Fatalf("other = %v", o)
	}
	if _, ok := got["bad"]; ok || len(got) != 3 {
		t.Fatalf("got %v", got)
	}
	// Callers get a copy of the cached map.
	got["shop-web"] = Rate{}
	again, _ := newSvc(l).ContainerRates(context.Background(), "shop", t0)
	if again["shop-web"].LinesPerMin == nil {
		t.Fatal("unexpected")
	}
}

func TestContainerRatesCached(t *testing.T) {
	now := t0
	l := &stubLoki{matrix: loki.Matrix{Series: []loki.MatrixSeries{rateSeries("a", "info", 5)}}}
	s := New(l, func() time.Time { return now })
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := s.ContainerRates(ctx, "shop", now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Second)
	}
	if n := l.matrixN.Load(); n != 1 {
		t.Fatalf("%d loki calls within 15s, want 1", n)
	}
	// The error-rate cache is separate.
	if _, err := s.ErrorRate(ctx, "shop", now); err != nil || l.matrixN.Load() != 2 {
		t.Fatalf("error rate must fetch: %v %d", err, l.matrixN.Load())
	}
	now = now.Add(16 * time.Second)
	if _, err := s.ContainerRates(ctx, "shop", now); err != nil || l.matrixN.Load() != 3 {
		t.Fatalf("expired: %v %d", err, l.matrixN.Load())
	}
}

func TestContainerRatesFailureAndDisabled(t *testing.T) {
	l := &stubLoki{err: errors.New("loki: down")}
	s := newSvc(l)
	for i := 0; i < 2; i++ {
		if m, err := s.ContainerRates(context.Background(), "shop", t0); err == nil || m != nil {
			t.Fatalf("%v %v", m, err)
		}
	}
	if l.matrixN.Load() != 1 {
		t.Fatal("failure not cached")
	}
	if _, err := s.ContainerRates(context.Background(), "", t0); err == nil {
		t.Fatal("empty stack accepted")
	}
	var nilSvc *Service
	if _, err := nilSvc.ContainerRates(context.Background(), "x", t0); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}
