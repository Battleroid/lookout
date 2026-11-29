package logs

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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
	lines, err := s.Fetch(context.Background(), Query{Stack: "shop", From: t0.Add(-time.Hour), To: t0, Limit: 5000})
	if err != nil {
		t.Fatal(err)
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
	lines, err := s.Fetch(context.Background(), Query{Stack: "shop", Limit: 3})
	if err != nil || len(lines) != 3 || lines[2].Line != "l30" || lines[0].Line != "l28" || l.lastLim != 3 {
		t.Fatalf("%+v %v lim=%d", lines, err, l.lastLim)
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
	var es []loki.Entry
	for i := 1; i <= 600; i++ {
		es = append(es, entry(int64(i), "l"))
	}
	l := &stubLoki{streams: []loki.Stream{{Labels: map[string]string{}, Entries: es}}}
	s := newSvc(l)
	lines, err := s.Since(context.Background(), Query{Stack: "shop", Limit: 1000}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !l.fwd || l.lastLim != 500 || l.lastFrom.UnixNano() != 100 {
		t.Fatalf("fwd=%v lim=%d from=%v", l.fwd, l.lastLim, l.lastFrom)
	}
	if len(lines) != 500 || lines[0].NS != "101" || lines[499].NS != "600" {
		t.Fatalf("%d %s %s", len(lines), lines[0].NS, lines[len(lines)-1].NS)
	}
	lines, _ = s.Since(context.Background(), Query{Stack: "shop"}, 600)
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
			if !math.IsNaN(v) {
				t.Errorf("point %d = %v, want NaN", i, v)
			}
		}
	}
	if l.queries[0] != `sum(count_over_time({compose_project="shop",level="error"}[1m]))` {
		t.Fatal(l.queries[0])
	}
	// No series at all: all NaN.
	l2 := &stubLoki{}
	ser, err = newSvc(l2).ErrorRate(context.Background(), "shop", end)
	if err != nil || len(ser.Points) != 60 || !math.IsNaN(ser.Points[30]) {
		t.Fatalf("%v %v", ser, err)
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
