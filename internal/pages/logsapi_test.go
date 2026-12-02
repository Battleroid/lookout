package pages_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
	"github.com/Battleroid/lookout/internal/web"
)

var logsT0 = time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)

// fakeLoki serves the lines added so far, up to the query's end (inclusive).
// It ignores the start: logs.Service drops lines at or before the tail cursor
// itself.
type fakeLoki struct {
	mu       sync.Mutex
	streams  []loki.Stream
	err      error
	lastQ    string
	lastLim  int
	lastEnd  time.Time
	polls    atomic.Int32 // QueryRangeForward calls: tail polls
	fetches  atomic.Int32 // QueryRange calls
	matrixes atomic.Int32
	rate     float64 // the newest error-rate point QueryMatrix returns
	matErr   error
	tooLarge int // QueryRange limits above this answer httpx.ErrTooLarge; 0: none do
	// gate, when set, holds every QueryRange until it is closed; each call
	// first reports on entered.
	gate    chan struct{}
	entered chan struct{}
}

func (f *fakeLoki) add(container string, at time.Time, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.streams = append(f.streams, loki.Stream{
		Labels:  map[string]string{"compose_project": "shop", "container": container},
		Entries: []loki.Entry{{Time: at, Line: line}},
	})
}

func (f *fakeLoki) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeLoki) result(q string, end time.Time, limit int) (loki.QueryRangeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastQ, f.lastLim, f.lastEnd = q, limit, end
	if f.err != nil {
		return loki.QueryRangeResult{}, f.err
	}
	out := make([]loki.Stream, 0, len(f.streams))
	for _, s := range f.streams {
		var es []loki.Entry
		for _, e := range s.Entries {
			if !e.Time.After(end) {
				es = append(es, e)
			}
		}
		out = append(out, loki.Stream{Labels: s.Labels, Entries: es})
	}
	return loki.QueryRangeResult{Streams: out}, nil
}

// last is the most recent query and its limit.
func (f *fakeLoki) last() (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastQ, f.lastLim
}

// end is the most recent query's end.
func (f *fakeLoki) end() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastEnd
}

func (f *fakeLoki) QueryRange(_ context.Context, q string, _, end time.Time, limit int) (loki.QueryRangeResult, error) {
	f.fetches.Add(1)
	if f.gate != nil {
		f.entered <- struct{}{}
		<-f.gate
	}
	if f.tooLarge > 0 && limit > f.tooLarge {
		f.mu.Lock()
		f.lastQ, f.lastLim, f.lastEnd = q, limit, end
		f.mu.Unlock()
		return loki.QueryRangeResult{}, httpx.ErrTooLarge
	}
	return f.result(q, end, limit)
}

func (f *fakeLoki) QueryRangeForward(_ context.Context, q string, _, end time.Time, limit int) (loki.QueryRangeResult, error) {
	f.polls.Add(1)
	return f.result(q, end, limit)
}

func (f *fakeLoki) QueryMatrix(_ context.Context, _ string, start, _ time.Time, _ time.Duration) (loki.Matrix, error) {
	f.matrixes.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.matErr != nil {
		return loki.Matrix{}, f.matErr
	}
	pt := loki.Point{T: start.Add(59 * time.Minute), V: f.rate}
	return loki.Matrix{Series: []loki.MatrixSeries{{Points: []loki.Point{pt}}}}, nil
}

// fakeClock fires After channels only when the test advances it. Every After
// call reports its duration on armed, so a test knows the handler is parked.
type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []fakeWaiter
	armed   chan time.Duration
}

type fakeWaiter struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: logsT0, armed: make(chan time.Duration, 4096)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	ch := make(chan time.Time, 1)
	c.waiters = append(c.waiters, fakeWaiter{at: c.now.Add(d), ch: ch})
	c.mu.Unlock()
	c.armed <- d
	return ch
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	kept := c.waiters[:0]
	for _, w := range c.waiters {
		if w.at.After(c.now) {
			kept = append(kept, w)
			continue
		}
		w.ch <- c.now
	}
	c.waiters = kept
}

// waitArmed waits for the handler to park on the clock and returns how long
// it asked to wait.
func (c *fakeClock) waitArmed(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.armed:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("handler never parked on the clock")
		return 0
	}
}

// sessionAuthn signs every request in as a reader whose session is the
// X-Test-Session header ("s1" when absent). "none" is signed out and "mfa"
// still has to set up two-factor sign-in. The user is "u-" plus the session,
// or the X-Test-User header when set, so one user can hold several sessions.
type sessionAuthn struct{}

func (sessionAuthn) Authenticate(r *http.Request) (*auth.Principal, error) {
	sid := r.Header.Get("X-Test-Session")
	switch sid {
	case "":
		sid = "s1"
	case "none":
		return nil, nil
	}
	uid := "u-" + sid
	if u := r.Header.Get("X-Test-User"); u != "" {
		uid = u
	}
	return &auth.Principal{UserID: uid, Username: "ann", Role: auth.RoleReader, SessionID: sid, MustEnrollMFA: sid == "mfa"}, nil
}

func logsSnap() inventory.Snapshot {
	c := func(name string) inventory.Container { return inventory.Container{Name: name, State: "running"} }
	return inventory.Snapshot{
		BuiltAt: logsT0,
		Stacks: []inventory.Stack{
			{Name: "shop", Containers: []inventory.Container{c("shop-api"), c("shop-web")}},
			{Name: "wiki", Containers: []inventory.Container{c("wiki-web")}},
		},
		Unmanaged: []inventory.Container{c("loose-one")},
	}
}

type logsEnv struct {
	h        http.Handler
	p        *pages.Pages
	loki     *fakeLoki
	clk      *fakeClock
	shutdown context.CancelFunc // ends open tails, as App.StopStreams does
	obs      *logsObs
}

// logsObs counts what the pages report to a LogsObserver.
type logsObs struct{ opened, closed, busy atomic.Int32 }

func (o *logsObs) TailOpened() { o.opened.Add(1) }
func (o *logsObs) TailClosed() { o.closed.Add(1) }
func (o *logsObs) LogsBusy()   { o.busy.Add(1) }

// newLogsEnv builds the pages over a fake Loki and clock, with test timing:
// poll 2s, ping 1h and life 1h unless the test sets its own.
func newLogsEnv(t *testing.T, enabled bool, links *grafana.Links) *logsEnv {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	assets, err := web.NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		t.Fatal(err)
	}
	errs := &web.ErrorPages{R: rd}
	rt := web.NewRouter(log, "", false, web.RouterOptions{CSRF: web.NewCSRF([]byte(strings.Repeat("k", 32)))})
	rt.SetErrorPages(errs)
	rt.SetAuthenticator(sessionAuthn{})
	e := &logsEnv{loki: &fakeLoki{}, clk: newFakeClock(), obs: &logsObs{}}
	var svc *logs.Service
	if enabled {
		svc = logs.New(e.loki, e.clk.Now)
	}
	shutdown, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	e.shutdown = stop
	e.p = pages.New(pages.Deps{Render: rd, Errors: errs, Inv: snapInv{logsSnap()}, Grafana: links, Logs: svc, Shutdown: shutdown, LogsObs: e.obs})
	e.p.SetTailTiming(2*time.Second, time.Hour, time.Hour, e.clk.Now, e.clk.After)
	e.p.Register(rt)
	e.h = rt
	return e
}

// serve runs the env on a real server, so flushing, deadlines and
// disconnects go through net/http and the router's response wrappers.
func (e *logsEnv) serve(t *testing.T, cfg func(*http.Server)) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(e.h)
	if cfg != nil {
		cfg(srv.Config)
	}
	srv.Start()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	return srv
}

func first(q string, _ int) string { return q }

func apiGet(h http.Handler, path, session string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if session != "" {
		req.Header.Set("X-Test-Session", session)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type apiErr struct {
	Error struct{ Code, Message string } `json:"error"`
}

// wantAPIError checks a JSON error response's status and code.
func wantAPIError(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var e apiErr
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || rec.Code != status || e.Error.Code != code || e.Error.Message == "" {
		t.Errorf("%s: %d %s, want %d %s", what, rec.Code, rec.Body.String(), status, code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("%s: content type %q", what, ct)
	}
}

type logsBody struct {
	Lines     []logs.Line `json:"lines"`
	Truncated bool        `json:"truncated"`
	Limit     int         `json:"limit"`
}

// wantKeys checks a logs body has exactly the keys lines, truncated and limit.
func wantKeys(t *testing.T, body []byte) {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["lines"]; len(m) != 3 || !ok || m["truncated"] == nil || m["limit"] == nil {
		t.Errorf("body keys: %s", body)
	}
}

func TestLogsAPI(t *testing.T) {
	links, err := grafana.New("https://grafana.example.com")
	if err != nil {
		t.Fatal(err)
	}
	e := newLogsEnv(t, true, links)
	e.loki.add("shop-api", logsT0.Add(-2*time.Minute), "first")
	e.loki.add("shop-web", logsT0.Add(-time.Minute), "second")

	rec := apiGet(e.h, "/api/stacks/shop/logs", "")
	var b logsBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if len(b.Lines) != 2 || b.Lines[0].Line != "first" || b.Lines[1].Line != "second" || b.Lines[1].Labels["container"] != "shop-web" {
		t.Errorf("lines %+v", b.Lines)
	}
	if sent := first(e.loki.last()); sent != `{compose_project="shop"}` || b.Truncated || b.Limit != 1000 {
		t.Errorf("body %+v, sent %q", b, sent)
	}
	wantKeys(t, rec.Body.Bytes())
	if _, lim := e.loki.last(); lim != 1000 {
		t.Errorf("limit %d", lim)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("cache-control %q", cc)
	}

	// Containers and the line filter are typed values quoted into LogQL.
	from, to := logsT0.Add(-2*time.Hour).UnixMilli(), logsT0.Add(-time.Hour).UnixMilli()
	rec = apiGet(e.h, "/api/stacks/shop/logs?container=shop-api&container=shop-api&q=err%22or&from="+strconv.FormatInt(from, 10)+"&to="+strconv.FormatInt(to, 10), "")
	b = logsBody{}
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if want, sent := `{compose_project="shop",container=~"shop-api"} |= "err\"or"`, first(e.loki.last()); sent != want {
		t.Errorf("sent %q, want %q", sent, want)
	}

	fetches := e.loki.fetches.Load()
	for _, tc := range []struct {
		path, session string
		status        int
		code          string
	}{
		{"/api/stacks/shop/logs?container=wiki-web", "", 400, "bad_container"},
		{"/api/stacks/shop/logs?container=nope", "", 400, "bad_container"},
		{"/api/stacks/shop/logs?container=shop-api&container=", "", 400, "bad_container"},
		{"/api/stacks/shop/logs?q=" + strings.Repeat("x", 201), "", 400, "bad_line"},
		{"/api/stacks/shop/logs?q=a%07b", "", 400, "bad_line"},
		{"/api/stacks/shop/logs?q=a%0Ab", "", 400, "bad_line"},
		{"/api/stacks/shop/logs?from=abc", "", 400, "bad_window"},
		{"/api/stacks/shop/logs?from=" + strconv.FormatInt(to, 10) + "&to=" + strconv.FormatInt(from, 10), "", 400, "bad_window"},
		{"/api/stacks/shop/logs?to=" + strconv.FormatInt(logsT0.Add(time.Hour).UnixMilli(), 10), "", 400, "bad_window"},
		{"/api/stacks/nope/logs", "", 404, "not_found"},
		{"/api/stacks/UPPER/logs", "", 404, "not_found"},
		{"/api/stacks/_unmanaged/logs", "", 404, "not_found"},
		{"/api/stacks/shop/logs", "mfa", 403, "mfa_required"},
		{"/api/stacks/shop/logs", "none", 401, "unauthenticated"},
	} {
		wantAPIError(t, tc.path+" "+tc.session, apiGet(e.h, tc.path, tc.session), tc.status, tc.code)
	}
	if got := e.loki.fetches.Load(); got != fetches {
		t.Errorf("rejected requests reached Loki: %d queries", got-fetches)
	}
	// A 200-rune filter is fine.
	if rec := apiGet(e.h, "/api/stacks/shop/logs?q="+strings.Repeat("é", 200), ""); rec.Code != 200 {
		t.Errorf("200 runes: %d", rec.Code)
	}

	// Loki down: a fixed message, never the error text.
	e.loki.setErr(errors.New("loki: dial tcp 10.0.0.9:3100: refused"))
	rec = apiGet(e.h, "/api/stacks/shop/logs", "")
	wantAPIError(t, "loki down", rec, 503, "logs_unavailable")
	if strings.Contains(rec.Body.String(), "10.0.0.9") {
		t.Errorf("error text leaked: %s", rec.Body.String())
	}
	// Loki not configured.
	wantAPIError(t, "disabled", apiGet(newLogsEnv(t, false, nil).h, "/api/stacks/shop/logs", ""), 503, "logs_unavailable")
}

// At most 4 fetches run at once; the next gets 429 busy with a fixed
// message, and nothing of it reaches Loki.
func TestLogsFetchBusy(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	e.loki.gate, e.loki.entered = make(chan struct{}), make(chan struct{}, 8)
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = apiGet(e.h, "/api/stacks/shop/logs", "").Code
		}()
	}
	for range 4 {
		select {
		case <-e.loki.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("fetches did not reach Loki")
		}
	}
	// Run the 5th apart: without a bound it would wait on the gate.
	fifth := make(chan *httptest.ResponseRecorder, 1)
	go func() { fifth <- apiGet(e.h, "/api/stacks/shop/logs", "") }()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-fifth:
	case <-time.After(2 * time.Second):
		close(e.loki.gate)
		wg.Wait()
		t.Fatal("the 5th fetch waited for a slot instead of answering busy")
	}
	wantAPIError(t, "5th fetch", rec, http.StatusTooManyRequests, "busy")
	if !strings.Contains(rec.Body.String(), "Logs are busy. Try again in a moment.") {
		t.Errorf("busy message: %s", rec.Body.String())
	}
	if n := e.loki.fetches.Load(); n != 4 {
		t.Errorf("%d fetches reached Loki, want 4", n)
	}
	if n := e.obs.busy.Load(); n != 1 {
		t.Errorf("%d busy refusals reported, want 1", n)
	}
	close(e.loki.gate)
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Errorf("fetch %d: %d", i, c)
		}
	}
	// The slots are free again.
	e.loki.gate = nil
	if rec := apiGet(e.h, "/api/stacks/shop/logs", ""); rec.Code != 200 {
		t.Errorf("after: %d %s", rec.Code, rec.Body.String())
	}
}

// A client clock running fast sends a to ahead of now; the window shifts back
// to end now, with its span kept, so a 5 minute window is still accepted.
func TestLogsAPIShiftedWindow(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	from, to := logsT0.Add(-5*time.Minute+30*time.Second).UnixMilli(), logsT0.Add(30*time.Second).UnixMilli()
	rec := apiGet(e.h, "/api/stacks/shop/logs?from="+strconv.FormatInt(from, 10)+"&to="+strconv.FormatInt(to, 10), "")
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	rec = apiGet(e.h, "/api/stacks/shop/logs?to="+strconv.FormatInt(logsT0.Add(11*time.Minute).UnixMilli(), 10), "")
	if rec.Code != 400 {
		t.Errorf("+11m status %d", rec.Code)
	}
}

func TestLogsTruncated(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	for i := range 1001 {
		e.loki.add("shop-api", logsT0.Add(-time.Duration(1001-i)*time.Second), "l"+strconv.Itoa(i))
	}
	var b logsBody
	rec := apiGet(e.h, "/api/stacks/shop/logs", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Lines) != 1000 || !b.Truncated || b.Lines[999].Line != "l1000" || b.Limit != 1000 {
		t.Errorf("%d lines truncated=%v last=%q limit=%d", len(b.Lines), b.Truncated, b.Lines[len(b.Lines)-1].Line, b.Limit)
	}
	// A page too large for the body cap is retried with a quarter of the
	// limit, and the answer says which limit it used.
	e.loki.tooLarge = 999
	b = logsBody{}
	rec = apiGet(e.h, "/api/stacks/shop/logs", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil || rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if len(b.Lines) != 250 || !b.Truncated || b.Limit != 250 || b.Lines[249].Line != "l1000" {
		t.Errorf("retry: %d lines truncated=%v limit=%d", len(b.Lines), b.Truncated, b.Limit)
	}
	// An empty result is an empty list, not null.
	e = newLogsEnv(t, true, nil)
	if body := apiGet(e.h, "/api/stacks/wiki/logs", "").Body.String(); !strings.Contains(body, `"lines":[]`) {
		t.Errorf("empty: %s", body)
	}
}

func TestLogsHostileJSON(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	planted := []string{
		`<img src=x onerror=alert(1)>`,
		"\x1b[31mred\x1b[0m \x1b]0;title\x07",
		strings.Repeat("A", 1<<20),
		"bad \xff\xfe utf8",
		"nul\x00byte",
		"line sep\r\nsplit",
	}
	for i, l := range planted {
		e.loki.add("shop-api", logsT0.Add(-time.Duration(len(planted)-i)*time.Second), l)
	}
	e.loki.mu.Lock()
	e.loki.streams = append(e.loki.streams, loki.Stream{
		Labels:  map[string]string{"compose_project": "shop", "container": "shop-web", "host": `"><script>alert(1)</script>`, "secret_label": "x"},
		Entries: []loki.Entry{{Time: logsT0, Line: "labelled"}},
	})
	e.loki.mu.Unlock()

	rec := apiGet(e.h, "/api/stacks/shop/logs", "")
	raw := rec.Body.Bytes()
	if rec.Code != 200 || !json.Valid(raw) {
		t.Fatalf("%d, valid JSON %v", rec.Code, json.Valid(raw))
	}
	for _, bad := range []string{"<img", "<script", "\x1b", "\x00", " "} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("raw body carries %q", bad)
		}
	}
	var b logsBody
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Lines) != len(planted)+1 {
		t.Fatalf("%d lines", len(b.Lines))
	}
	for _, l := range b.Lines {
		if !utf8.ValidString(l.Line) || len(l.Line) > logs.MaxLineBytes+len("…") {
			t.Errorf("line of %d bytes, valid %v", len(l.Line), utf8.ValidString(l.Line))
		}
	}
	if b.Lines[0].Line != planted[0] || b.Lines[4].Line != planted[4] {
		t.Errorf("text changed: %q %q", b.Lines[0].Line, b.Lines[4].Line)
	}
	if got := b.Lines[2].Line; len(got) != logs.MaxLineBytes+len("…") || !strings.HasSuffix(got, "…") {
		t.Errorf("1 MiB line is %d bytes", len(got))
	}
	last := b.Lines[len(b.Lines)-1]
	if last.Labels["host"] != `"><script>alert(1)</script>` || last.Labels["secret_label"] != "" {
		t.Errorf("labels %v", last.Labels)
	}
}

// sseEvent is one parsed SSE event, or one comment line.
type sseEvent struct {
	ID, Event, Data, Retry, Comment string
}

// readEvents parses an SSE body into events until it ends.
func readEvents(body io.Reader) <-chan sseEvent {
	ch := make(chan sseEvent, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(body)
		sc.Buffer(make([]byte, 64<<10), 16<<20)
		var ev sseEvent
		have := false
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if have {
					ch <- ev
				}
				ev, have = sseEvent{}, false
			case strings.HasPrefix(line, ":"):
				ch <- sseEvent{Comment: strings.TrimSpace(line[1:])}
			default:
				k, v, _ := strings.Cut(line, ":")
				v = strings.TrimPrefix(v, " ")
				switch k {
				case "id":
					ev.ID = v
				case "event":
					ev.Event = v
				case "data":
					ev.Data += v
				case "retry":
					ev.Retry = v
				}
				have = true
			}
		}
	}()
	return ch
}

func nextEvent(t *testing.T, ch <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("stream ended")
		}
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return sseEvent{}
}

type tail struct {
	resp   *http.Response
	events <-chan sseEvent
	cancel context.CancelFunc
}

// openTail starts a tail request. The caller checks the status.
func openTail(t *testing.T, srv *httptest.Server, path, session, lastID string) *tail {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if session != "" {
		req.Header.Set("X-Test-Session", session)
	}
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := srv.Client().Do(req) //nolint:bodyclose // closed by tl.close, registered with t.Cleanup below
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	tl := &tail{resp: resp, cancel: cancel}
	t.Cleanup(tl.close)
	if resp.StatusCode == http.StatusOK {
		tl.events = readEvents(resp.Body)
	}
	return tl
}

func (tl *tail) close() {
	tl.cancel()
	_ = tl.resp.Body.Close()
}

// start checks the stream opened and skips its retry field.
func (tl *tail) start(t *testing.T) {
	t.Helper()
	if tl.resp.StatusCode != 200 {
		b, _ := io.ReadAll(tl.resp.Body)
		t.Fatalf("status %d: %s", tl.resp.StatusCode, b)
	}
	if ev := nextEvent(t, tl.events); ev.Retry != "3000" || ev.Event != "" {
		t.Fatalf("first field %+v, want retry: 3000", ev)
	}
}

func decodeLines(t *testing.T, ev sseEvent) []logs.Line {
	t.Helper()
	if ev.Event != "lines" {
		t.Fatalf("event %+v, want lines", ev)
	}
	var ls []logs.Line
	if err := json.Unmarshal([]byte(ev.Data), &ls); err != nil || len(ls) == 0 {
		t.Fatalf("lines data %q: %v", ev.Data, err)
	}
	if ev.ID != ls[len(ls)-1].NS {
		t.Fatalf("id %q, last line %q", ev.ID, ls[len(ls)-1].NS)
	}
	return ls
}

func lineTexts(ls []logs.Line) string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Line)
	}
	return strings.Join(out, ",")
}

// waitActive waits for the number of open tails to reach n.
func waitActive(t *testing.T, p *pages.Pages, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for p.ActiveTails() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d tails active, want %d", p.ActiveTails(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTailStreams(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	e.loki.add("shop-api", logsT0.Add(-20*time.Second), "old") // before now-10s
	e.loki.add("shop-api", logsT0.Add(-5*time.Second), "a")
	e.loki.add("shop-web", logsT0.Add(-3*time.Second), "b")

	tl := openTail(t, srv, "/api/stacks/shop/logs/tail?container=shop-api&container=shop-web", "", "")
	for k, want := range map[string]string{"Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no"} {
		if got := tl.resp.Header.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	tl.start(t)
	first := decodeLines(t, nextEvent(t, tl.events))
	if lineTexts(first) != "a,b" {
		t.Fatalf("first lines %q", lineTexts(first))
	}
	if q, lim := e.loki.last(); q != `{compose_project="shop",container=~"shop-api|shop-web"}` || lim != 500 {
		t.Errorf("query %q limit %d", q, lim)
	}
	if end := e.loki.end(); !end.Equal(logsT0.Add(-3 * time.Second)) {
		t.Errorf("end %v, want now-3s", end.Sub(logsT0))
	}
	if d := e.clk.waitArmed(t); d != 2*time.Second {
		t.Fatalf("waits %v, want the 2s poll", d)
	}

	prev, _ := strconv.ParseInt(first[len(first)-1].NS, 10, 64)
	e.loki.add("shop-api", logsT0.Add(-2*time.Second), "c")
	e.clk.Advance(2 * time.Second)
	ls := decodeLines(t, nextEvent(t, tl.events))
	if lineTexts(ls) != "c" {
		t.Fatalf("second lines %q", lineTexts(ls))
	}
	id, _ := strconv.ParseInt(ls[0].NS, 10, 64)
	if id <= prev {
		t.Fatalf("id %d not after %d", id, prev)
	}
	prev = id

	// An empty poll sends nothing; the next new line comes alone.
	e.clk.waitArmed(t)
	polls := e.loki.polls.Load()
	e.clk.Advance(2 * time.Second)
	e.clk.waitArmed(t)
	if e.loki.polls.Load() != polls+1 {
		t.Fatalf("polls %d -> %d", polls, e.loki.polls.Load())
	}
	// Lines sharing a timestamp all arrive.
	e.loki.add("shop-web", logsT0.Add(2*time.Second), "d")
	e.loki.add("shop-api", logsT0.Add(2*time.Second), "d2")
	e.loki.add("shop-api", logsT0.Add(2500*time.Millisecond), "e")
	e.clk.Advance(2 * time.Second)
	ls = decodeLines(t, nextEvent(t, tl.events))
	if lineTexts(ls) != "d,d2,e" {
		t.Fatalf("third lines %q", lineTexts(ls))
	}
	if id, _ := strconv.ParseInt(ls[0].NS, 10, 64); id <= prev {
		t.Fatalf("id %d not after %d", id, prev)
	}
}

func TestTailLastEventID(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	e.loki.add("shop-api", logsT0.Add(-30*time.Second), "old")
	e.loki.add("shop-api", logsT0.Add(-5*time.Second), "a")
	e.loki.add("shop-api", logsT0.Add(-4*time.Second), "b")

	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	ev := nextEvent(t, tl.events)
	if ls := decodeLines(t, ev); lineTexts(ls) != "a,b" {
		t.Fatalf("lines %q", lineTexts(ls))
	}
	tl.close()
	waitActive(t, e.p, 0)

	// The reconnect resumes after the last id: no duplicates.
	e.loki.add("shop-api", logsT0.Add(-3500*time.Millisecond), "c")
	e.loki.add("shop-web", logsT0.Add(-3200*time.Millisecond), "d")
	tl = openTail(t, srv, "/api/stacks/shop/logs/tail", "", ev.ID)
	tl.start(t)
	if ls := decodeLines(t, nextEvent(t, tl.events)); lineTexts(ls) != "c,d" {
		t.Fatalf("resumed lines %q", lineTexts(ls))
	}
	tl.close()

	// A valid older id reaches back past the default 10s.
	older := strconv.FormatInt(logsT0.Add(-time.Minute).UnixNano(), 10)
	tl = openTail(t, srv, "/api/stacks/shop/logs/tail", "", older)
	tl.start(t)
	if ls := decodeLines(t, nextEvent(t, tl.events)); lineTexts(ls) != "old,a,b,c,d" {
		t.Fatalf("older id lines %q", lineTexts(ls))
	}
	tl.close()

	// Anything but 1 to 19 decimal digits is absent: the tail starts 10s ago.
	for _, bad := range []string{"+" + older, "-" + older, older + "x", older[:5] + "_" + older[5:], "0x10", "1e9", "99999999999999999999", "1" + older,
		"9223372036854775807", strconv.FormatInt(logsT0.Add(time.Second).UnixNano(), 10)} {
		waitActive(t, e.p, 0)
		tl = openTail(t, srv, "/api/stacks/shop/logs/tail", "", bad)
		tl.start(t)
		if ls := decodeLines(t, nextEvent(t, tl.events)); lineTexts(ls) != "a,b,c,d" {
			t.Errorf("Last-Event-ID %q: lines %q", bad, lineTexts(ls))
		}
		tl.close()
	}
}

func TestTailLimits(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	const path = "/api/stacks/shop/logs/tail"
	wantTooMany := func(what string, tl *tail) {
		t.Helper()
		var b apiErr
		err := json.NewDecoder(tl.resp.Body).Decode(&b)
		if tl.resp.StatusCode != http.StatusTooManyRequests || err != nil || b.Error.Code != "too_many_tails" ||
			!strings.HasPrefix(tl.resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s: %d %+v %v", what, tl.resp.StatusCode, b, err)
		}
	}
	var a []*tail
	for range 3 {
		tl := openTail(t, srv, path, "A", "")
		tl.start(t)
		a = append(a, tl)
	}
	wantTooMany("4th from one session", openTail(t, srv, path, "A", ""))
	// Another session still gets its own three.
	for i := range 29 {
		openTail(t, srv, path, "S"+strconv.Itoa(i/3), "").start(t)
	}
	waitActive(t, e.p, 32)
	// S9 holds two, so only the global cap refuses its third.
	wantTooMany("33rd overall", openTail(t, srv, path, "S9", ""))
	waitActive(t, e.p, 32)

	// Closing one frees a slot.
	a[0].close()
	waitActive(t, e.p, 31)
	openTail(t, srv, path, "S9", "").start(t)
	waitActive(t, e.p, 32)
	wantTooMany("full again", openTail(t, srv, path, "A", ""))
}

// One user signed in many times still holds at most 6 tails: 3 per session
// would otherwise let one reader take every slot.
func TestTailPerUserLimit(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	const path = "/api/stacks/shop/logs/tail"
	open := func(session, user string) *tail {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Test-Session", session)
		req.Header.Set("X-Test-User", user)
		resp, err := srv.Client().Do(req) //nolint:bodyclose // closed by tl.close, registered with t.Cleanup below
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		tl := &tail{resp: resp, cancel: cancel}
		t.Cleanup(tl.close)
		if resp.StatusCode == http.StatusOK {
			tl.events = readEvents(resp.Body)
		}
		return tl
	}
	var held []*tail
	for i := range 6 {
		tl := open("U"+strconv.Itoa(i/3), "carol")
		tl.start(t)
		held = append(held, tl)
	}
	waitActive(t, e.p, 6)
	tl := open("U2", "carol") // a third session, with no tail of its own yet
	var b apiErr
	if err := json.NewDecoder(tl.resp.Body).Decode(&b); tl.resp.StatusCode != http.StatusTooManyRequests || err != nil || b.Error.Code != "too_many_tails" {
		t.Fatalf("7th for one user: %d %+v %v", tl.resp.StatusCode, b, err)
	}
	// Another user is not affected.
	open("V0", "dave").start(t)
	waitActive(t, e.p, 7)
	// Closing one of carol's frees a slot for her.
	held[0].close()
	waitActive(t, e.p, 6)
	open("U2", "carol").start(t)
	waitActive(t, e.p, 7)
}

func TestTailLifetime(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	e.p.SetTailTiming(time.Hour, 15*time.Second, 5*time.Minute, e.clk.Now, e.clk.After)
	srv := e.serve(t, nil)
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	pings := 0
	for done := false; !done; {
		select {
		case d := <-e.clk.armed:
			e.clk.Advance(d)
		case ev, ok := <-tl.events:
			switch {
			case !ok:
				done = true
			case ev.Comment == "ping":
				pings++
			default:
				t.Fatalf("unexpected %+v", ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("stream still open at %v", e.clk.Now().Sub(logsT0))
		}
	}
	if got := e.clk.Now().Sub(logsT0); got != 5*time.Minute {
		t.Errorf("closed at %v, want 5m", got)
	}
	if pings != 19 { // 15s .. 4m45s
		t.Errorf("%d pings, want 19", pings)
	}
	waitActive(t, e.p, 0)
}

func TestTailDisconnect(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	e.clk.waitArmed(t)
	polls := e.loki.polls.Load()
	tl.close()
	// The handler returns (releasing its slot) without the clock moving.
	waitActive(t, e.p, 0)
	if o, c := e.obs.opened.Load(), e.obs.closed.Load(); o != 1 || c != 1 {
		t.Errorf("tail reported opened %d closed %d, want 1 and 1", o, c)
	}
	for range 3 {
		e.clk.Advance(2 * time.Second)
	}
	time.Sleep(50 * time.Millisecond)
	if got := e.loki.polls.Load(); got != polls {
		t.Errorf("polled %d more times after the client left", got-polls)
	}
	select {
	case d := <-e.clk.armed:
		t.Errorf("handler parked again for %v after the client left", d)
	default:
	}
}

func TestTailLokiDown(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	e.loki.setErr(errors.New("loki: dial tcp 10.0.0.9:3100: refused"))
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	ev := nextEvent(t, tl.events)
	if ev.Event != "status" || ev.Data != `{"state":"down","reason":"logs unavailable"}` || ev.ID != "" {
		t.Fatalf("event %+v", ev)
	}
	// Polling continues, backing off 2s, 4s, 8s, then 10s at most, with no
	// repeated status events.
	if d := e.clk.waitArmed(t); d != 2*time.Second {
		t.Fatalf("first wait %v, want 2s", d)
	}
	prev := 2 * time.Second
	for _, want := range []time.Duration{4, 8, 10, 10} {
		polls := e.loki.polls.Load()
		e.clk.Advance(prev)
		if d := e.clk.waitArmed(t); d != want*time.Second {
			t.Fatalf("after %v: wait %v, want %v", prev, d, want*time.Second)
		}
		if got := e.loki.polls.Load(); got != polls+1 {
			t.Fatalf("after %v: polls %d -> %d", prev, polls, got)
		}
		prev = want * time.Second
	}
	// Recovery: ok, then the lines, then the normal 2s poll.
	e.loki.setErr(nil)
	e.loki.add("shop-api", e.clk.Now().Add(-4*time.Second), "back")
	e.clk.Advance(10 * time.Second)
	if ev := nextEvent(t, tl.events); ev.Event != "status" || ev.Data != `{"state":"ok","reason":""}` {
		t.Fatalf("event %+v, want status ok", ev)
	}
	if ls := decodeLines(t, nextEvent(t, tl.events)); lineTexts(ls) != "back" {
		t.Fatalf("lines %q", lineTexts(ls))
	}
	if d := e.clk.waitArmed(t); d != 2*time.Second {
		t.Fatalf("wait %v after recovery, want 2s", d)
	}
}

// The tail outlives the server's read and write timeouts, which would
// otherwise cancel the request or fail its writes.
func TestTailOutlivesServerTimeouts(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, func(s *http.Server) {
		s.ReadTimeout = 200 * time.Millisecond
		s.WriteTimeout = 200 * time.Millisecond
	})
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	e.clk.waitArmed(t)
	time.Sleep(600 * time.Millisecond)
	e.loki.add("shop-api", logsT0.Add(-2*time.Second), "late")
	e.clk.Advance(2 * time.Second)
	if ls := decodeLines(t, nextEvent(t, tl.events)); lineTexts(ls) != "late" {
		t.Fatalf("lines %q", lineTexts(ls))
	}
}

func TestTailRejects(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	for _, tc := range []struct {
		path, session string
		status        int
		code          string
	}{
		{"/api/stacks/shop/logs/tail?container=wiki-web", "", 400, "bad_container"},
		{"/api/stacks/shop/logs/tail?q=a%07b", "", 400, "bad_line"},
		{"/api/stacks/shop/logs/tail?q=" + strings.Repeat("x", 201), "", 400, "bad_line"},
		{"/api/stacks/nope/logs/tail", "", 404, "not_found"},
		{"/api/stacks/_unmanaged/logs/tail", "", 404, "not_found"},
		{"/api/stacks/shop/logs/tail", "mfa", 403, "mfa_required"},
		{"/api/stacks/shop/logs/tail", "none", 401, "unauthenticated"},
	} {
		wantAPIError(t, tc.path+" "+tc.session, apiGet(e.h, tc.path, tc.session), tc.status, tc.code)
	}
	wantAPIError(t, "disabled", apiGet(newLogsEnv(t, false, nil).h, "/api/stacks/shop/logs/tail", ""), 503, "logs_unavailable")
	if n := e.p.ActiveTails(); n != 0 || e.loki.polls.Load() != 0 {
		t.Errorf("rejected tails hold %d slots, polled %d", n, e.loki.polls.Load())
	}
}

// A line Loki makes queryable after a newer line from another container has
// already been polled is still sent: the tail reads only up to now-3s.
func TestTailLateLines(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, nil)
	e.loki.add("shop-web", logsT0.Add(-400*time.Millisecond), "newer") // on time
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	e.clk.waitArmed(t)
	// shop-api's older line is ingested only after the first poll.
	e.loki.add("shop-api", logsT0.Add(-800*time.Millisecond), "older")
	e.clk.Advance(2 * time.Second) // reads to now-3s = T0-1s: neither yet
	e.clk.waitArmed(t)
	e.clk.Advance(2 * time.Second) // reads to T0+1s: both, oldest first
	ls := decodeLines(t, nextEvent(t, tl.events))
	if lineTexts(ls) != "older,newer" {
		t.Fatalf("lines %q", lineTexts(ls))
	}
	prev, _ := strconv.ParseInt(ls[1].NS, 10, 64)
	e.clk.waitArmed(t)
	e.loki.add("shop-api", logsT0.Add(1500*time.Millisecond), "next")
	e.clk.Advance(2 * time.Second) // reads to T0+3s
	ls = decodeLines(t, nextEvent(t, tl.events))
	if lineTexts(ls) != "next" {
		t.Fatalf("lines %q, want only the new one", lineTexts(ls))
	}
	if id, _ := strconv.ParseInt(ls[0].NS, 10, 64); id <= prev {
		t.Fatalf("id %d not after %d", id, prev)
	}
}

// Server shutdown ends open tails at once, so Shutdown doesn't wait out its
// deadline. serve registers App.StopStreams with RegisterOnShutdown, as here.
func TestTailEndsOnShutdown(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	srv := e.serve(t, func(s *http.Server) { s.RegisterOnShutdown(e.shutdown) })
	tl := openTail(t, srv, "/api/stacks/shop/logs/tail", "", "")
	tl.start(t)
	e.clk.waitArmed(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Config.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v after %v", err, time.Since(start))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("shutdown took %v", d)
	}
	select {
	case _, ok := <-tl.events:
		if ok {
			t.Error("event after shutdown")
		}
	case <-time.After(5 * time.Second):
		t.Error("stream still open after shutdown")
	}
	waitActive(t, e.p, 0)
}

func TestStackLogsPanel(t *testing.T) {
	e := newLogsEnv(t, true, nil)
	body := apiGet(e.h, "/stacks/shop", "").Body.String()
	for _, want := range []string{`id="panel-logs"`, `id="tab-logs"`, `data-logx`, `data-grafana-base=""`, `data-trange`, `data-logs-live`, `data-logs-notice`, `data-logs-truncated`, `data-logs-live-hint`, `js/logs.js`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "Open in Grafana") {
		t.Errorf("grafana link without Grafana")
	}
	if i, j := strings.Index(body, `id="tab-containers"`), strings.Index(body, `id="tab-logs"`); i > j || j > strings.Index(body, `id="tab-networks"`) {
		t.Errorf("tab order wrong")
	}

	links, err := grafana.New("https://grafana.example.com/g")
	if err != nil {
		t.Fatal(err)
	}
	body = apiGet(newLogsEnv(t, true, links).h, "/stacks/shop", "").Body.String()
	for _, want := range []string{`data-grafana-base="https://grafana.example.com/g"`, "Open in Grafana Explore", `rel="noopener noreferrer"`} {
		if !strings.Contains(body, want) {
			t.Errorf("grafana page lacks %q", want)
		}
	}

	rec := apiGet(e.h, "/stacks/_unmanaged", "")
	if rec.Code != 200 {
		t.Errorf("_unmanaged status %d", rec.Code)
	}
	body = rec.Body.String()
	if strings.Contains(body, "panel-logs") || strings.Contains(body, "Log errors") {
		t.Errorf("_unmanaged has a Logs tab or tile")
	}
}

func TestStackErrorRateTile(t *testing.T) {
	tile := regexp.MustCompile(`(?s)Log errors / min</div>\s*<div class="pb-tile__value">([^<]*)</div>`)
	value := func(e *logsEnv) string {
		m := tile.FindStringSubmatch(apiGet(e.h, "/stacks/shop", "").Body.String())
		if m == nil {
			t.Fatal("no Log errors tile")
		}
		return m[1]
	}
	e := newLogsEnv(t, true, nil)
	e.loki.rate = 7
	if got := value(e); got != "7" {
		t.Errorf("tile = %q, want 7", got)
	}
	d := newLogsEnv(t, true, nil)
	d.loki.matErr = errors.New("loki: down")
	if got := value(d); got != "—" {
		t.Errorf("down tile = %q", got)
	}
	if got := value(newLogsEnv(t, false, nil)); got != "—" {
		t.Errorf("unconfigured tile = %q", got)
	}
	// Only the unconfigured tile says why it has no value.
	note := regexp.MustCompile(`(?s)Log errors / min</div>\s*<div class="pb-tile__value">[^<]*</div>\s*<div class="pb-tile__delta">([^<]*)</div>`)
	if m := note.FindStringSubmatch(apiGet(newLogsEnv(t, false, nil).h, "/stacks/shop", "").Body.String()); m == nil || html.UnescapeString(m[1]) != "Logs aren't configured." {
		t.Errorf("unconfigured tile note %q", m)
	}
	if note.MatchString(apiGet(d.h, "/stacks/shop", "").Body.String()) {
		t.Errorf("a Loki outage reads as not configured")
	}
}

// Without Loki the Logs tab says logs aren't configured, not that they are
// unavailable, and loads no island.
func TestLogsNotConfigured(t *testing.T) {
	body := html.UnescapeString(apiGet(newLogsEnv(t, false, nil).h, "/stacks/shop", "").Body.String())
	panel := regexp.MustCompile(`(?s)id="panel-logs".*?id="panel-`).FindString(body)
	if panel == "" || !strings.Contains(body, `id="tab-logs"`) {
		t.Fatal("no Logs tab")
	}
	if !strings.Contains(panel, "Logs aren't configured.") {
		t.Errorf("Logs tab lacks the not-configured state")
	}
	for _, bad := range []string{"js/logs.js", "data-logx", "Logs unavailable", "data-logs-live"} {
		if strings.Contains(panel, bad) {
			t.Errorf("Logs tab has %q", bad)
		}
	}
	// Configured, it has no such state.
	if body := html.UnescapeString(apiGet(newLogsEnv(t, true, nil).h, "/stacks/shop", "").Body.String()); strings.Contains(body, "Logs aren't configured.") {
		t.Errorf("configured page says logs aren't configured")
	}
}
