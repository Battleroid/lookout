package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func evLine(typ, action, id string, ts int64, attrs string) string {
	return fmt.Sprintf(`{"Type":%q,"Action":%q,"Actor":{"ID":%q,"Attributes":{%s}},"time":%d}`+"\n", typ, action, id, attrs, ts)
}

func fastClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New("tcp://"+strings.TrimPrefix(srv.URL, "http://"), nil)
	if err != nil {
		t.Fatal(err)
	}
	c.ev = streamCfg{idle: 5 * time.Second, backoffMin: 5 * time.Millisecond, backoffMax: 20 * time.Millisecond, healthy: time.Hour}
	return c
}

func TestEventsDecode(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Query().Get("filters"), `"container"`) || !strings.Contains(r.URL.Query().Get("filters"), `"network"`) {
			http.Error(w, "filters", 400)
			return
		}
		fmt.Fprint(w, evLine("container", "start", id64, 1700000000, `"com.docker.compose.project":"shop","x.token":"hunter2","name":"api"`))
		fmt.Fprint(w, evLine("network", "connect", net64, 1700000001, ``))
		fmt.Fprint(w, evLine("container", "exec_start: sh -c 'echo hunter2'", id64, 1700000002, ``))
		fmt.Fprint(w, evLine("volume", "create", id64, 1700000003, ``))    // wrong type
		fmt.Fprint(w, evLine("container", "die", "short", 1700000004, ``)) // bad id
	}))
	evs, errs := c.Events(context.Background(), time.Time{})
	var got []Event
	for e := range evs {
		got = append(got, e)
	}
	if len(got) != 3 {
		t.Fatalf("got %d events: %+v", len(got), got)
	}
	if got[0].Project != "shop" || got[0].ID != id64 || got[0].Action != "start" || got[0].Time.Unix() != 1700000000 {
		t.Errorf("event 0: %+v", got[0])
	}
	if got[0].Attributes["x.token"] != Hidden || got[0].Attributes["com.docker.compose.project"] != "shop" {
		t.Errorf("attributes not filtered: %v", got[0].Attributes)
	}
	if got[1].Type != "network" || got[2].Action != "exec_start" {
		t.Errorf("events: %+v", got[1:])
	}
	if err := <-errs; !errors.Is(err, ErrStreamEnded) {
		t.Errorf("err = %v", err)
	}
}

func TestEventsReconnect(t *testing.T) {
	var conns atomic.Int32
	var mu sync.Mutex
	var sinces []string
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := conns.Add(1)
		mu.Lock()
		sinces = append(sinces, r.URL.Query().Get("since"))
		mu.Unlock()
		if n == 1 {
			fmt.Fprint(w, evLine("container", "start", id64, 1700000000, ``))
			return // drop after one event
		}
		fmt.Fprint(w, evLine("container", "die", id64, 1700000005, ``))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu2 sync.Mutex
	var status []bool
	var actions []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Subscribe(ctx, time.Time{}, func(e Event) {
			mu2.Lock()
			actions = append(actions, e.Action)
			n := len(actions)
			mu2.Unlock()
			if n == 2 {
				cancel()
			}
		}, func(v bool) { mu2.Lock(); status = append(status, v); mu2.Unlock() })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("subscribe did not finish")
	}
	mu2.Lock()
	defer mu2.Unlock()
	if fmt.Sprint(status) != "[true false true]" {
		t.Errorf("status = %v", status)
	}
	if fmt.Sprint(actions) != "[start die]" {
		t.Errorf("actions = %v", actions)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sinces) < 2 || sinces[0] != "" || !strings.HasPrefix(sinces[1], "1700000000") {
		t.Errorf("since params = %v", sinces)
	}
}

func TestEventsStopOnCancel(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	before := runtime.NumGoroutine() // after the server's own goroutines exist
	ctx, cancel := context.WithCancel(context.Background())
	evs, errs := c.Events(ctx, time.Time{})
	done := make(chan struct{})
	go func() {
		c.Subscribe(ctx, time.Time{}, func(Event) {}, func(bool) {})
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	for range evs {
	}
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	c.hc.CloseIdleConnections()
	c.stream.CloseIdleConnections()
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		buf := make([]byte, 1<<16)
		t.Fatalf("goroutine leak: %d before, %d after\n%s", before, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestEventsOversizeLineReconnects(t *testing.T) {
	var conns atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conns.Add(1) == 1 {
			fmt.Fprint(w, evLine("container", "start", id64, 1700000000, ``))
			fmt.Fprint(w, `{"x":"`+strings.Repeat("a", maxEventLine)+`"}`+"\n")
			fmt.Fprint(w, evLine("container", "never", id64, 1700000001, ``))
			return
		}
		fmt.Fprint(w, evLine("container", "die", id64, 1700000005, ``))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var actions []string
	c.Subscribe(ctx, time.Time{}, func(e Event) {
		actions = append(actions, e.Action)
		if e.Action == "die" {
			cancel()
		}
	}, func(bool) {})
	if fmt.Sprint(actions) != "[start die]" {
		t.Errorf("actions = %v (oversize line must drop the stream, not be skipped)", actions)
	}
	if conns.Load() < 2 {
		t.Error("no reconnect")
	}
	if strings.Contains(buf.String(), "aaaa") {
		t.Error("log carries event bytes")
	}
}

func TestEventsMalformedLineSkippedWithoutLogging(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "{not json hunter2\n")
		fmt.Fprint(w, evLine("container", "start", id64, 1700000000, ``))
	}))
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	evs, _ := c.Events(context.Background(), time.Time{})
	n := 0
	for range evs {
		n++
	}
	if n != 1 {
		t.Errorf("events = %d, want 1", n)
	}
	if strings.Contains(buf.String(), "hunter2") || strings.Contains(buf.String(), "not json") {
		t.Errorf("log leaked line content: %s", buf.String())
	}
}

func TestEventsIdleTimeoutIsErrTimeout(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	c.ev.idle = 50 * time.Millisecond
	_, errs := c.Events(context.Background(), time.Time{})
	if err := <-errs; !errors.Is(err, ErrTimeout) {
		t.Errorf("err = %v", err)
	}
}

func TestQuietStreamRefreshesSilently(t *testing.T) {
	var conns atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conns.Add(1)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	c.ev.idle = 40 * time.Millisecond
	var waits atomic.Int32
	c.ev.sleep = func(context.Context, time.Duration) { waits.Add(1) }
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	var status []bool
	c.Subscribe(ctx, time.Time{}, func(Event) {}, func(v bool) { status = append(status, v) })
	if fmt.Sprint(status) != "[true]" {
		t.Errorf("status = %v, want only [true]", status)
	}
	if conns.Load() < 3 {
		t.Errorf("conns = %d, want idle refreshes", conns.Load())
	}
	if waits.Load() != 0 {
		t.Errorf("backoff waits = %d, want none", waits.Load())
	}
	if strings.Contains(buf.String(), "WARN") {
		t.Errorf("warned on idle refresh: %s", buf.String())
	}
}

func TestSlowConsumerIsNotIdle(t *testing.T) {
	var conns atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conns.Add(1)
		fmt.Fprint(w, evLine("container", "start", id64, 1700000000, ``))
		w.(http.Flusher).Flush()
		time.Sleep(80 * time.Millisecond)
		fmt.Fprint(w, evLine("container", "die", id64, 1700000001, ``))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	c.ev.idle = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got []string
	c.Subscribe(ctx, time.Time{}, func(e Event) {
		got = append(got, e.Action)
		if e.Action == "start" {
			time.Sleep(120 * time.Millisecond)
		} else {
			cancel()
		}
	}, func(bool) {})
	if fmt.Sprint(got) != "[start die]" || conns.Load() != 1 {
		t.Errorf("got %v on %d connections", got, conns.Load())
	}
}

func TestSinceParamIsExact(t *testing.T) {
	for _, tc := range []struct {
		t    time.Time
		want string
	}{
		{time.Unix(1700000000, 600000), "1700000000.000600000"},
		{time.Unix(1700000000, 999999999), "1700000000.999999999"},
		{time.Unix(1700000000, 0), "1700000000.000000000"},
	} {
		if got := sinceParam(tc.t); got != tc.want {
			t.Errorf("sinceParam = %s, want %s", got, tc.want)
		}
	}
}

func TestBackoffGrowsAndStateChangesLoggedOnce(t *testing.T) {
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200) // answers, then closes at once
	}))
	c.ev.backoffMin, c.ev.backoffMax = 10*time.Millisecond, 80*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	c.ev.sleep = func(_ context.Context, d time.Duration) {
		waits = append(waits, d)
		if len(waits) == 6 {
			cancel()
		}
	}
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var status []bool
	c.Subscribe(ctx, time.Time{}, func(Event) {}, func(v bool) { status = append(status, v) })
	if len(waits) != 6 || waits[3] < 40*time.Millisecond || waits[5] > 80*time.Millisecond || waits[5] < 40*time.Millisecond {
		t.Errorf("waits = %v", waits)
	}
	for i := 1; i < len(status); i++ {
		if status[i] == status[i-1] {
			t.Fatalf("duplicate status report: %v", status)
		}
	}
	downs := 0
	for _, v := range status {
		if !v {
			downs++
		}
	}
	if w := strings.Count(buf.String(), "level=WARN"); w != downs {
		t.Errorf("warns = %d, down transitions = %d", w, downs)
	}
}

func TestHealthyStreamResetsBackoff(t *testing.T) {
	var conns atomic.Int32
	c := fastClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch conns.Add(1) {
		case 4:
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			time.Sleep(60 * time.Millisecond) // outlives c.ev.healthy
		case 5:
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.WriteHeader(200)
		}
	}))
	c.ev.backoffMin, c.ev.backoffMax, c.ev.healthy = 10*time.Millisecond, 80*time.Millisecond, 30*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Duration
	c.ev.sleep = func(_ context.Context, d time.Duration) {
		waits = append(waits, d)
		if len(waits) == 4 {
			cancel()
		}
	}
	c.Subscribe(ctx, time.Time{}, func(Event) {}, func(bool) {})
	if len(waits) != 4 || waits[2] < 20*time.Millisecond || waits[3] > 10*time.Millisecond {
		t.Errorf("waits = %v, want growth then reset to the minimum", waits)
	}
}

func TestEventsDownAtStartAndStatus(t *testing.T) {
	c, err := New("tcp://127.0.0.1:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	c.ev = streamCfg{idle: time.Second, backoffMin: 5 * time.Millisecond, backoffMax: 10 * time.Millisecond, healthy: time.Hour}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	var status []bool
	c.Subscribe(ctx, time.Time{}, func(Event) {}, func(v bool) { status = append(status, v) })
	if fmt.Sprint(status) != "[false]" {
		t.Errorf("status = %v", status)
	}
}
