package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHealthURL(t *testing.T) {
	for in, want := range map[string]string{
		":8081":        "http://127.0.0.1:8081/healthz",
		"0.0.0.0:9000": "http://127.0.0.1:9000/healthz",
		"[::]:9000":    "http://127.0.0.1:9000/healthz",
		"127.0.0.1:7":  "http://127.0.0.1:7/healthz",
	} {
		got, err := healthURL(in)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := healthURL("nonsense"); err == nil {
		t.Error("healthURL(nonsense) = nil error")
	}
}

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func get(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestServeAndShutdown(t *testing.T) {
	env := envMap(map[string]string{
		"LOOKOUT_LISTEN": "127.0.0.1:0", "LOOKOUT_INTERNAL_LISTEN": "127.0.0.1:0",
		"LOOKOUT_BASE_URL": "http://127.0.0.1:8080", "LOOKOUT_DATA_DIR": t.TempDir(),
		"LOOKOUT_SECRET_KEY": "0123456789abcdef0123456789abcdef",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	addrs := make(chan [2]net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, env, &stderr, func(a, i net.Addr) { addrs <- [2]net.Addr{a, i} })
	}()

	var a [2]net.Addr
	select {
	case a = <-addrs:
	case err := <-done:
		t.Fatalf("serve returned early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("serve not ready")
	}
	if c := get(t, "http://"+a[0].String()+"/login"); c != 200 {
		t.Errorf("app /login = %d", c)
	}
	if c := get(t, "http://"+a[1].String()+"/healthz"); c != 200 {
		t.Errorf("internal /healthz = %d", c)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after cancel")
	}
	if !strings.Contains(stderr.String(), `"lookout starting"`) {
		t.Errorf("missing start log: %q", stderr.String())
	}
}

func TestHealthcheckDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	start := time.Now()
	if err := healthcheck(envMap(map[string]string{"LOOKOUT_INTERNAL_LISTEN": addr})); err == nil {
		t.Fatal("healthcheck succeeded against closed port")
	}
	if time.Since(start) > 3*time.Second {
		t.Error("healthcheck took longer than 3s")
	}
}

func TestHealthcheckUp(t *testing.T) {
	srv := newHealthServer(t)
	if err := healthcheck(envMap(map[string]string{"LOOKOUT_INTERNAL_LISTEN": srv})); err != nil {
		t.Fatalf("healthcheck: %v", err)
	}
}

func TestServeBadConfig(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"serve"}, strings.NewReader(""), &out, &errb, func(string) string { return "" })
	if code != 1 || !strings.Contains(errb.String(), "LOOKOUT_BASE_URL") {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
}

func newHealthServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") }), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func TestHealthcheckTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }() // held open, never answered
		}
	}()
	start := time.Now()
	err = healthcheck(envMap(map[string]string{"LOOKOUT_INTERNAL_LISTEN": ln.Addr().String()}))
	if d := time.Since(start); err == nil || d < 2500*time.Millisecond || d > 5*time.Second {
		t.Fatalf("err=%v after %v; want error in about 3s", err, d)
	}
}

func TestServeShutdownDeadline(t *testing.T) {
	old := shutdownTimeout
	shutdownTimeout = 200 * time.Millisecond
	t.Cleanup(func() { shutdownTimeout = old })

	env := envMap(map[string]string{
		"LOOKOUT_LISTEN": "127.0.0.1:0", "LOOKOUT_INTERNAL_LISTEN": "127.0.0.1:0",
		"LOOKOUT_BASE_URL": "http://127.0.0.1:8080", "LOOKOUT_DATA_DIR": t.TempDir(),
		"LOOKOUT_SECRET_KEY": "0123456789abcdef0123456789abcdef",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	addrs := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, env, &stderr, func(a, _ net.Addr) { addrs <- a }) }()
	addr := <-addrs

	// An unfinished request header keeps the connection active, so graceful
	// shutdown cannot complete.
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after shutdown deadline")
	}
	if !strings.Contains(stderr.String(), "shutdown deadline exceeded, closing") {
		t.Errorf("missing warning log: %q", stderr.String())
	}
}

func TestNewServerLimits(t *testing.T) {
	s := newServer(http.NotFoundHandler())
	if s.ReadHeaderTimeout != 10*time.Second || s.ReadTimeout != 30*time.Second ||
		s.WriteTimeout != 60*time.Second || s.IdleTimeout != 120*time.Second || s.MaxHeaderBytes != 64<<10 {
		t.Fatalf("limits: header %v read %v write %v idle %v maxhdr %d",
			s.ReadHeaderTimeout, s.ReadTimeout, s.WriteTimeout, s.IdleTimeout, s.MaxHeaderBytes)
	}
}

func TestHealthcheckRefusesRedirect(t *testing.T) {
	var hit atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/healthz", http.StatusFound)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := healthcheck(envMap(map[string]string{"LOOKOUT_INTERNAL_LISTEN": addr})); err == nil {
		t.Fatal("healthcheck followed a redirect and reported healthy")
	}
	if hit.Load() {
		t.Fatal("the redirect target was contacted")
	}
}
