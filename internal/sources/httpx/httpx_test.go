package httpx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGetJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"a":1}`))
	}))
	defer srv.Close()
	var v struct{ A int }
	if err := New(time.Second, 1024).GetJSON(context.Background(), srv.URL, &v); err != nil || v.A != 1 {
		t.Fatalf("%v %+v", err, v)
	}
}

func TestGetJSONRefusesRedirect(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()
	var v any
	err := New(time.Second, 1024).GetJSON(context.Background(), srv.URL, &v)
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("want ErrStatus, got %v", err)
	}
	if hit {
		t.Fatal("redirect was followed")
	}
}

func TestGetJSONCapsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"a":"` + strings.Repeat("x", 4096) + `"}`))
	}))
	defer srv.Close()
	var v any
	err := New(time.Second, 100).GetJSON(context.Background(), srv.URL, &v)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestGetJSONErrorHasNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("secret-body"))
	}))
	defer srv.Close()
	var v any
	err := New(time.Second, 1024).GetJSON(context.Background(), srv.URL, &v)
	if !errors.Is(err, ErrStatus) || strings.Contains(err.Error(), "secret-body") {
		t.Fatalf("got %v", err)
	}
	// A 200 with a malformed body must not leak it either.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"k":secret-body}`))
	}))
	defer bad.Close()
	err = New(time.Second, 1024).GetJSON(context.Background(), bad.URL, &v)
	if err == nil || strings.Contains(err.Error(), "secret-body") {
		t.Fatalf("got %v", err)
	}
}

func TestGetJSONErrorHasNoURL(t *testing.T) {
	var v any
	err := New(time.Second, 1024).GetJSON(context.Background(), "http://u:hunter2@127.0.0.1:1/x?token=hunter2", &v)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v", err)
	}
}

func TestGetJSONCapsChunkedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		_, _ = w.Write([]byte(`{"a":"`))
		f.Flush() // forces chunked encoding: no Content-Length
		for i := 0; i < 50; i++ {
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
			f.Flush()
		}
		_, _ = w.Write([]byte(`"}`))
	}))
	defer srv.Close()
	var v any
	err := New(time.Second, 1000).GetJSON(context.Background(), srv.URL, &v)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestGetJSONCancelled(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	var v any
	err := New(5*time.Second, 1024).GetJSON(ctx, srv.URL, &v)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestGetJSONStatusCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	var v any
	err := New(time.Second, 1024).GetJSON(context.Background(), srv.URL, &v)
	if !errors.Is(err, ErrStatus) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("got %v", err)
	}
}

func TestIgnoresProxyEnv(t *testing.T) {
	hit := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer srv.Close()
	// httptest binds 127.0.0.1, which the default proxy func bypasses, so
	// check the transport itself.
	c := New(time.Second, 1024)
	if tr := c.hc.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("transport has a proxy func")
	}
	var v any
	if err := c.GetJSON(context.Background(), srv.URL, &v); err != nil || hit {
		t.Fatalf("err=%v proxyHit=%v", err, hit)
	}
}

func TestTransportErrorsAreFixedSentinels(t *testing.T) {
	var v any
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	err := New(50*time.Millisecond, 1024).GetJSON(context.Background(), slow.URL, &v)
	if !errors.Is(err, ErrTimeout) || err.Error() != ErrTimeout.Error() {
		t.Fatalf("timeout: %v", err)
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.Listener.Addr().String()
	closed.Close()
	err = New(time.Second, 1024).GetJSON(context.Background(), "http://"+addr+"/x", &v)
	if !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), addr) {
		t.Fatalf("refused: %v", err)
	}

	hangup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}))
	defer hangup.Close()
	err = New(time.Second, 1024).GetJSON(context.Background(), hangup.URL, &v)
	if !errors.Is(err, ErrRequest) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("hangup: %v", err)
	}
}
