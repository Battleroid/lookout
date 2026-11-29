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
