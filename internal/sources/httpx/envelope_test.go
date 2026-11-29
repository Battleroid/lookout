package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGetEnvelope(t *testing.T) {
	for _, tc := range []struct {
		body, want string // want "" = success
	}{
		{`{"status":"success","warnings":["w1"],"data":["a"]}`, ""},
		{`{"status":"error","errorType":"bad_data","error":"hunter2"}`, "src: query failed: bad_data"},
		{`{"status":"error","errorType":"x\" hunter2","error":"e"}`, "src: query failed: unknown"},
		{`{"status":"error"}`, "src: query failed: unknown"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
		d, warn, err := GetEnvelope[[]string](context.Background(), New(time.Second, 1024), "src", srv.URL)
		srv.Close()
		if tc.want == "" {
			if err != nil || len(d) != 1 || len(warn) != 1 || warn[0] != "w1" {
				t.Fatalf("%v %v %v", d, warn, err)
			}
		} else if err == nil || err.Error() != tc.want {
			t.Fatalf("want %q got %v", tc.want, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400); _, _ = w.Write([]byte("hunter2")) }))
	defer srv.Close()
	_, _, err := GetEnvelope[any](context.Background(), New(time.Second, 1024), "src", srv.URL)
	if err == nil || !strings.HasPrefix(err.Error(), "src: ") || strings.Contains(err.Error(), "hunter2") {
		t.Fatal(err)
	}
}
