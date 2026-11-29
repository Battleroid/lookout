package web

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderFailureIsLogged(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	rd, err := NewRenderer(a, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rd.Page(rec, httptest.NewRequest("GET", "/", nil), 200, "nope/missing", View{})
	if rec.Code != 500 {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	out := buf.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "nope/missing") {
		t.Errorf("log lacks the page: %q", out)
	}
}
