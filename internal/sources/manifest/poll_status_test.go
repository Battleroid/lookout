package manifest

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bufLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// Only an unreadable directory is a failed load; an invalid file is a
// problem on a working source.
func TestPollerReportsReason(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	p := NewPoller(dir, nil)
	_ = p.Reload()
	if _, _, reason := p.Snapshot(); reason != "cannot read manifest dir" {
		t.Fatalf("missing dir: reason %q", reason)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "a.json", `{"version":1,"stack":"a"}`)
	write(t, dir, "b.json", `{"version":1,"stack":"zzz"}`)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	ms, probs, reason := p.Snapshot()
	if reason != "" || len(ms) != 1 || len(probs) != 1 {
		t.Fatalf("reason %q ms %v probs %v", reason, ms, probs)
	}
}

// A failure is logged when the state changes, not on every reload.
func TestPollerLogsTransitionsOnly(t *testing.T) {
	var buf bytes.Buffer
	dir := filepath.Join(t.TempDir(), "m")
	p := NewPoller(dir, bufLogger(&buf))
	for range 3 {
		_ = p.Reload()
	}
	if n := strings.Count(buf.String(), "manifest source unavailable"); n != 1 {
		t.Fatalf("%d warnings for one failure:\n%s", n, buf.String())
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = p.Reload()
	_ = p.Reload()
	if n := strings.Count(buf.String(), "manifest source recovered"); n != 1 {
		t.Fatalf("%d recovery lines:\n%s", n, buf.String())
	}
	_ = os.Remove(dir)
	_ = p.Reload()
	if n := strings.Count(buf.String(), "manifest source unavailable"); n != 2 {
		t.Fatalf("second failure not logged:\n%s", buf.String())
	}
}
