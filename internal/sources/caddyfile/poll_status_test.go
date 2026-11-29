package caddyfile

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const truncatedTail = "(x) {\n\trespond <<EOT\n\t# b: b.example.com -> b:1\n"

func bufLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestPollerReasonMissingFile(t *testing.T) {
	p := NewPoller(filepath.Join(t.TempDir(), "Caddyfile"), nil, nil)
	_ = p.Reload()
	if _, _, reason := p.Snapshot(); reason != "cannot open file" {
		t.Fatalf("reason %q", reason)
	}
}

// Truncated with nothing to fall back on is a failed source.
func TestPollerReasonTruncatedNoLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute+truncatedTail)
	p := NewPoller(path, nil, nil)
	_ = p.Reload()
	if rs, _, reason := p.Snapshot(); reason != "file truncated by an unclosed block" || len(rs) != 0 {
		t.Fatalf("reason %q routes %v", reason, rs)
	}
}

// Truncated over a good copy keeps serving it: the source works, and the
// stats say the current file is truncated.
func TestPollerTruncatedWithLastGoodIsFlagged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	writeCF(t, path, oneRoute+truncatedTail)
	_ = p.Reload()
	rs, st, reason := p.Snapshot()
	if reason != "" || !st.Truncated || len(rs) != 1 || st.Routes != 1 {
		t.Fatalf("reason %q stats %+v routes %v", reason, st, rs)
	}
	writeCF(t, path, oneRoute)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, st, _ := p.Snapshot(); st.Truncated {
		t.Fatal("truncated flag kept after a good load")
	}
}

// A failure is logged when the state changes, not on every retry.
func TestPollerLogsTransitionsOnly(t *testing.T) {
	var buf bytes.Buffer
	path := filepath.Join(t.TempDir(), "Caddyfile")
	p := NewPoller(path, nil, bufLogger(&buf))
	for range 3 {
		_ = p.Reload()
	}
	if n := strings.Count(buf.String(), "caddyfile source unavailable"); n != 1 {
		t.Fatalf("%d warnings for one failure:\n%s", n, buf.String())
	}
	writeCF(t, path, oneRoute)
	_ = p.Reload()
	_ = p.Reload()
	if n := strings.Count(buf.String(), "caddyfile source recovered"); n != 1 {
		t.Fatalf("%d recovery lines:\n%s", n, buf.String())
	}
	_ = os.Remove(path)
	_ = p.Reload()
	_ = p.Reload()
	if n := strings.Count(buf.String(), "caddyfile source unavailable"); n != 2 {
		t.Fatalf("second failure not logged once:\n%s", buf.String())
	}
}
