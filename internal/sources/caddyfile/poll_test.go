package caddyfile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeCF(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

const oneRoute = "\t# a: h.example.com -> a:1\n\t@m {\n\t\thost h.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n"

func TestPollerReloadAndDeepCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	rs, st, _ := p.Snapshot()
	if len(rs) != 1 || st.Routes != 1 {
		t.Fatalf("%+v %+v", rs, st)
	}
	rs[0].FQDN = "mutated"
	if rs2, _, _ := p.Snapshot(); rs2[0].FQDN != "h.example.com" {
		t.Fatal("snapshot is not a deep copy")
	}
}

func TestPollerReloadsOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	p.interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool { rs, _, _ := p.Snapshot(); return len(rs) == 1 })

	writeCF(t, path, oneRoute+strings.ReplaceAll(oneRoute, "a:1", "b:2"))
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { rs, _, _ := p.Snapshot(); return len(rs) == 2 })
}

func TestPollerKeepsLastGoodOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := p.Reload(); err == nil {
		t.Fatal("want error")
	}
	if rs, _, _ := p.Snapshot(); len(rs) != 1 {
		t.Fatal("last good snapshot lost")
	}
}

func TestPollerRefusesNonRegularAndOversize(t *testing.T) {
	dir := t.TempDir()
	// directory
	if err := NewPoller(dir, nil, nil).Reload(); err == nil {
		t.Fatal("directory accepted")
	}
	// symlink
	real := filepath.Join(dir, "real")
	writeCF(t, real, oneRoute)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := NewPoller(link, nil, nil).Reload(); err == nil {
		t.Fatal("symlink accepted")
	}
	// oversize (sparse)
	big := filepath.Join(dir, "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := NewPoller(big, nil, nil).Reload(); err == nil {
		t.Fatal("oversize accepted")
	}
}

func TestPollerRefusesFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- NewPoller(fifo, nil, nil).Reload() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("fifo accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Reload hung on a fifo")
	}
}

func TestPollerTruncatedKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	writeCF(t, path, oneRoute+"(x) {\n\trespond <<EOT\n\t# b: b.example.com -> b:1\n")
	if err := p.Reload(); err == nil {
		t.Fatal("truncated parse accepted")
	}
	if rs, _, _ := p.Snapshot(); len(rs) != 1 || rs[0].Stack != "a" {
		t.Fatalf("last good lost: %+v", rs)
	}
}

func TestPollerEmptyParseKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	writeCF(t, path, oneRoute)
	p := NewPoller(path, nil, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	writeCF(t, path, "# nothing here\n")
	if err := p.Reload(); err == nil {
		t.Fatal("empty parse accepted over a good copy")
	}
	if rs, _, _ := p.Snapshot(); len(rs) != 1 {
		t.Fatal("last good lost")
	}
}

func TestPollerRetriesAfterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Caddyfile")
	p := NewPoller(path, nil, nil)
	p.interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(50 * time.Millisecond) // file absent: first loads fail
	writeCF(t, path, oneRoute)
	waitFor(t, func() bool { rs, _, _ := p.Snapshot(); return len(rs) == 1 })
}
