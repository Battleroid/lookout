package manifest

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPollerReloadAndDeepCopy(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a","pools":{"fast":"p"}}`)
	p := NewPoller(dir, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	ms, _, _ := p.Snapshot()
	ms["a"].Pools["fast"] = "mutated"
	delete(ms, "a")
	ms2, _, _ := p.Snapshot()
	if ms2["a"].Pools["fast"] != "p" {
		t.Fatal("snapshot is not a deep copy")
	}
}

func TestPollerReloadsOnMtimeChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.json")
	write(t, dir, "a.json", `{"version":1,"stack":"a","description":"one"}`)
	p := NewPoller(dir, nil)
	p.interval = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor(t, func() bool { ms, _, _ := p.Snapshot(); return ms["a"].Description == "one" })

	write(t, dir, "a.json", `{"version":1,"stack":"a","description":"two"}`)
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { ms, _, _ := p.Snapshot(); return ms["a"].Description == "two" })

	write(t, dir, "b.json", `{"version":1,"stack":"zzz"}`)
	waitFor(t, func() bool { _, pr, _ := p.Snapshot(); return len(pr) == 1 })
}

func TestPollerKeepsLastGoodWhenDirVanishes(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a"}`)
	p := NewPoller(dir, nil)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	if err := p.Reload(); err == nil {
		t.Fatal("want error")
	}
	if ms, _, _ := p.Snapshot(); len(ms) != 1 {
		t.Fatal("last good snapshot lost")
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

func TestPollerRecordsFingerprintWhenDirGone(t *testing.T) {
	dir := t.TempDir()
	p := NewPoller(dir, nil)
	_ = os.RemoveAll(dir)
	if err := p.Reload(); err == nil {
		t.Fatal("want error")
	}
	if p.fp != fingerprint(dir) {
		t.Fatal("failed state not fingerprinted; Run would warn every tick")
	}
}
