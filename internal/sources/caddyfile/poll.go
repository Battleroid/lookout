package caddyfile

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// PollInterval is how often the file's mtime and size are checked.
const PollInterval = 30 * time.Second

// MaxFileBytes caps the Caddyfile that will be read.
const MaxFileBytes = 4 << 20

// Poller keeps the latest parsed routes, reloading when the file's mtime or
// size changes.
type Poller struct {
	path     string
	suffixes []string
	interval time.Duration

	mu     sync.RWMutex
	routes []Route
	stats  Stats
	fp     string
}

// NewPoller returns a Poller for path. Call Reload or Run to populate it.
func NewPoller(path string, lanSuffixes []string) *Poller {
	return &Poller{path: path, suffixes: lanSuffixes, interval: PollInterval}
}

// Reload reads the file now. On error the last good snapshot is kept and the
// failed state is fingerprinted, so Run does not retry until it changes.
func (p *Poller) Reload() error {
	fp := p.fingerprint()
	routes, stats, err := p.read()
	if err == nil && (stats.Skipped > 0 || stats.Unverified > 0) {
		slog.Warn("caddyfile routes skipped or unverified", "skipped", stats.Skipped, "unverified", stats.Unverified)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fp = fp
	if err != nil {
		return err
	}
	p.routes, p.stats = routes, stats
	return nil
}

func (p *Poller) read() ([]Route, Stats, error) {
	// NOFOLLOW refuses a symlink; NONBLOCK keeps a FIFO from hanging the open.
	f, err := os.OpenFile(p.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, Stats{}, errors.New("cannot open file")
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, Stats{}, errors.New("cannot stat file")
	}
	if !fi.Mode().IsRegular() {
		return nil, Stats{}, errors.New("not a regular file")
	}
	if fi.Size() > MaxFileBytes {
		return nil, Stats{}, errors.New("file exceeds 4 MiB")
	}
	routes, stats := Parse(io.LimitReader(f, MaxFileBytes), p.suffixes)
	return routes, stats, nil
}

// Snapshot returns a deep copy of the current routes and stats.
func (p *Poller) Snapshot() ([]Route, Stats) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]Route(nil), p.routes...), p.stats
}

// Run loads once, then polls until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	if err := p.Reload(); err != nil {
		slog.Warn("caddyfile source unavailable", "reason", err.Error())
	}
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fp := p.fingerprint() // file I/O outside the lock
			p.mu.RLock()
			same := fp == p.fp
			p.mu.RUnlock()
			if same {
				continue
			}
			if err := p.Reload(); err != nil {
				slog.Warn("caddyfile source unavailable", "reason", err.Error())
			}
		}
	}
}

func (p *Poller) fingerprint() string {
	fi, err := os.Lstat(p.path)
	if err != nil {
		return "!"
	}
	return strconv.FormatInt(fi.Size(), 10) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
}
