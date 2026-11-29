package caddyfile

import (
	"bytes"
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
	log      *slog.Logger

	reloadMu sync.Mutex // serializes Reload end to end

	mu     sync.RWMutex
	routes []Route
	stats  Stats
	fp     string
	loaded bool   // a load has succeeded: routes and stats are a good copy
	reason string // why the source is failing; "" when it works
	failed string // the last load's error, "" if it worked; for logging changes
}

var (
	errTruncated = errors.New("file truncated by an unclosed block")
	errNoRoutes  = errors.New("no routes found")
)

// NewPoller returns a Poller for path that logs to log (nil: slog.Default()).
// Call Reload or Run to populate it.
func NewPoller(path string, lanSuffixes []string, log *slog.Logger) *Poller {
	if log == nil {
		log = slog.Default()
	}
	return &Poller{path: path, suffixes: lanSuffixes, interval: PollInterval, log: log}
}

// Reload reads the file now. A failed read, a truncated parse (an unclosed
// heredoc or handle), or a parse with no routes when the last good copy had
// some all keep that copy and return an error. The fingerprint is stored only
// on success, so Run retries a failure on its next tick.
//
// The source is failing (Snapshot's reason) after any of these, except a
// truncated parse over a good copy: that copy is still served, and the stats
// say Truncated. A change in the load's outcome is logged; repeats are not.
func (p *Poller) Reload() error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	fp := p.fingerprint()
	routes, stats, err := p.read()
	if err == nil && stats.Truncated {
		err = errTruncated
	}
	p.mu.Lock()
	if err == nil && len(routes) == 0 && len(p.routes) > 0 {
		err = errNoRoutes
	}
	prev := p.failed
	switch {
	case err == nil:
		p.fp = fp
		p.routes, p.stats, p.loaded = routes, stats, true
		p.reason, p.failed = "", ""
	case errors.Is(err, errTruncated) && p.loaded:
		p.stats.Truncated = true
		p.reason, p.failed = "", err.Error()
	default:
		p.reason, p.failed = err.Error(), err.Error()
	}
	cur := p.failed
	p.mu.Unlock()
	switch {
	case cur != "" && cur != prev:
		p.log.Warn("caddyfile source unavailable", "reason", cur) // fixed strings only
	case cur == "" && prev != "":
		p.log.Info("caddyfile source recovered")
	}
	if err == nil && (stats.Skipped > 0 || stats.Unverified > 0) {
		p.log.Warn("caddyfile routes skipped or unverified", "skipped", stats.Skipped, "unverified", stats.Unverified)
	}
	return err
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
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, Stats{}, errors.New("cannot read file")
	}
	if len(data) > MaxFileBytes {
		return nil, Stats{}, errors.New("file exceeds 4 MiB")
	}
	routes, stats := Parse(bytes.NewReader(data), p.suffixes)
	return routes, stats, nil
}

// Snapshot returns a deep copy of the current routes and stats, and the fixed
// reason the source is failing ("" when it works).
func (p *Poller) Snapshot() ([]Route, Stats, string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]Route(nil), p.routes...), p.stats, p.reason
}

// Run loads once, then polls until ctx is cancelled. Reload logs failures.
func (p *Poller) Run(ctx context.Context) {
	_ = p.Reload()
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
			_ = p.Reload()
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
