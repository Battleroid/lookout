package manifest

import (
	"context"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PollInterval is how often the directory's entry mtimes are checked.
const PollInterval = 30 * time.Second

// ReasonUnreadable is the fixed reason a load failed: the directory itself
// cannot be read. Invalid files are Problems, not a failed load.
const ReasonUnreadable = "cannot read manifest dir"

// Poller keeps the latest loaded manifests, reloading when the directory's
// entries change (name, size or mtime).
type Poller struct {
	dir      string
	interval time.Duration
	log      *slog.Logger

	mu     sync.RWMutex
	ms     map[string]Manifest
	probs  []Problem
	fp     string
	reason string // why the last load failed; "" when it worked
}

// NewPoller returns a Poller for dir that logs to log (nil: slog.Default()).
// Call Reload or Run to populate it.
func NewPoller(dir string, log *slog.Logger) *Poller {
	if log == nil {
		log = slog.Default()
	}
	return &Poller{dir: dir, interval: PollInterval, log: log, ms: map[string]Manifest{}}
}

// Reload loads the directory now. On error the last good snapshot is kept and
// the failed state is fingerprinted, so Run does not retry until it changes.
// A change between failing and working is logged; repeats are not.
func (p *Poller) Reload() error {
	fp := fingerprint(p.dir)
	ms, probs, err := Load(p.dir)
	reason := ""
	if err != nil {
		reason = ReasonUnreadable
	}
	p.mu.Lock()
	prev := p.reason
	p.fp, p.reason = fp, reason
	if err == nil {
		p.ms, p.probs = ms, probs
	}
	p.mu.Unlock()
	switch {
	case reason != "" && reason != prev:
		p.log.Warn("manifest source unavailable", "reason", reason)
	case reason == "" && prev != "":
		p.log.Info("manifest source recovered")
	}
	return err
}

// Snapshot returns a deep copy of the current manifests and problems, and the
// fixed reason the last load failed ("" when it worked).
func (p *Poller) Snapshot() (map[string]Manifest, []Problem, string) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ms := make(map[string]Manifest, len(p.ms))
	for k, m := range p.ms {
		ms[k] = m.clone()
	}
	return ms, append([]Problem(nil), p.probs...), p.reason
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
			fp := fingerprint(p.dir) // directory I/O outside the lock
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

func fingerprint(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "!"
	}
	var parts []string
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		parts = append(parts, e.Name()+"|"+strconv.FormatInt(fi.Size(), 10)+"|"+strconv.FormatInt(fi.ModTime().UnixNano(), 10))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}
