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

// Poller keeps the latest loaded manifests, reloading when the directory's
// entries change (name, size or mtime).
type Poller struct {
	dir      string
	interval time.Duration

	mu    sync.RWMutex
	ms    map[string]Manifest
	probs []Problem
	fp    string
}

// NewPoller returns a Poller for dir. Call Reload or Run to populate it.
func NewPoller(dir string) *Poller {
	return &Poller{dir: dir, interval: PollInterval, ms: map[string]Manifest{}}
}

// Reload loads the directory now. On error the last good snapshot is kept and
// the failed state is fingerprinted, so Run does not retry until it changes.
func (p *Poller) Reload() error {
	fp := fingerprint(p.dir)
	ms, probs, err := Load(p.dir)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fp = fp
	if err != nil {
		return err
	}
	p.ms, p.probs = ms, probs
	return nil
}

// Snapshot returns a deep copy of the current manifests and problems.
func (p *Poller) Snapshot() (map[string]Manifest, []Problem) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ms := make(map[string]Manifest, len(p.ms))
	for k, m := range p.ms {
		ms[k] = m.clone()
	}
	return ms, append([]Problem(nil), p.probs...)
}

// Run loads once, then polls until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	if err := p.Reload(); err != nil {
		slog.Warn("manifest source unavailable", "reason", "cannot read manifest dir")
	}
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
			if err := p.Reload(); err != nil {
				slog.Warn("manifest source unavailable", "reason", "cannot read manifest dir")
			}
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
