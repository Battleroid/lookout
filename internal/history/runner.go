package history

import (
	"context"
	"log/slog"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
)

// PruneEvery is how often Run prunes old changes.
const PruneEvery = 24 * time.Hour

// Runner applies inventory builds to a Store off the refresh goroutine. It
// holds at most one pending snapshot: a newer one replaces it.
type Runner struct {
	s   *Store
	log *slog.Logger
	ch  chan inventory.Snapshot
}

// NewRunner returns a Runner for s. It logs to log (nil: slog.Default()),
// and so does s from then on.
func NewRunner(s *Store, log *slog.Logger) *Runner {
	if log == nil {
		log = slog.Default()
	}
	s.log = log
	return &Runner{s: s, log: log, ch: make(chan inventory.Snapshot, 1)}
}

// Offer queues snap for Run, replacing any snapshot still pending. It never
// blocks, so it is safe as inventory.Deps.OnBuild.
func (r *Runner) Offer(snap inventory.Snapshot) {
	for {
		select {
		case r.ch <- snap:
			return
		default:
		}
		select {
		case <-r.ch:
		default:
		}
	}
}

// Run prunes, then applies offered snapshots and prunes every PruneEvery,
// until ctx is cancelled. Errors are logged and never stop it.
func (r *Runner) Run(ctx context.Context) {
	r.prune(ctx)
	t := time.NewTicker(PruneEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case snap := <-r.ch:
			if _, err := r.s.Apply(ctx, snap); err != nil && ctx.Err() == nil {
				r.log.Error("history: apply failed", "err", err)
			}
		case <-t.C:
			r.prune(ctx)
		}
	}
}

func (r *Runner) prune(ctx context.Context) {
	n, err := r.s.Prune(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		r.log.Error("history: prune failed", "err", err)
	case n > 0:
		r.log.Info("history: pruned old changes", "rows", n)
	}
}
