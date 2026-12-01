package history_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/sources/docker"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// holdWrites takes the single write connection, so every Apply and Prune
// waits, until the returned func is called.
func holdWrites(t *testing.T, d *db.DB) func() {
	t.Helper()
	tx, err := d.W.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var once atomic.Bool
	release := func() {
		if once.CompareAndSwap(false, true) {
			_ = tx.Rollback()
		}
	}
	t.Cleanup(release)
	return release
}

// waiting reports whether n callers have queued for the write connection.
func waiting(d *db.DB, n int64) func() bool {
	return func() bool { return d.W.Stats().WaitCount >= n }
}

func runRunner(t *testing.T, r *history.Runner) (cancel func(), done <-chan struct{}) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	ch := make(chan struct{})
	go func() { defer close(ch); r.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Error("runner did not stop")
		}
	})
	return stop, ch
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRunnerLatestWins(t *testing.T) {
	s, d, _ := newStore(t)
	apply(t, s, snap(stk("a")))
	r := history.NewRunner(s, discard())
	release := holdWrites(t, d)
	runRunner(t, r)
	waitFor(t, "the runner to wait on the database", waiting(d, 1))

	r.Offer(snap(stk("a"), stk("b")))
	r.Offer(snap(stk("c")))
	r.Offer(snap(stk("a"), stk("d")))
	release()

	waitFor(t, "the newest snapshot applied", func() bool { _, ok := fingerprints(t, d)["d"]; return ok })
	time.Sleep(50 * time.Millisecond) // nothing else is pending
	if got := summary(all(t, s, history.ListQuery{})); got != "d/stack_appeared//" {
		t.Fatalf("changes %s", got)
	}
	if fps := fingerprints(t, d); len(fps) != 2 {
		t.Fatalf("fingerprints %v", fps)
	}
}

// Review concern 2: the Runner keeps only the newest pending build. The
// build that saw the oom event (State.OOMKilled still set) is dropped for
// the next one, where the flag is already clear; the kill is still recorded
// from the oom event's time.
func TestRunnerCoalescedOOM(t *testing.T) {
	s, d, _ := newStore(t)
	web := ctr("web", "c1", 0)
	apply(t, s, snap(stk("shop", web)))
	r := history.NewRunner(s, discard())
	release := holdWrites(t, d)
	runRunner(t, r)
	waitFor(t, "the runner to wait on the database", waiting(d, 1))

	at := time.Unix(1_700_000_100, 0)
	seen := oomed(web, at)
	seen.OOMKilled, seen.State = true, "restarting"
	r.Offer(snap(stk("shop", seen)))
	r.Offer(snap(stk("shop", oomed(web, at))))
	release()

	waitFor(t, "the newest build applied", func() bool { return len(all(t, s, history.ListQuery{})) > 0 })
	time.Sleep(50 * time.Millisecond) // nothing else is pending
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/oom_killed/web/,shop/restarted/web/1 restarts" && got != "shop/restarted/web/1 restarts,shop/oom_killed/web/" {
		t.Fatalf("changes %s", got)
	}
}

func TestRunnerStops(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		s, _, _ := newStore(t)
		cancel, done := runRunner(t, history.NewRunner(s, discard()))
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runner did not stop")
		}
	})
	t.Run("waiting on the database", func(t *testing.T) {
		s, d, _ := newStore(t)
		logs := &syncBuf{}
		holdWrites(t, d)
		cancel, done := runRunner(t, history.NewRunner(s, slog.New(slog.NewTextHandler(logs, nil))))
		waitFor(t, "the runner to wait on the database", waiting(d, 1))
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("runner did not stop")
		}
		if logs.String() != "" {
			t.Fatalf("shutdown logged: %s", logs.String())
		}
	})
}

// A failed Apply is logged with a fixed message and the loop carries on.
func TestRunnerApplyErrorLogged(t *testing.T) {
	s, d, _ := newStore(t)
	apply(t, s, snap(stk("a")))
	if _, err := d.W.Exec(`DROP TABLE changes`); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuf{}
	r := history.NewRunner(s, slog.New(slog.NewTextHandler(logs, nil)))
	runRunner(t, r)
	r.Offer(snap(stk("a"), stk("b")))
	waitFor(t, "one failure logged", func() bool { return strings.Count(logs.String(), "history: apply failed") == 1 })
	r.Offer(snap(stk("a"), stk("c")))
	waitFor(t, "a second failure logged", func() bool { return strings.Count(logs.String(), "history: apply failed") == 2 })
}

// stubDocker is a Docker source with no containers and a quiet event stream.
type stubDocker struct{}

func (stubDocker) Containers(context.Context) ([]docker.ContainerSummary, error) { return nil, nil }
func (stubDocker) Inspect(context.Context, string) (docker.Container, error) {
	return docker.Container{}, docker.ErrNotFound
}
func (stubDocker) Networks(context.Context) ([]docker.Network, error) { return nil, nil }
func (stubDocker) Subscribe(ctx context.Context, _ time.Time, _ func(docker.Event), _ func(bool)) {
	<-ctx.Done()
}

// While the runner is parked waiting for the database (in its startup
// prune; an Apply would wait the same way), the inventory keeps building:
// OnBuild only offers the snapshot and returns.
func TestOnBuildNonBlocking(t *testing.T) {
	s, d, _ := newStore(t)
	r := history.NewRunner(s, discard())
	release := holdWrites(t, d)
	runRunner(t, r)
	var builds atomic.Int64
	inv := inventory.New(inventory.Deps{
		Docker: stubDocker{}, Log: discard(), Resync: 10 * time.Millisecond,
		OnBuild: func(sn inventory.Snapshot) { builds.Add(1); r.Offer(sn) },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); inv.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitFor(t, "the runner to wait on the database", waiting(d, 1))
	waitFor(t, "builds to keep coming while the runner is blocked", func() bool { return builds.Load() >= 10 })
	if sn := inv.Snapshot(); sn.BuiltAt.IsZero() {
		t.Fatal("no build published")
	}
	release()
}
