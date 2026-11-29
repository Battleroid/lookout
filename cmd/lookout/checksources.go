package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/Battleroid/lookout/internal/app"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/inventory"
)

// maxCheckTimeout bounds --timeout.
const maxCheckTimeout = 5 * time.Minute

var errSourcesDown = errors.New("one or more sources are down")

// checkSources builds the inventory once and prints one line per source. It
// prints only what the snapshot holds, which is already redacted, never a raw
// error.
func checkSources(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("check-sources", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dump := fs.Bool("dump", false, "print the redacted snapshot as JSON")
	timeout := fs.Duration("timeout", 30*time.Second, "overall time limit")
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() > 0 || *timeout <= 0 {
		return usageError{"check-sources takes only --dump and --timeout"}
	}
	if *timeout > maxCheckTimeout {
		return usageError{"--timeout must be at most 5m"}
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	src, err := app.NewSources(cfg, log)
	if err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	src.Prime()
	src.Inv.BuildOnce(ctx)
	snap := src.Inv.Snapshot()
	if parent.Err() != nil {
		return errors.New("check-sources: interrupted")
	}
	if snap.BuiltAt.IsZero() {
		return errors.New("check-sources: timed out before the first build finished")
	}

	down := false
	for _, st := range snap.Sources {
		switch st.State {
		case inventory.StateOK:
			if st.Name == inventory.NameDocker {
				_, _ = fmt.Fprintf(stdout, "%s ok (%d containers)\n", st.Name, containerCount(snap))
			} else {
				_, _ = fmt.Fprintf(stdout, "%s ok\n", st.Name)
			}
		case inventory.StateDown:
			down = true
			_, _ = fmt.Fprintf(stdout, "%s down: %s\n", st.Name, st.Error)
		default:
			_, _ = fmt.Fprintf(stdout, "%s disabled\n", st.Name)
		}
	}
	if cfg.Sources.Loki == "" {
		_, _ = fmt.Fprintln(stdout, "loki disabled")
	} else {
		_, _ = fmt.Fprintln(stdout, "loki configured (not queried yet)")
	}
	_, _ = fmt.Fprintf(stdout, "unmatched: %d targets, %d routes, %d route conflicts\n",
		len(snap.Unmatched.Targets), len(snap.Unmatched.Routes), len(snap.Unmatched.RouteConflicts))
	if *dump {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			return err
		}
	}
	if down {
		return errSourcesDown
	}
	return nil
}

func containerCount(s inventory.Snapshot) int {
	n := len(s.Unmanaged)
	for _, st := range s.Stacks {
		n += len(st.Containers)
	}
	return n
}
