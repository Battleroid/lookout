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

// maxCheckTimeout bounds --timeout; defaultCheckTimeout is above every
// per-source deadline. A source's deadline is also cut to fall before the
// overall one, so its line prints either way.
const (
	maxCheckTimeout     = 5 * time.Minute
	defaultCheckTimeout = 60 * time.Second
	maxProblemLines     = 20
)

var errSourcesDown = errors.New("one or more sources are down")

// checkSources builds the inventory once and prints one line per source. It
// prints only what the snapshot holds, which is already redacted, never a raw
// error.
func checkSources(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("check-sources", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dump := fs.Bool("dump", false, "print the redacted snapshot as JSON")
	timeout := fs.Duration("timeout", defaultCheckTimeout, "overall time limit")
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
	src, err := app.NewSources(cfg, log, nil, nil)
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
			_, _ = fmt.Fprintf(stdout, "%s ok%s\n", st.Name, okDetail(snap, st))
		case inventory.StateDown:
			down = true
			_, _ = fmt.Fprintf(stdout, "%s down: %s\n", st.Name, st.Error)
		default:
			_, _ = fmt.Fprintf(stdout, "%s disabled\n", st.Name)
		}
		if st.Name == inventory.NameManifests && st.State != inventory.StateDisabled {
			printProblems(stdout, snap.ManifestProblems)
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

// okDetail is the parenthesized counts after a working source's name. Every
// part is a number or a fixed phrase.
func okDetail(snap inventory.Snapshot, st inventory.SourceStatus) string {
	switch st.Name {
	case inventory.NameDocker:
		if st.Detail != "" {
			return fmt.Sprintf(" (%d containers, %s)", containerCount(snap), st.Detail)
		}
		return fmt.Sprintf(" (%d containers)", containerCount(snap))
	case inventory.NameManifests:
		return fmt.Sprintf(" (%d loaded, %s)", manifestCount(snap), plural(len(snap.ManifestProblems), "problem"))
	case inventory.NameCaddyfile:
		c := snap.Caddyfile
		d := fmt.Sprintf(" (%d routes, %d skipped, %d unverified", c.Routes, c.Skipped, c.Unverified)
		if c.Truncated {
			d += "; file truncated, last good copy kept"
		}
		return d + ")"
	}
	return ""
}

// printProblems lists the first maxProblemLines manifest problems. Files are
// already made printable and reasons never echo content.
func printProblems(w io.Writer, probs []inventory.ManifestProblem) {
	for n, p := range probs {
		if n == maxProblemLines {
			_, _ = fmt.Fprintf(w, "  ... and %d more\n", len(probs)-n)
			return
		}
		file := p.File
		if file == "" {
			file = "(dir)"
		}
		_, _ = fmt.Fprintf(w, "  %s: %s\n", file, p.Reason)
	}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func manifestCount(s inventory.Snapshot) int {
	n := 0
	for _, st := range s.Stacks {
		if st.Source == inventory.SourceManifest || st.Source == inventory.SourceBoth {
			n++
		}
	}
	return n
}

func containerCount(s inventory.Snapshot) int {
	n := len(s.Unmanaged)
	for _, st := range s.Stacks {
		n += len(st.Containers)
	}
	return n
}
