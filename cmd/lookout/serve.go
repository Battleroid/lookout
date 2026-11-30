package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/app"
	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/version"
)

// shutdownTimeout bounds graceful shutdown; a variable so tests can shorten it.
var shutdownTimeout = 10 * time.Second

// newServer returns an http.Server with bounded timeouts and header size.
//
// WriteTimeout also bounds streaming responses. Handlers that stream (the M5
// SSE log tail) must lift the deadline per request with
// http.NewResponseController(w).SetWriteDeadline(time.Time{}).
func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

// serve runs the app and internal listeners until ctx is cancelled, then shuts
// both down gracefully. ready, if non-nil, receives the bound addresses.
func serve(ctx context.Context, getenv func(string) string, stderr io.Writer, ready func(app, internal net.Addr)) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	a, err := app.New(cfg, log)
	if err != nil {
		return err
	}
	// Background work stops when serve returns, so after both servers have
	// shut down: the signal in ctx must not stop it while requests are still
	// being answered (they start background work). The database closes only
	// after its final flush, so the order of these defers matters.
	runCtx, stopRun := context.WithCancel(context.WithoutCancel(ctx))
	var runWG sync.WaitGroup
	defer func() {
		stopRun()
		runWG.Wait()
		if cerr := a.Close(); cerr != nil {
			log.Warn("close database", "err", cerr)
		}
	}()
	runWG.Add(1)
	go func() { defer runWG.Done(); a.Run(runCtx) }()

	var lc net.ListenConfig
	appLn, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	intLn, err := lc.Listen(ctx, "tcp", cfg.InternalListen)
	if err != nil {
		_ = appLn.Close()
		return fmt.Errorf("listen %s: %w", cfg.InternalListen, err)
	}

	log.Info("lookout starting", "version", version.String(), "listen", cfg.Listen, "internal_listen", cfg.InternalListen)
	if ready != nil {
		ready(appLn.Addr(), intLn.Addr())
	}

	servers := []*http.Server{newServer(a.Handler()), newServer(a.InternalHandler())}
	// Shutdown waits for active connections; open log tails end at once
	// instead of holding it to its deadline.
	servers[0].RegisterOnShutdown(a.StopStreams)
	lns := []net.Listener{appLn, intLn}

	errc := make(chan error, len(servers))
	for i := range servers {
		go func() {
			err := servers[i].Serve(lns[i])
			if errors.Is(err, http.ErrServerClosed) {
				err = nil // a normal shutdown, not a failure
			}
			errc <- err
		}()
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}

	log.Info("lookout shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutdownErrs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Shutdown(shutdownCtx)
			if errors.Is(err, context.DeadlineExceeded) {
				log.Warn("shutdown deadline exceeded, closing", "addr", lns[i].Addr().String())
				err = s.Close()
			}
			shutdownErrs[i] = err
		}()
	}
	wg.Wait()
	serveErr = errors.Join(append(shutdownErrs, serveErr)...)
	return serveErr
}
