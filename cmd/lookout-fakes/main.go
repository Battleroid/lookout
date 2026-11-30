// Command lookout-fakes serves the synthetic Docker, Prometheus, Loki and
// Alertmanager fakes for local development, plus a manifest directory and a
// Caddyfile, and prints the LOOKOUT_* variables that point Lookout at them.
// Everything is invented data. Only loopback is ever bound.
//
// LOOKOUT_FAKES_CROWD=1 adds the crowd stack and its routes (fakes.AddCrowd),
// as the e2e suite runs it.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Battleroid/lookout/internal/fakes"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Stdout, os.Getenv("LOOKOUT_FAKES_CROWD") == "1"); err != nil {
		fmt.Fprintln(os.Stderr, "lookout-fakes:", err)
		os.Exit(1)
	}
}

// run serves until ctx is cancelled, then closes every listener and removes
// the temp directory. crowd adds the crowd stack and its routes.
func run(ctx context.Context, out io.Writer, crowd bool) error {
	dir, err := os.MkdirTemp("", "lookout-fakes-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	w := fakes.New()
	caddy := fakes.Caddyfile()
	if crowd {
		w.AddCrowd()
		caddy = append(append([]byte(nil), caddy...), fakes.CrowdCaddyfile()...)
	}
	manifestDir := filepath.Join(dir, "manifests")
	if err := os.Mkdir(manifestDir, 0o700); err != nil {
		return err
	}
	if err := w.WriteManifestDir(manifestDir); err != nil {
		return err
	}
	caddyfile := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(caddyfile, caddy, 0o600); err != nil {
		return err
	}

	var lc net.ListenConfig
	sock := filepath.Join(dir, "docker.sock")
	dl, err := lc.Listen(ctx, "unix", sock)
	if err != nil {
		return err
	}
	listeners := []net.Listener{dl}
	for range 3 {
		l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return err
		}
		listeners = append(listeners, l)
	}
	docker, prom, loki, am := w.Handlers()
	handlers := []http.Handler{docker, prom, loki, am}
	servers := make([]*http.Server, len(listeners))
	errs := make(chan error, len(listeners))
	for i, l := range listeners {
		servers[i] = &http.Server{Handler: handlers[i], ReadHeaderTimeout: 5 * time.Second}
		go func() { errs <- servers[i].Serve(l) }()
	}

	_, _ = fmt.Fprintf(out, "export LOOKOUT_DOCKER_HOST=unix://%s\n", sock)
	_, _ = fmt.Fprintf(out, "export LOOKOUT_PROMETHEUS_URL=http://%s\n", listeners[1].Addr())
	_, _ = fmt.Fprintf(out, "export LOOKOUT_LOKI_URL=http://%s\n", listeners[2].Addr())
	_, _ = fmt.Fprintf(out, "export LOOKOUT_ALERTMANAGER_URL=http://%s\n", listeners[3].Addr())
	_, _ = fmt.Fprintf(out, "export LOOKOUT_MANIFEST_DIR=%s\n", manifestDir)
	_, _ = fmt.Fprintf(out, "export LOOKOUT_CADDYFILE=%s\n", caddyfile)

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errs:
	}
	// Close, not Shutdown: the events stream never goes idle.
	for _, s := range servers {
		_ = s.Close()
	}
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	return serveErr
}
