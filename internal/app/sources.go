package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

const sourceTimeout = 5 * time.Second

// Sources is the live inventory and the file pollers behind it. Building one
// makes no network calls and reads no files: nothing happens until Prime or
// Run.
type Sources struct {
	Inv       *inventory.Inventory
	Readings  *readings.Reader     // nil unless Prometheus is configured
	Logs      *logs.Service        // nil unless Loki is configured
	AM        *alertmanager.Client // nil unless Alertmanager is configured
	Prom      *prom.Client         // nil unless Prometheus is configured
	manifests *manifest.Poller
	caddy     *caddyfile.Poller
}

// NewSources builds the clients and pollers cfg configures. onBuild, if not
// nil, gets each inventory build (inventory.Deps.OnBuild); it must not block.
// observe, if not nil, gets each build's duration and outcome
// (inventory.Deps.ObserveBuild).
func NewSources(cfg config.Config, log *slog.Logger, onBuild func(inventory.Snapshot), observe func(time.Duration, bool)) (*Sources, error) {
	sc := cfg.Sources
	s := &Sources{}
	d := inventory.Deps{Log: log, ZFSPrefix: sc.ZFSMetricsPrefix, OnBuild: onBuild, ObserveBuild: observe}
	if sc.DockerHost != "" {
		c, err := docker.New(sc.DockerHost, log)
		if err != nil {
			return nil, err
		}
		d.Docker = c
	}
	if sc.Prometheus != "" {
		pc := prom.New(sc.Prometheus, httpx.New(sourceTimeout, 16<<20))
		d.Prom = pc
		s.Prom = pc
		r, err := readings.New(pc, sc.ZFSMetricsPrefix, time.Now, log)
		if err != nil {
			return nil, err
		}
		s.Readings = r
	}
	if sc.Loki != "" {
		// Lines are capped after the read, so the body cap bounds the raw
		// page. A page over 16 MiB fails with a too-large error;
		// logs.Service.Fetch retries once with a quarter of the limit.
		s.Logs = logs.New(loki.New(sc.Loki, httpx.New(sourceTimeout, 16<<20)), time.Now)
	}
	if sc.Alertmanager != "" {
		s.AM = alertmanager.New(sc.Alertmanager, httpx.New(sourceTimeout, 2<<20))
		d.AM = s.AM
	}
	if sc.ManifestDir != "" {
		s.manifests = manifest.NewPoller(sc.ManifestDir, log)
		d.Manifests = s.manifests
	}
	if sc.Caddyfile != "" {
		s.caddy = caddyfile.NewPoller(sc.Caddyfile, sc.LANOnlySuffixes, log)
		d.Caddy = s.caddy
	}
	s.Inv = inventory.New(d)
	return s, nil
}

// Prime loads the manifest directory and the Caddyfile once, so the first
// build sees them. A failed load is logged by its poller, which keeps the
// fixed reason; the inventory reports it as that source's status.
func (s *Sources) Prime() {
	if s.manifests != nil {
		_ = s.manifests.Reload() // logged and kept as the poller's status
	}
	if s.caddy != nil {
		_ = s.caddy.Reload() // logged and kept as the poller's status
	}
}

// Run primes the pollers, then runs them and the inventory until ctx ends,
// and returns once all have stopped.
func (s *Sources) Run(ctx context.Context) {
	s.Prime()
	var wg sync.WaitGroup
	defer wg.Wait()
	if s.manifests != nil {
		wg.Go(func() { s.manifests.Run(ctx) })
	}
	if s.caddy != nil {
		wg.Go(func() { s.caddy.Run(ctx) })
	}
	wg.Go(func() { s.Inv.Run(ctx) })
}
