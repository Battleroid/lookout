package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/loki"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func TestRunServesAndStopsCleanly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &syncBuf{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, out) }()

	env := map[string]string{}
	deadline := time.Now().Add(5 * time.Second)
	for len(env) < 6 && time.Now().Before(deadline) {
		env = map[string]string{}
		sc := bufio.NewScanner(strings.NewReader(out.String()))
		for sc.Scan() {
			if k, v, ok := strings.Cut(strings.TrimPrefix(sc.Text(), "export "), "="); ok {
				env[k] = v
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, k := range []string{"LOOKOUT_DOCKER_HOST", "LOOKOUT_PROMETHEUS_URL", "LOOKOUT_LOKI_URL", "LOOKOUT_ALERTMANAGER_URL", "LOOKOUT_MANIFEST_DIR", "LOOKOUT_CADDYFILE"} {
		if env[k] == "" {
			t.Fatalf("missing %s in %q", k, out.String())
		}
	}
	// Only loopback is bound.
	for _, k := range []string{"LOOKOUT_PROMETHEUS_URL", "LOOKOUT_LOKI_URL", "LOOKOUT_ALERTMANAGER_URL"} {
		u, err := url.Parse(env[k])
		if err != nil {
			t.Fatal(err)
		}
		if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			t.Fatalf("%s is not loopback: %s", k, env[k])
		}
	}

	c := context.Background()
	dc, err := docker.New(env["LOOKOUT_DOCKER_HOST"])
	if err != nil {
		t.Fatal(err)
	}
	if cs, err := dc.Containers(c); err != nil || len(cs) != 6 {
		t.Fatalf("containers %d %v", len(cs), err)
	}
	hc := httpx.New(5*time.Second, 16<<20)
	if tg, err := prom.New(env["LOOKOUT_PROMETHEUS_URL"], hc).Targets(c); err != nil || len(tg) != 3 {
		t.Fatalf("targets %v %v", tg, err)
	}
	if v, err := loki.New(env["LOOKOUT_LOKI_URL"], hc).LabelValues(c, "compose_project", time.Now().Add(-time.Hour), time.Now()); err != nil || len(v) != 3 {
		t.Fatalf("loki %v %v", v, err)
	}
	if as, err := alertmanager.New(env["LOOKOUT_ALERTMANAGER_URL"], hc).Alerts(c); err != nil || len(as) != 4 {
		t.Fatalf("alerts %v %v", as, err)
	}
	if ms, probs, err := manifest.Load(env["LOOKOUT_MANIFEST_DIR"]); err != nil || len(probs) != 0 || len(ms) != 1 {
		t.Fatalf("manifests %v %v %v", ms, probs, err)
	}
	if _, err := os.Stat(env["LOOKOUT_CADDYFILE"]); err != nil {
		t.Fatal(err)
	}

	// An open events stream must not block shutdown.
	evs, _ := dc.Events(c, time.Time{})
	_ = evs
	time.Sleep(50 * time.Millisecond)

	sock := strings.TrimPrefix(env["LOOKOUT_DOCKER_HOST"], "unix://")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after cancel")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket not cleaned up: %v", err)
	}
}
