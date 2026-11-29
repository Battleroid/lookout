package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/fakes"
	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

// switchable serves h, or 503 while down is set. While inspectCode is set,
// container inspects answer with it instead: every inspect, or only the one
// for inspectID when that is set.
type switchable struct {
	h           http.Handler
	down        atomic.Bool
	inspectCode atomic.Int32
	inspectID   atomic.Value // string
}

func (s *switchable) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if s.down.Load() {
		http.Error(rw, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if code := int(s.inspectCode.Load()); code != 0 {
		rest, underContainers := strings.CutPrefix(r.URL.Path, "/v1.47/containers/")
		id, isJSON := strings.CutSuffix(rest, "/json")
		isInspect := underContainers && isJSON && id != "" && !strings.Contains(id, "/")
		if want, _ := s.inspectID.Load().(string); isInspect && (want == "" || want == id) {
			http.Error(rw, "inspect failed", code)
			return
		}
	}
	s.h.ServeHTTP(rw, r)
}

// rig is the synthetic world behind real source clients.
type rig struct {
	w                  *fakes.World
	docker, prom, am   *switchable
	dockerSrv, promSrv *httptest.Server
	dc                 *docker.Client
	pc                 *prom.Client
	ac                 *alertmanager.Client
	mp                 *manifest.Poller
	cp                 *caddyfile.Poller
	manifestDir        string
	logs               *syncBuffer
	log                *slog.Logger // writes to logs; shared by the clients, pollers and inventory
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	w := fakes.New()
	d, p, _, a := w.Handlers()
	r := &rig{w: w, docker: &switchable{h: d}, prom: &switchable{h: p}, am: &switchable{h: a}, logs: &syncBuffer{}}
	r.log = slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.dockerSrv = httptest.NewServer(r.docker)
	r.promSrv = httptest.NewServer(r.prom)
	amSrv := httptest.NewServer(r.am)
	t.Cleanup(func() {
		r.dockerSrv.CloseClientConnections()
		r.dockerSrv.Close()
		r.promSrv.Close()
		amSrv.Close()
	})
	dc, err := docker.New("tcp://"+strings.TrimPrefix(r.dockerSrv.URL, "http://"), r.log)
	if err != nil {
		t.Fatal(err)
	}
	r.dc = dc
	r.pc = prom.New(r.promSrv.URL, httpx.New(5*time.Second, 16<<20))
	r.ac = alertmanager.New(amSrv.URL, httpx.New(5*time.Second, 2<<20))

	r.manifestDir = t.TempDir()
	if err := w.WriteManifestDir(r.manifestDir); err != nil {
		t.Fatal(err)
	}
	r.mp = manifest.NewPoller(r.manifestDir, r.log)
	if err := r.mp.Reload(); err != nil {
		t.Fatal(err)
	}
	cf := filepath.Join(t.TempDir(), "Caddyfile")
	if err := fakes.WriteCaddyfile(cf); err != nil {
		t.Fatal(err)
	}
	r.cp = caddyfile.NewPoller(cf, nil, r.log)
	if err := r.cp.Reload(); err != nil {
		t.Fatal(err)
	}
	return r
}

// addManifest writes one more manifest and reloads the poller.
func (r *rig) addManifest(t *testing.T, m map[string]any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.manifestDir, m["stack"].(string)+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.mp.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, probs, _ := r.mp.Snapshot(); len(probs) > 0 {
		t.Fatalf("manifest problems %+v", probs)
	}
}

func (r *rig) deps() Deps {
	return Deps{
		Docker: r.dc, Prom: r.pc, AM: r.ac, Manifests: r.mp, Caddy: r.cp,
		Log: r.log,
	}
}

// built returns one synchronous build of d.
func built(t *testing.T, d Deps) Snapshot {
	t.Helper()
	i := New(d)
	i.refresh(context.Background())
	return i.Snapshot()
}

// running starts i.Run and stops it at cleanup, failing if Run hangs.
func running(t *testing.T, i *Inventory) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); i.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not stop")
		}
	})
}

// eventually polls cond every 10ms until it holds or the timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func stackOf(t *testing.T, s Snapshot, name string) Stack {
	t.Helper()
	for _, st := range s.Stacks {
		if st.Name == name {
			return st
		}
	}
	t.Fatalf("no stack %q in %v", name, stackNames(s))
	return Stack{}
}

func stackNames(s Snapshot) []string {
	var out []string
	for _, st := range s.Stacks {
		out = append(out, st.Name)
	}
	return out
}

func sourceOf(s Snapshot, name string) SourceStatus {
	for _, st := range s.Sources {
		if st.Name == name {
			return st
		}
	}
	return SourceStatus{}
}

func containerOf(st Stack, name string) (Container, bool) {
	for _, c := range st.Containers {
		if c.Name == name {
			return c, true
		}
	}
	return Container{}, false
}

// aliasDocker adds a network alias to one container's inspect result: a
// second container answering to a name another already has.
type aliasDocker struct {
	DockerSource
	container, alias string
}

func (a aliasDocker) Inspect(ctx context.Context, id string) (docker.Container, error) {
	c, err := a.DockerSource.Inspect(ctx, id)
	if err == nil && c.Name == a.container && len(c.Networks) > 0 {
		c.Networks[0].Aliases = append(c.Networks[0].Aliases, a.alias)
	}
	return c, err
}

// countingDocker counts list calls (one per build) and reports when the
// events stream connects.
type countingDocker struct {
	DockerSource
	lists     atomic.Int64
	connected chan struct{}
	once      sync.Once
}

func (c *countingDocker) Containers(ctx context.Context) ([]docker.ContainerSummary, error) {
	c.lists.Add(1)
	return c.DockerSource.Containers(ctx)
}

func (c *countingDocker) Subscribe(ctx context.Context, since time.Time, onEvent func(docker.Event), onStatus func(bool)) {
	c.DockerSource.Subscribe(ctx, since, onEvent, func(up bool) {
		onStatus(up)
		if up {
			c.once.Do(func() { close(c.connected) })
		}
	})
}

// prefixProm serves a prefixed ZFS world from the unprefixed fake: it insists
// on the prefix and strips it before asking the fake.
type prefixProm struct {
	PromSource
	prefix  string
	mu      sync.Mutex
	queries []string
}

func (p *prefixProm) Query(ctx context.Context, q string, at time.Time) (prom.Vector, error) {
	p.mu.Lock()
	p.queries = append(p.queries, q)
	p.mu.Unlock()
	if !strings.HasPrefix(q, p.prefix) {
		return prom.Vector{}, nil
	}
	return p.PromSource.Query(ctx, strings.TrimPrefix(q, p.prefix), at)
}

// extraAlerts appends synthetic alerts to the fake's.
type extraAlerts struct {
	AlertSource
	extra []alertmanager.Alert
}

func (e extraAlerts) Alerts(ctx context.Context) ([]alertmanager.Alert, error) {
	as, err := e.AlertSource.Alerts(ctx)
	return append(as, e.extra...), err
}
