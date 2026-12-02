// Package fakes is a synthetic, in-process stand-in for the Docker Engine,
// Prometheus, Loki and Alertmanager APIs. It feeds tests and local
// development with one small invented world (stacks shop, wiki and edge,
// plus one unmanaged container) and contains no data from any real host.
//
// The Docker fake serves raw Engine-shaped JSON, planted secrets included:
// redaction is the client's job and must be exercised against it.
package fakes

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed testdata
var testdata embed.FS

// Caddyfile is the synthetic Caddyfile the world's containers agree with.
func Caddyfile() []byte {
	b, err := testdata.ReadFile("testdata/Caddyfile")
	if err != nil {
		panic(err) // embedded at build time
	}
	return b
}

// WriteCaddyfile writes the synthetic Caddyfile to path.
func WriteCaddyfile(path string) error { return os.WriteFile(path, Caddyfile(), 0o600) }

type attach struct {
	network string
	aliases []string
}

type mount struct {
	typ, src, dst string
	rw            bool
}

type port struct {
	private, public int
	ip              string
}

type container struct {
	name, project, service, image string
	state, health                 string
	extraLabels                   map[string]string
	env, cmd, healthTest          []string
	nets                          []attach
	mounts                        []mount
	ports                         []port
	dependsOn                     string
	memLimit                      int64
	restarts                      int
	oneShot                       bool // exits 0 when done, instead of being killed (137)
	n                             int  // creation order, for stable addresses
	gen                           int  // recreations (mutate "recreate" and "image"), part of the ID
	oomKilled                     bool // State.OOMKilled
	baseImage, baseHealth         string
	imageN                        int // image changes (mutate "image"), the tag suffix
}

func (c *container) id() string {
	if c.gen > 0 {
		return hexID("container:" + c.name + ":" + strconv.Itoa(c.gen))
	}
	return hexID("container:" + c.name)
}

func hexID(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (c *container) running() bool { return c.state == "running" }

func (c *container) labels() map[string]string {
	l := map[string]string{}
	if c.project != "" {
		l["com.docker.compose.project"] = c.project
		l["com.docker.compose.service"] = c.service
		if c.dependsOn != "" {
			l["com.docker.compose.depends_on"] = c.dependsOn
		}
	}
	for k, v := range c.extraLabels {
		l[k] = v
	}
	return l
}

// exitCode is what State.ExitCode reports: 0 while running or for a finished
// one-shot, 137 for anything else that stopped.
func (c *container) exitCode() int {
	if c.running() || c.oneShot {
		return 0
	}
	return 137
}

func (c *container) ip() string { return fmt.Sprintf("192.0.2.%d", 10+c.n) }

type sub struct {
	ch   chan []byte
	drop chan struct{}
}

// World is the shared synthetic state behind all four fakes. It is safe for
// concurrent use.
type World struct {
	mu         sync.Mutex
	containers []*container
	networks   []string
	subs       map[*sub]struct{}
	now        func() time.Time
	promDown   atomic.Bool // a Prometheus outage (SetPromDown)
	bursts     []lokiBurst // log line bursts (burstPath)
}

// New returns the standard world.
func New() *World {
	w := &World{subs: map[*sub]struct{}{}, now: time.Now}
	w.networks = []string{"proxy", "monitoring", "shop_default", "wiki_default"}
	hostMedia := mount{"bind", "/srv/bulk/media", "/media", false}
	w.containers = []*container{
		{
			name: "shop-web", project: "shop", service: "web", image: "registry.example.com/shop/web:1.4.0",
			state: "running", health: "healthy", env: []string{"TZ=UTC"}, cmd: []string{"web", "--port", "8080"},
			nets:   []attach{{"proxy", []string{"shop-web", "shop-app"}}, {"shop_default", []string{"shop-web", "web"}}},
			mounts: []mount{{"bind", "/srv/fast/appdata/shop/static", "/static", true}},
			ports:  []port{{private: 8080}}, memLimit: 256 << 20,
		},
		{
			name: "shop-api", project: "shop", service: "api", image: "registry.example.com/shop/api:1.4.0",
			state: "running", health: "healthy", dependsOn: "db:service_started:false",
			// Planted secrets: the client must never let these out.
			env:        []string{"DB_PASSWORD=hunter2", "URL=postgres://u:hunter2@db", "TZ=UTC"},
			cmd:        []string{"api", "--requirepass", "hunter2"},
			healthTest: []string{"CMD-SHELL", "curl -u u:hunter2 http://localhost:9000/healthz"},
			extraLabels: map[string]string{ //nolint:gosec // G101: a planted fake credential the page tests prove never renders
				"x.basicauth.users":                "u:$2y$05$fakehash",
				"org.opencontainers.image.version": "1.4.0",
				// A kept label, so its value renders: only its URL userinfo may not.
				"org.opencontainers.image.source": "https://u:hunter2@git.example.com/shop/api",
			},
			nets:   []attach{{"proxy", []string{"shop-api", "api"}}, {"shop_default", []string{"shop-api", "api"}}},
			mounts: []mount{{"bind", "/srv/fast/appdata/shop/config", "/config", false}},
			ports:  []port{{private: 9000}, {private: 9090}}, memLimit: 512 << 20, restarts: 1,
		},
		{
			name: "shop-db", project: "shop", service: "db", image: "postgres:16",
			state: "running", health: "healthy", env: []string{"POSTGRES_DB=shop"},
			nets:   []attach{{"shop_default", []string{"shop-db", "db"}}},
			mounts: []mount{{"bind", "/srv/fast/appdata/shop/data", "/var/lib/postgresql/data", true}},
			ports:  []port{{private: 5432}},
		},
		{
			name: "wiki-app", project: "wiki", service: "app", image: "registry.example.com/wiki/app:2.0.1",
			state: "running", health: "unhealthy", env: []string{"TZ=UTC"},
			nets: []attach{{"proxy", []string{"wiki-app", "wiki-admin", "wiki"}}, {"wiki_default", []string{"wiki-app", "app"}}},
			mounts: []mount{
				{"bind", "/srv/fast/appdata/wiki/data", "/data", true},
				hostMedia,
			},
			ports: []port{{private: 3000}, {private: 3001}, {private: 8080}},
		},
		{
			name: "edge-proxy", project: "edge", service: "proxy", image: "caddy:2",
			state: "running", health: "", env: []string{"DNS_TOKEN=not-a-real-token"},
			nets:   []attach{{"proxy", []string{"edge-proxy"}}, {"monitoring", []string{"edge-proxy"}}},
			mounts: []mount{{"bind", "/srv/fast/appdata/edge/config", "/etc/caddy", false}},
			ports:  []port{{private: 80, public: 80, ip: "0.0.0.0"}, {private: 443, public: 443, ip: "0.0.0.0"}},
		},
		{
			// No compose label: an unmanaged container.
			name: "metrics-ui", image: "registry.example.com/metrics/ui:9.1", state: "running",
			nets:  []attach{{"monitoring", []string{"metrics-ui"}}},
			ports: []port{{private: 3000}},
		},
	}
	w.containers = append(w.containers, &container{
		// A finished one-shot job: exited 0, so the stack stays healthy.
		name: "shop-migrate", project: "shop", service: "migrate", image: "registry.example.com/shop/api:1.4.0",
		state: "exited", oneShot: true, env: []string{"TZ=UTC"}, cmd: []string{"api", "migrate"},
		nets: []attach{{"shop_default", []string{"shop-migrate", "migrate"}}},
	})
	for i, c := range w.containers {
		c.n = i + 1
	}
	return w
}

// AddCrowd adds the crowd stack, which the e2e world runs on top of the
// standard one: six running containers, more than the four series a chart
// carries, so the "+N more" path has data. crowd-web and crowd-api have a
// memory limit and the rest have none. It has no mounts (the ZFS datasets
// stay as they are) and its aliases are its container names only. Its routes
// are in CrowdCaddyfile, and the Prometheus fake serves Caddy series for their
// hosts while the stack exists. No events are emitted: call it before serving.
func (w *World) AddCrowd() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.networks = append(w.networks, "crowd_default")
	for _, svc := range []struct {
		name  string
		limit int64
	}{{"web", 128 << 20}, {"api", 256 << 20}, {"queue", 0}, {"worker-a", 0}, {"worker-b", 0}, {"cache", 0}} {
		name := "crowd-" + svc.name
		w.containers = append(w.containers, &container{
			name: name, project: "crowd", service: svc.name, image: "registry.example.com/crowd/" + svc.name + ":1.0.0",
			state: "running", env: []string{"TZ=UTC"}, nets: []attach{{"crowd_default", []string{name}}},
			memLimit: svc.limit, n: len(w.containers) + 1,
		})
	}
}

// CrowdCaddyfile is the Caddyfile zone with the crowd stack's routes, to
// append to Caddyfile() for a world with AddCrowd. One route host is hostile
// (hostileHost).
func CrowdCaddyfile() []byte {
	b, err := testdata.ReadFile("testdata/Caddyfile.crowd")
	if err != nil {
		panic(err) // embedded at build time
	}
	return b
}

// Handlers returns the Docker, Prometheus, Loki and Alertmanager handlers.
func (w *World) Handlers() (docker, prom, loki, am http.Handler) {
	return w.dockerHandler(), w.promHandler(), w.lokiHandler(), amHandler()
}

func (w *World) find(name string) *container {
	for _, c := range w.containers {
		if c.name == name {
			return c
		}
	}
	return nil
}

// Stop stops a container and emits kill, die and stop events, in the order
// the daemon does. Unknown names are ignored.
func (w *World) Stop(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if c := w.find(name); c != nil && c.running() {
		c.state, c.health = "exited", ""
		w.emit("kill", c)
		w.emit("die", c)
		w.emit("stop", c)
	}
}

// AddStack adds a one-container stack, its default network, and emits create
// and start events.
func (w *World) AddStack(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	net := name + "_default"
	w.networks = append(w.networks, net)
	c := &container{
		name: name + "-app", project: name, service: "app", image: "registry.example.com/" + name + "/app:1.0.0",
		state: "running", env: []string{"TZ=UTC"}, nets: []attach{{net, []string{name + "-app", "app"}}},
		mounts: []mount{{"bind", "/srv/fast/appdata/" + name + "/data", "/data", true}},
		n:      len(w.containers) + 1,
	}
	w.containers = append(w.containers, c)
	w.emit("create", c)
	w.emit("start", c)
}

// DropEvents closes every open events connection; clients see the stream end.
func (w *World) DropEvents() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for s := range w.subs {
		close(s.drop)
		delete(w.subs, s)
	}
}

// emit sends one container event to every subscriber. w.mu must be held. A
// subscriber that cannot keep up is dropped, like a slow real client.
func (w *World) emit(action string, c *container) {
	attrs := c.labels()
	attrs["name"] = c.name
	attrs["image"] = c.image
	t := w.now()
	line, _ := json.Marshal(map[string]any{
		"Type": "container", "Action": action, "status": action,
		"Actor": map[string]any{"ID": c.id(), "Attributes": attrs},
		"scope": "local", "time": t.Unix(), "timeNano": t.UnixNano(),
	})
	for s := range w.subs {
		select {
		case s.ch <- append(line, '\n'):
		default:
			close(s.drop)
			delete(w.subs, s)
		}
	}
}

func (w *World) subscribe() *sub {
	s := &sub{ch: make(chan []byte, 256), drop: make(chan struct{})}
	w.mu.Lock()
	w.subs[s] = struct{}{}
	w.mu.Unlock()
	return s
}

func (w *World) unsubscribe(s *sub) {
	w.mu.Lock()
	delete(w.subs, s)
	w.mu.Unlock()
}

// WriteManifestDir writes the world's manifest directory (shop.json) to dir.
func (w *World) WriteManifestDir(dir string) error {
	m := map[string]any{
		"version": 1, "stack": "shop", "description": "Synthetic shop stack",
		"readme_url": "https://example.com/docs/shop",
		"routes": []map[string]any{
			{"fqdn": "shop.example.com", "upstream": "shop-app:8080", "exposure": "public"},
			{"fqdn": "api.example.com", "upstream": "api:9000", "exposure": "public"},
		},
		"volumes": []map[string]any{
			{"name": "data", "class": "fast", "dataset": "fast/appdata/shop/data", "path": "/srv/fast/appdata/shop/data", "quota_bytes": 10 << 30, "snapshot": true},
			{"name": "config", "class": "fast", "dataset": "fast/appdata/shop/config", "path": "/srv/fast/appdata/shop/config"},
		},
		"data_mounts": []map[string]any{{"path": "/srv/bulk/media", "read_only": true, "note": "shared media library"}},
		"metrics":     []map[string]any{{"job": "shop-api", "target": "shop-api:9090"}},
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "shop.json"), append(b, '\n'), 0o600)
}
