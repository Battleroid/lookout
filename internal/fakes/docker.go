package fakes

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

var created = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func writeJSON(rw http.ResponseWriter, v any) { writeJSONStatus(rw, http.StatusOK, v) }

// writeJSONStatus marshals before writing anything, so a marshal failure
// becomes a 500 instead of a truncated body.
func writeJSONStatus(rw http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(rw, "marshal", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	_, _ = rw.Write(b)
}

// dockerHandler enforces the read-only protocol: GET only, /v1.47 paths only.
func (w *World) dockerHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == dockerSwitchPath {
			w.serveDockerSwitch(rw, r)
			return
		}
		// HEAD answers like GET without a body (net/http drops it); the
		// client never sends it, but the real API accepts it.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			rw.Header().Set("Allow", "GET, HEAD")
			http.Error(rw, `{"message":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/v1.47")
		if !ok {
			http.NotFound(rw, r)
			return
		}
		switch {
		case rest == "/version":
			writeJSON(rw, map[string]any{"Version": "27.3.1", "ApiVersion": "1.47", "MinAPIVersion": "1.24", "Os": "linux", "Arch": "amd64"})
		case rest == "/info":
			writeJSON(rw, map[string]any{"ID": "fake", "Name": "fakehost", "ServerVersion": "27.3.1"})
		case rest == "/containers/json":
			w.listContainers(rw)
		case rest == "/networks":
			w.listNetworks(rw)
		case rest == "/images/json":
			b, _ := testdata.ReadFile("testdata/images.json")
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write(b)
		case rest == "/events":
			w.serveEvents(rw, r)
		case strings.HasPrefix(rest, "/containers/") && strings.HasSuffix(rest, "/json"):
			w.inspect(rw, r, strings.TrimSuffix(strings.TrimPrefix(rest, "/containers/"), "/json"))
		case strings.HasPrefix(rest, "/networks/"):
			w.network(rw, r, strings.TrimPrefix(rest, "/networks/"))
		default:
			http.NotFound(rw, r)
		}
	})
}

// dockerSwitchPath is the fake's test-only switch for changing the Docker
// world: POST {"op": ..., "name": <container>} where op is restart, recreate,
// stop, start, oom, oom_restart or image. Each op also emits the daemon's
// events. It is served on the Docker socket and on the Prometheus fake's TCP
// port, which the e2e suite can reach. No real Docker has this path and
// Lookout never calls it.
const dockerSwitchPath = "/-/fake/docker"

func (w *World) serveDockerSwitch(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct{ Op, Name string }
	if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 1<<10)).Decode(&req); err != nil || !w.Mutate(req.Op, req.Name) {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

// Mutate applies a dockerSwitchPath op to the named container and emits its
// events. It reports false, changing nothing, for an unknown op or name.
//
// Each op is a transition a real daemon makes (moby daemon/monitor.go,
// daemon/start.go, daemon/container/state.go):
//   - restart: RestartCount goes up as a restart-policy restart makes it
//     (the only kind that bumps it; a manual docker restart does not), but
//     the events are a manual docker restart's (kill, die, stop, start,
//     restart). Lookout reads no meaning into those actions; any of them
//     only schedules a rebuild.
//   - recreate, image: a new container with a new ID and RestartCount 0;
//     a container's image is fixed at create, so a new image is a recreate.
//   - oom: an OOM kill with no restart policy; the container stays exited
//     with State.OOMKilled set.
//   - oom_restart: an OOM kill under a restart policy; the daemon restarts
//     the container, and setRunning clears State.OOMKilled before any
//     inspect can see it. Only the oom event tells.
func (w *World) Mutate(op, name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.find(name)
	if c == nil {
		return false
	}
	if c.baseImage == "" {
		c.baseImage, c.baseHealth = c.image, c.health
	}
	start := func() {
		c.state, c.oomKilled, c.health = "running", false, c.baseHealth
		w.emit("start", c)
	}
	// recreate removes the container and creates its successor, changed by
	// f, under a new ID.
	recreate := func(f func()) {
		w.emit("destroy", c)
		f()
		c.gen++
		c.restarts = 0
		w.emit("create", c)
		start()
	}
	switch op {
	case "restart":
		c.restarts++
		w.emit("kill", c)
		w.emit("die", c)
		w.emit("stop", c)
		start()
		w.emit("restart", c)
	case "recreate":
		recreate(func() {})
	case "stop":
		c.state, c.health = "exited", ""
		w.emit("kill", c)
		w.emit("die", c)
		w.emit("stop", c)
	case "start":
		start()
	case "oom":
		c.state, c.health, c.oomKilled = "exited", "", true
		w.emit("oom", c)
		w.emit("die", c)
	case "oom_restart":
		c.restarts++
		w.emit("oom", c)
		w.emit("die", c)
		start()
	case "image":
		recreate(func() {
			c.imageN++
			c.image = c.baseImage + "-" + strconv.Itoa(c.imageN+1)
		})
	default:
		return false
	}
	return true
}

func (w *World) listContainers(rw http.ResponseWriter) {
	w.mu.Lock()
	out := make([]map[string]any, 0, len(w.containers))
	for _, c := range w.containers {
		status := "Up 2 hours"
		if !c.running() {
			status = "Exited (" + strconv.Itoa(c.exitCode()) + ") 1 minute ago"
		}
		out = append(out, map[string]any{
			"Id": c.id(), "Names": []string{"/" + c.name}, "Image": c.image,
			"ImageID": "sha256:" + hexID("image:"+c.image), "State": c.state, "Status": status,
			"Labels": c.labels(), "Created": created.Unix(),
		})
	}
	w.mu.Unlock()
	writeJSON(rw, out)
}

func (w *World) inspect(rw http.ResponseWriter, r *http.Request, id string) {
	w.mu.Lock()
	var c *container
	for _, x := range w.containers {
		if x.id() == id {
			c = x
		}
	}
	if c == nil {
		w.mu.Unlock()
		http.NotFound(rw, r)
		return
	}
	state := map[string]any{"Status": c.state, "Running": c.running(), "ExitCode": c.exitCode(), "OOMKilled": c.oomKilled, "StartedAt": created.Add(time.Hour).Format(time.RFC3339Nano)}
	if c.health != "" {
		streak := 0
		if c.health == "unhealthy" {
			streak = 3
		}
		state["Health"] = map[string]any{"Status": c.health, "FailingStreak": streak}
	}
	cfg := map[string]any{"Image": c.image, "Env": c.env, "Cmd": c.cmd, "Entrypoint": nil, "Labels": c.labels()}
	if len(c.healthTest) > 0 {
		cfg["Healthcheck"] = map[string]any{"Test": c.healthTest, "Interval": 30000000000}
	}
	ports := map[string]any{}
	for _, p := range c.ports {
		key := strconv.Itoa(p.private) + "/tcp"
		if p.public == 0 {
			ports[key] = nil
			continue
		}
		ports[key] = []map[string]string{{"HostIp": p.ip, "HostPort": strconv.Itoa(p.public)}}
	}
	nets := map[string]any{}
	for _, a := range c.nets {
		nets[a.network] = map[string]any{"NetworkID": hexID("network:" + a.network), "IPAddress": c.ip(), "Aliases": a.aliases}
	}
	var mounts []map[string]any
	for _, m := range c.mounts {
		mounts = append(mounts, map[string]any{"Type": m.typ, "Source": m.src, "Destination": m.dst, "RW": m.rw})
	}
	doc := map[string]any{
		"Id": c.id(), "Name": "/" + c.name, "Image": "sha256:" + hexID("image:"+c.image),
		"Created": created.Format(time.RFC3339Nano), "RestartCount": c.restarts,
		"State": state, "Config": cfg,
		"HostConfig":      map[string]any{"Memory": c.memLimit, "NanoCpus": 0},
		"NetworkSettings": map[string]any{"Ports": ports, "Networks": nets},
		"Mounts":          mounts,
	}
	w.mu.Unlock()
	writeJSON(rw, doc)
}

// networkDoc is the network document. Like the real API, only the by-id
// endpoint lists the attached containers; /networks omits them.
func (w *World) networkDoc(name string, withContainers bool) map[string]any {
	members := map[string]any{}
	for _, c := range w.containers {
		if !c.running() {
			continue
		}
		for _, a := range c.nets {
			if a.network == name {
				members[c.id()] = map[string]any{"Name": c.name, "IPv4Address": c.ip() + "/24"}
			}
		}
	}
	doc := map[string]any{
		"Id": hexID("network:" + name), "Name": name, "Driver": "bridge", "Scope": "local",
		"Internal": false, "Labels": map[string]string{"com.docker.compose.network": name},
		"IPAM": map[string]any{"Driver": "default", "Config": []map[string]string{{"Subnet": subnet(name), "Gateway": gateway(name)}}},
	}
	if withContainers {
		doc["Containers"] = members
	}
	return doc
}

// subnet is a stable private /24 per network name, in 172.20.0.0/16.
func subnet(name string) string { return "172.20." + strconv.Itoa(netOctet(name)) + ".0/24" }

func gateway(name string) string { return "172.20." + strconv.Itoa(netOctet(name)) + ".1" }

func netOctet(name string) int {
	h := sha256.Sum256([]byte("subnet:" + name))
	return int(h[0])
}

func (w *World) listNetworks(rw http.ResponseWriter) {
	w.mu.Lock()
	names := append([]string(nil), w.networks...)
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		out = append(out, w.networkDoc(n, false))
	}
	w.mu.Unlock()
	writeJSON(rw, out)
}

func (w *World) network(rw http.ResponseWriter, r *http.Request, id string) {
	w.mu.Lock()
	var doc map[string]any
	for _, n := range w.networks {
		if hexID("network:"+n) == id {
			doc = w.networkDoc(n, true)
		}
	}
	w.mu.Unlock()
	if doc == nil {
		http.NotFound(rw, r)
		return
	}
	writeJSON(rw, doc)
}

// serveEvents streams newline-delimited events until the client leaves or the
// world drops the connection. The "since" parameter is accepted and ignored:
// the fake keeps no history.
func (w *World) serveEvents(rw http.ResponseWriter, r *http.Request) {
	fl, ok := rw.(http.Flusher)
	if !ok {
		http.Error(rw, "no streaming", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodHead {
		rw.WriteHeader(http.StatusOK)
		return
	}
	s := w.subscribe()
	defer w.unsubscribe(s)
	rw.WriteHeader(http.StatusOK)
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.drop:
			return
		case line := <-s.ch:
			if _, err := rw.Write(line); err != nil {
				return
			}
			fl.Flush()
		}
	}
}
