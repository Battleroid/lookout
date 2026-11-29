package fakes

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

var created = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func writeJSON(rw http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(rw, "marshal", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_, _ = rw.Write(b)
}

// dockerHandler enforces the read-only protocol: GET only, /v1.47 paths only.
func (w *World) dockerHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			rw.Header().Set("Allow", http.MethodGet)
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

func (w *World) listContainers(rw http.ResponseWriter) {
	w.mu.Lock()
	out := make([]map[string]any, 0, len(w.containers))
	for _, c := range w.containers {
		status := "Up 2 hours"
		if !c.running() {
			status = "Exited (137) 1 minute ago"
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
	state := map[string]any{"Status": c.state, "Running": c.running(), "StartedAt": created.Add(time.Hour).Format(time.RFC3339Nano)}
	if c.health != "" {
		state["Health"] = map[string]any{"Status": c.health}
	}
	cfg := map[string]any{"Image": c.image, "Env": c.env, "Cmd": c.cmd, "Entrypoint": nil, "Labels": c.labels()}
	if len(c.healthTest) > 0 {
		cfg["Healthcheck"] = map[string]any{"Test": c.healthTest, "Interval": 30000000000}
	}
	ports := map[string]any{}
	for _, p := range c.ports {
		key := itoa(p.private) + "/tcp"
		if p.public == 0 {
			ports[key] = nil
			continue
		}
		ports[key] = []map[string]string{{"HostIp": p.ip, "HostPort": itoa(p.public)}}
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

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func (w *World) networkDoc(name string) map[string]any {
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
	return map[string]any{
		"Id": hexID("network:" + name), "Name": name, "Driver": "bridge", "Scope": "local",
		"Internal": false, "Labels": map[string]string{"com.docker.compose.network": name}, "Containers": members,
	}
}

func (w *World) listNetworks(rw http.ResponseWriter) {
	w.mu.Lock()
	names := append([]string(nil), w.networks...)
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		out = append(out, w.networkDoc(n))
	}
	w.mu.Unlock()
	writeJSON(rw, out)
}

func (w *World) network(rw http.ResponseWriter, r *http.Request, id string) {
	w.mu.Lock()
	var doc map[string]any
	for _, n := range w.networks {
		if hexID("network:"+n) == id {
			doc = w.networkDoc(n)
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
	s := w.subscribe()
	defer w.unsubscribe(s)
	rw.Header().Set("Content-Type", "application/json")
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

func writeJSONBody(rw http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	_, _ = rw.Write(b)
}
