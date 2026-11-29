package fakes

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"time"
)

var projectRE = regexp.MustCompile(`compose_project="((?:\\.|[^"\\])*)"`)

type lokiStream struct {
	labels map[string]string
	lines  []string
}

// lokiStreams returns one info and one error stream per compose container.
// w.mu must be held.
func (w *World) lokiStreams() []lokiStream {
	var out []lokiStream
	for _, c := range w.containers {
		if c.project == "" {
			continue
		}
		mk := func(level string, lines ...string) lokiStream {
			return lokiStream{labels: map[string]string{"compose_project": c.project, "container": c.name, "level": level}, lines: lines}
		}
		out = append(out,
			mk("info", c.name+": listening", c.name+": request handled", c.name+": request handled"),
			mk("error", c.name+": upstream timeout"),
		)
	}
	return out
}

func lokiOK(rw http.ResponseWriter, data any) {
	writeJSON(rw, map[string]any{"status": "success", "data": data})
}

func (w *World) lokiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /loki/api/v1/query_range", func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if q == "" {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		project := ""
		if m := projectRE.FindStringSubmatch(q); m != nil {
			project = m[1]
		}
		now := w.now()
		result := []map[string]any{}
		w.mu.Lock()
		for _, s := range w.lokiStreams() {
			if project != "" && s.labels["compose_project"] != project {
				continue
			}
			vals := make([][2]string, len(s.lines))
			for i, l := range s.lines { // newest first
				vals[i] = [2]string{strconv.FormatInt(now.Add(-time.Duration(i+1)*10*time.Second).UnixNano(), 10), l}
			}
			result = append(result, map[string]any{"stream": s.labels, "values": vals})
		}
		w.mu.Unlock()
		lokiOK(rw, map[string]any{"resultType": "streams", "result": result})
	})
	mux.HandleFunc("GET /loki/api/v1/label/{name}/values", func(rw http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		set := map[string]bool{}
		w.mu.Lock()
		for _, s := range w.lokiStreams() {
			if v, ok := s.labels[name]; ok {
				set[v] = true
			}
		}
		w.mu.Unlock()
		out := make([]string, 0, len(set))
		for v := range set {
			out = append(out, v)
		}
		sort.Strings(out)
		lokiOK(rw, out)
	})
	return mux
}
