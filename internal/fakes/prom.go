package fakes

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type sample struct {
	labels map[string]string
	value  float64
	// stale series belong to a pool or container that no longer exists. A real
	// Prometheus drops them from instant queries after the lookback window, but
	// they still show up in history.
	stale bool
}

// knownMetrics are the names the fake can answer. Queries are matched by the
// first of these that appears outside a string literal.
var knownMetrics = map[string]bool{
	"zfs_dataset_used_bytes": true, "zfs_dataset_available_bytes": true, "zfs_dataset_quota_bytes": true,
	"zfs_newest_snapshot_timestamp_seconds": true,
	"zpool_size_bytes":                      true, "zpool_allocated_bytes": true, "zpool_free_bytes": true, "zpool_healthy": true,
	"container_memory_working_set_bytes": true, "container_cpu_usage_seconds_total": true, "container_network_receive_bytes_total": true,
	"container_network_transmit_bytes_total": true, "container_fs_reads_bytes_total": true, "container_fs_writes_bytes_total": true,
	"caddy_http_requests_total": true, "caddy_http_request_duration_seconds_count": true,
	"probe_success": true, "probe_duration_seconds": true, "up": true,
	"node_cpu_seconds_total": true, "node_memory_MemAvailable_bytes": true, "node_memory_MemTotal_bytes": true, "node_load1": true,
	"smartctl_device_smart_status": true, "zpool_fragmentation_ratio": true,
	"zpool_last_scrub_end_timestamp_seconds": true, "zpool_last_scrub_errors": true,
	"container_start_time_seconds": true,
}

var (
	stringLitRE = regexp.MustCompile("\"(?:\\\\.|[^\"\\\\])*\"|`[^`]*`|'(?:\\\\.|[^'\\\\])*'")
	identRE     = regexp.MustCompile(`[a-zA-Z_:][a-zA-Z0-9_:]*`)
)

// metricOf returns the first known metric name in q, or "".
func metricOf(q string) string {
	for _, id := range identRE.FindAllString(stringLitRE.ReplaceAllString(q, `""`), -1) {
		if knownMetrics[id] {
			return id
		}
	}
	return ""
}

// targetUp reports whether the container behind a scrape target answers.
func (c *container) healthy() bool { return c.running() && c.health != "unhealthy" }

func (w *World) targetUp(name string) bool {
	c := w.find(name)
	return c != nil && c.healthy()
}

// datasets lists the ZFS datasets behind the world's /srv/<pool>/appdata bind
// mounts, sorted.
func (w *World) datasets() []string {
	seen := map[string]bool{}
	for _, c := range w.containers {
		for _, m := range c.mounts {
			if ds, ok := strings.CutPrefix(m.src, "/srv/"); ok && strings.Contains(ds, "/appdata/") {
				seen[ds] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

const gib = 1 << 30

// hostileHost is a crowd route host (CrowdCaddyfile) whose Caddy host label
// would create an element if a page ever rendered it as HTML. A route comment
// cannot hold spaces or slashes, so it is a bare tag with no attributes.
const hostileHost = "<img>.crowd.example.com"

// promRetention is how much history the fake keeps: range queries get no
// points older than this, like a real Prometheus past its retention.
const promRetention = 15 * 24 * time.Hour

// series returns every series the world holds for metric, stale ones included.
// w.mu must be held.
func (w *World) series(metric string) []sample {
	now := float64(w.now().Unix())
	var out []sample
	add := func(v float64, stale bool, kv ...string) {
		l := map[string]string{"__name__": metric}
		for i := 0; i+1 < len(kv); i += 2 {
			l[kv[i]] = kv[i+1]
		}
		out = append(out, sample{labels: l, value: v, stale: stale})
	}
	switch metric {
	case "zfs_dataset_used_bytes", "zfs_dataset_available_bytes", "zfs_dataset_quota_bytes", "zfs_newest_snapshot_timestamp_seconds":
		all := append(w.datasets(), "oldpool/appdata/shop/data")
		for i, ds := range all {
			stale := strings.HasPrefix(ds, "oldpool/")
			switch metric {
			case "zfs_dataset_used_bytes":
				add(float64((i+1)*gib), stale, "dataset", ds)
			case "zfs_dataset_available_bytes":
				add(float64(50*gib), stale, "dataset", ds)
			case "zfs_dataset_quota_bytes":
				if strings.HasSuffix(ds, "/shop/data") {
					add(float64(10*gib), stale, "dataset", ds)
				}
			default:
				add(now-3600, stale, "dataset", ds)
			}
		}
	case "node_cpu_seconds_total", "node_memory_MemAvailable_bytes", "node_memory_MemTotal_bytes", "node_load1":
		v := map[string]float64{
			"node_cpu_seconds_total": 9000, "node_memory_MemAvailable_bytes": 9.6 * gib,
			"node_memory_MemTotal_bytes": 16 * gib, "node_load1": 0.8,
		}[metric]
		kv := []string{"instance", "host.docker.internal:9100", "job", "node"}
		if metric == "node_cpu_seconds_total" {
			kv = append(kv, "cpu", "0", "mode", "idle")
		}
		add(v, false, kv...)
	case "smartctl_device_smart_status":
		add(1, false, "device", "sda")
		add(0, false, "device", "sdb") // the failing disk
	case "container_start_time_seconds":
		for _, c := range w.containers {
			if c.running() {
				add(now-86400, false, "name", c.name, "id", "/docker/"+c.id())
			}
		}
	case "zpool_size_bytes", "zpool_allocated_bytes", "zpool_free_bytes", "zpool_healthy",
		"zpool_fragmentation_ratio", "zpool_last_scrub_end_timestamp_seconds", "zpool_last_scrub_errors":
		for _, p := range []string{"fast", "bulk", "oldpool"} {
			stale := p == "oldpool"
			switch metric {
			case "zpool_fragmentation_ratio":
				add(0.12, stale, "pool", p)
			case "zpool_last_scrub_end_timestamp_seconds":
				add(now-7*86400, stale, "pool", p)
			case "zpool_last_scrub_errors":
				add(0, stale, "pool", p)
			case "zpool_size_bytes":
				add(float64(1024*gib), stale, "pool", p)
			case "zpool_allocated_bytes":
				add(float64(400*gib), stale, "pool", p)
			case "zpool_free_bytes":
				add(float64(624*gib), stale, "pool", p)
			default:
				add(1, stale, "pool", p, "health", "ONLINE")
			}
		}
	case "container_memory_working_set_bytes", "container_cpu_usage_seconds_total", "container_network_receive_bytes_total",
		"container_network_transmit_bytes_total", "container_fs_reads_bytes_total", "container_fs_writes_bytes_total":
		for _, c := range w.containers {
			if !c.running() {
				continue
			}
			kv := []string{"name", c.name, "id", "/docker/" + c.id(), "image", c.image}
			if c.project != "" {
				kv = append(kv, "container_label_com_docker_compose_project", c.project, "container_label_com_docker_compose_service", c.service)
			}
			v := map[string]float64{
				"container_memory_working_set_bytes":    float64(c.n * 100 << 20),
				"container_cpu_usage_seconds_total":     float64(1000 + c.n*10),
				"container_network_receive_bytes_total": float64(c.n * 1 << 20),
				// Rates, not counters: the fake does not evaluate rate().
				"container_network_transmit_bytes_total": float64(c.n * 512 << 10),
				"container_fs_reads_bytes_total":         float64(c.n * 64 << 10),
				"container_fs_writes_bytes_total":        float64(c.n * 128 << 10),
			}[metric]
			add(v, false, kv...)
		}
	case "caddy_http_requests_total", "caddy_http_request_duration_seconds_count":
		hosts := []string{"shop.example.com", "api.example.com", "wiki.example.com", "admin.example.com"}
		if w.find("crowd-web") != nil { // AddCrowd's routes
			hosts = append(hosts, "crowd.example.com", hostileHost)
		}
		for i, h := range hosts {
			if metric == "caddy_http_requests_total" { // no code label, as on the real host
				add(float64(1000*(i+1)), false, "host", h, "handler", "reverse_proxy")
				continue
			}
			add(float64(1000*(i+1)), false, "host", h, "code", "200", "handler", "reverse_proxy")
			add(float64(10*(i+1)), false, "host", h, "code", "404", "handler", "reverse_proxy")
		}
	case "probe_success", "probe_duration_seconds":
		for _, p := range []struct{ host, backend string }{
			{"shop.example.com", "shop-web"}, {"api.example.com", "shop-api"}, {"wiki.example.com", "wiki-app"}, {"www.example.com", "edge-proxy"},
		} {
			v := 0.0
			if w.targetUp(p.backend) {
				v = 1
			}
			if metric == "probe_duration_seconds" {
				v = 0.05 * v
			}
			add(v, false, "instance", "https://"+p.host+"/", "job", "blackbox")
		}
		if metric == "probe_success" {
			add(0, false, "instance", "https://admin.example.com/", "job", "blackbox") // a routed host whose probe is down
		}
	case "up":
		for _, t := range w.targets() {
			v := 0.0
			if t.up {
				v = 1
			}
			add(v, false, "job", t.job, "instance", t.instanceLabel())
		}
	}
	return out
}

// hostAggregate answers the host queries the readings layer sends, which are
// aggregations over the node_* series, with one plausible unlabelled value.
// Matching is by query text; anything else falls through to the raw series.
func hostAggregate(q string) (float64, bool) {
	switch {
	case strings.HasPrefix(q, "1 - avg(rate(node_cpu_seconds_total"):
		return 0.23, true
	case strings.HasPrefix(q, "1 - sum(node_memory_MemAvailable_bytes)"):
		return 0.4, true
	case strings.HasPrefix(q, "sum(node_memory_MemTotal_bytes)"):
		return 16 * gib, true
	case strings.HasPrefix(q, "avg(node_load1)"):
		return 0.8, true
	}
	return 0, false
}

// answer returns the series a query selects: an aggregate for the host
// queries, else the raw series of its metric. A changes() over the container
// start time counts restarts, not timestamps. w.mu must be held.
func (w *World) answer(q string) []sample {
	if v, ok := hostAggregate(q); ok {
		return []sample{{labels: map[string]string{}, value: v}}
	}
	metric := metricOf(q)
	out := w.series(metric)
	if metric == "container_start_time_seconds" && strings.Contains(q, "changes(") {
		for i := range out {
			out[i].value = 0
			if out[i].labels["name"] == "shop-api" {
				out[i].value = 2
			}
		}
	}
	return out
}

// target is one scrape target. instance is its instance label, hostPort
// when empty; path and query complete the scrape URL.
type target struct {
	job, hostPort string
	up            bool
	instance      string
	pathQuery     string
}

func (t target) instanceLabel() string {
	if t.instance != "" {
		return t.instance
	}
	return t.hostPort
}

func (w *World) targets() []target {
	return []target{
		{job: "shop", hostPort: "shop-api:9090", up: w.targetUp("shop-api")},
		{job: "wiki", hostPort: "wiki:8080", up: w.targetUp("wiki-app")},
		{job: "node", hostPort: "host.docker.internal:9100", up: true},
		// A blackbox probe: scraped from an exporter in the edge stack, but its
		// instance label is the probed URL.
		{
			job: "blackbox", hostPort: "edge-proxy:9115", up: true, instance: "https://wiki.example.com/",
			pathQuery: "/probe?module=http_2xx&target=https%3A%2F%2Fwiki.example.com%2F",
		},
	}
}

func promOK(rw http.ResponseWriter, data any) {
	writeJSON(rw, map[string]any{"status": "success", "data": data})
}

func promErr(rw http.ResponseWriter, code int, typ string) {
	writeJSONStatus(rw, code, map[string]any{"status": "error", "errorType": typ, "error": "bad request"})
}

func fnum(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// promHandler answers by metric name only. It ignores label matchers, regexp
// matchers, aggregations and functions, so a test against it cannot prove that
// a query selects the right series; selector correctness belongs to the
// query-builder unit tests.
func (w *World) promHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/query", func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if q == "" {
			promErr(rw, http.StatusBadRequest, "bad_data")
			return
		}
		at := float64(w.now().UnixNano()) / 1e9
		if t, err := strconv.ParseFloat(r.URL.Query().Get("time"), 64); err == nil {
			at = t
		}
		result := []map[string]any{}
		w.mu.Lock()
		for _, s := range w.answer(q) {
			if !s.stale {
				result = append(result, map[string]any{"metric": s.labels, "value": []any{at, fnum(s.value)}})
			}
		}
		w.mu.Unlock()
		promOK(rw, map[string]any{"resultType": "vector", "result": result})
	})
	mux.HandleFunc("GET /api/v1/query_range", func(rw http.ResponseWriter, r *http.Request) {
		qv := r.URL.Query()
		start, e1 := strconv.ParseFloat(qv.Get("start"), 64)
		end, e2 := strconv.ParseFloat(qv.Get("end"), 64)
		step, e3 := strconv.ParseFloat(qv.Get("step"), 64)
		if qv.Get("query") == "" || e1 != nil || e2 != nil || e3 != nil || step <= 0 || end < start {
			promErr(rw, http.StatusBadRequest, "bad_data")
			return
		}
		if (end-start)/step > 500 {
			step = (end - start) / 500
		}
		result := []map[string]any{}
		w.mu.Lock()
		oldest := float64(w.now().Add(-promRetention).Unix())
		for _, s := range w.answer(qv.Get("query")) {
			last := end
			if s.stale {
				last = start + (end-start)/2 // gone since the middle of the window
			}
			var pts [][]any
			for t := start; t <= last; t += step {
				if t >= oldest {
					pts = append(pts, []any{t, fnum(s.value)})
				}
			}
			if len(pts) > 0 { // a series with no points in the window is left out, as in Prometheus
				result = append(result, map[string]any{"metric": s.labels, "values": pts})
			}
		}
		w.mu.Unlock()
		promOK(rw, map[string]any{"resultType": "matrix", "result": result})
	})
	mux.HandleFunc("GET /api/v1/rules", func(rw http.ResponseWriter, r *http.Request) {
		promOK(rw, map[string]any{"groups": promRuleGroups})
	})
	mux.HandleFunc("GET /api/v1/targets", func(rw http.ResponseWriter, r *http.Request) {
		if s := r.URL.Query().Get("state"); s != "" && s != "active" { // absent means active, as in the real API
			promErr(rw, http.StatusBadRequest, "bad_data")
			return
		}
		active := []map[string]any{}
		w.mu.Lock()
		for _, t := range w.targets() {
			scrape := "http://" + t.hostPort + "/metrics"
			if t.pathQuery != "" {
				scrape = "http://" + t.hostPort + t.pathQuery
			}
			health, lastErr := "up", ""
			if !t.up {
				health = "down"
				lastErr = `Get "` + scrape + `": dial tcp 192.0.2.99:` + t.hostPort[strings.LastIndex(t.hostPort, ":")+1:] + `: connect: connection refused`
			}
			active = append(active, map[string]any{
				"discoveredLabels": map[string]string{}, "labels": map[string]string{"job": t.job, "instance": t.instanceLabel()},
				"scrapePool": t.job, "scrapeUrl": scrape, "globalUrl": scrape,
				"lastError": lastErr, "lastScrape": w.now().UTC().Format(time.RFC3339Nano), "health": health,
			})
		}
		w.mu.Unlock()
		promOK(rw, map[string]any{"activeTargets": active, "droppedTargets": []any{}})
	})
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == dockerSwitchPath {
			w.serveDockerSwitch(rw, r)
			return
		}
		if r.URL.Path == outagePath {
			w.serveOutage(rw, r)
			return
		}
		if w.promDown.Load() {
			dropConn(rw)
			return
		}
		mux.ServeHTTP(rw, r)
	})
}

// outagePath is the fake's test-only switch for a Prometheus outage: POST
// with down=1 to start one and down=0 to end it. While it lasts, every other
// request has its connection closed with no answer, as if nothing listened.
// No real Prometheus has this path and Lookout never calls it.
const outagePath = "/-/fake/outage"

func (w *World) serveOutage(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		rw.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Query().Get("down") {
	case "1":
		w.SetPromDown(true)
	case "0":
		w.SetPromDown(false)
	default:
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

// SetPromDown starts or ends a Prometheus outage (see outagePath).
func (w *World) SetPromDown(down bool) { w.promDown.Store(down) }

// dropConn closes the request's connection without writing a response.
func dropConn(rw http.ResponseWriter) {
	hj, ok := rw.(http.Hijacker)
	if !ok {
		rw.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.Close()
}

// promRuleGroups is the fake's rule file: two alerting rules, one scoped to
// the shop stack and one for the host, and one recording rule. Labels are
// operator config, so they are served as they are.
var promRuleGroups = []map[string]any{
	{"name": "shop", "file": "/etc/prometheus/rules/shop.yml", "interval": 60, "rules": []map[string]any{
		{
			"type": "alerting", "name": "ShopApiDown", "query": `up{compose_project="shop",job="shop-api"} == 0`,
			"duration": 300, "labels": map[string]string{"severity": "page", "team": "shop"},
			"annotations": map[string]string{"summary": "The shop API is down"},
			"state":       "inactive", "health": "ok", "alerts": []any{},
		},
		{
			"type": "recording", "name": "shop:http_requests:rate5m", "query": `sum(rate(http_requests_total{compose_project="shop"}[5m]))`,
			"labels": map[string]string{"team": "shop"}, "health": "ok",
		},
	}},
	{"name": "host", "file": "/etc/prometheus/rules/host.yml", "interval": 60, "rules": []map[string]any{
		{
			"type": "alerting", "name": "HostDiskFull", "query": `node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"} < 0.1`,
			"duration": 600, "labels": map[string]string{"severity": "warning"},
			"annotations": map[string]string{"summary": "The root filesystem is nearly full"},
			"state":       "inactive", "health": "ok", "alerts": []any{},
		},
	}},
}
