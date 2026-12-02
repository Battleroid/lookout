// Package metrics defines the Prometheus metrics Lookout serves on the
// internal listener at /metrics.
//
// It is a leaf package: it imports only the standard library and
// client_golang, because the packages that report into it (inventory,
// history, pages, web) must not import each other through it. Each of them
// declares the func or one-method interface it needs, and internal/app wires
// a *Metrics into them.
//
// Every label value comes from a fixed set: the caller's registered route
// patterns, the inventory's source names, history's kinds, a fixed list of
// methods and the status class. Anything else is recorded as "other". No
// series carries a path, a stack or container name, a user or a token.
package metrics

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Other is the label value for anything outside a fixed set.
const Other = "other"

var (
	methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	classes = []string{"1xx", "2xx", "3xx", "4xx", "5xx"}
)

// BuildInfo labels lookout_build_info.
type BuildInfo struct{ Version, Commit string }

// Metrics holds the registry and the collectors. A nil *Metrics records
// nothing, so packages and tests can leave it unset.
type Metrics struct {
	reg *prometheus.Registry

	sources, kinds []string

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	builds       *prometheus.CounterVec
	buildTime    prometheus.Histogram
	stacks       prometheus.Gauge
	containers   prometheus.Gauge
	sourceUp     *prometheus.GaugeVec
	histEvents   *prometheus.CounterVec
	histSupp     prometheus.Counter
	histErrs     prometheus.Counter
	tails        prometheus.Gauge
	logsBusy     prometheus.Counter
}

// New returns Metrics on their own registry (not the global one), with the Go
// runtime and process collectors. sources and kinds are the fixed label sets
// of lookout_source_up and lookout_history_events_total.
func New(info BuildInfo, sources, kinds []string) *Metrics {
	m := &Metrics{
		reg:     prometheus.NewRegistry(),
		sources: slices.Clone(sources),
		kinds:   slices.Clone(kinds),
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "lookout_http_requests_total", Help: "HTTP requests on the app listener by route pattern, method and status class.",
		}, []string{"route", "method", "class"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "lookout_http_request_duration_seconds", Help: "HTTP request duration by route pattern.", Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		builds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "lookout_inventory_builds_total", Help: "Inventory builds by result; error means a source failed during the build.",
		}, []string{"result"}),
		buildTime: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "lookout_inventory_build_duration_seconds", Help: "Inventory build duration.", Buckets: prometheus.DefBuckets,
		}),
		stacks: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "lookout_inventory_stacks", Help: "Compose stacks in the latest build.",
		}),
		containers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "lookout_inventory_containers", Help: "Containers in the latest build.",
		}),
		sourceUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "lookout_source_up", Help: "1 when an enabled source is ok, 0 when it is down. Disabled sources are absent.",
		}, []string{"source"}),
		histEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "lookout_history_events_total", Help: "Change history events written, by kind.",
		}, []string{"kind"}),
		histSupp: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "lookout_history_suppressed_total", Help: "Change history events dropped by the rate caps.",
		}),
		histErrs: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "lookout_history_apply_errors_total", Help: "Builds the change history failed to apply.",
		}),
		tails: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "lookout_logs_tails_active", Help: "Open live log tails.",
		}),
		logsBusy: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "lookout_logs_busy_total", Help: "Log fetches refused because too many were in flight.",
		}),
	}
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "lookout_build_info", Help: "Always 1; the labels carry the build.",
	}, []string{"version", "commit"})
	build.WithLabelValues(info.Version, info.Commit).Set(1)
	m.reg.MustRegister(
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		build, m.httpRequests, m.httpDuration, m.builds, m.buildTime, m.stacks, m.containers, m.sourceUp,
		m.histEvents, m.histSupp, m.histErrs, m.tails, m.logsBusy,
	)
	// Series with a fixed set exist from the start, at zero.
	for _, r := range []string{"ok", "error"} {
		m.builds.WithLabelValues(r)
	}
	for _, k := range append(slices.Clone(m.kinds), Other) {
		m.histEvents.WithLabelValues(k)
	}
	return m
}

func oneOf(v string, set []string) string {
	if slices.Contains(set, v) {
		return v
	}
	return Other
}

// ObserveHTTP records one request. route is the router's registered pattern
// (or "other" when none matched; it comes from code, never from the URL). An
// unknown method is "other", and status is reduced to its class.
func (m *Metrics) ObserveHTTP(route, method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = Other
	}
	class := Other
	if status >= 100 && status < 600 {
		class = strconv.Itoa(status/100) + "xx"
	}
	m.httpRequests.WithLabelValues(route, oneOf(method, methods), oneOf(class, classes)).Inc()
	m.httpDuration.WithLabelValues(route).Observe(d.Seconds())
}

// ObserveBuild records one inventory build.
func (m *Metrics) ObserveBuild(d time.Duration, ok bool) {
	if m == nil {
		return
	}
	result := "ok"
	if !ok {
		result = "error"
	}
	m.builds.WithLabelValues(result).Inc()
	m.buildTime.Observe(d.Seconds())
}

// SetInventory sets the stack and container counts of the latest build.
func (m *Metrics) SetInventory(stacks, containers int) {
	if m == nil {
		return
	}
	m.stacks.Set(float64(stacks))
	m.containers.Set(float64(containers))
}

// SetSources replaces lookout_source_up: true is 1, false is 0. Pass the
// enabled sources only; a disabled one is then absent. A name outside the
// fixed set is ignored.
func (m *Metrics) SetSources(up map[string]bool) {
	if m == nil {
		return
	}
	m.sourceUp.Reset()
	for name, ok := range up {
		if !slices.Contains(m.sources, name) {
			continue
		}
		v := 0.0
		if ok {
			v = 1
		}
		m.sourceUp.WithLabelValues(name).Set(v)
	}
}

// HistoryEvents counts n written change events of kind.
func (m *Metrics) HistoryEvents(kind string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.histEvents.WithLabelValues(oneOf(kind, m.kinds)).Add(float64(n))
}

// HistorySuppressed counts n events dropped by the history caps.
func (m *Metrics) HistorySuppressed(n int) {
	if m == nil || n <= 0 {
		return
	}
	m.histSupp.Add(float64(n))
}

// HistoryApplyError counts a build the history failed to apply.
func (m *Metrics) HistoryApplyError() {
	if m == nil {
		return
	}
	m.histErrs.Inc()
}

// TailOpened and TailClosed track the open live log tails.
func (m *Metrics) TailOpened() {
	if m != nil {
		m.tails.Inc()
	}
}

// TailClosed pairs with TailOpened.
func (m *Metrics) TailClosed() {
	if m != nil {
		m.tails.Dec()
	}
}

// LogsBusy counts a log fetch refused as busy.
func (m *Metrics) LogsBusy() {
	if m != nil {
		m.logsBusy.Inc()
	}
}
