package pages

import (
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/topology"
)

// Crumb is one step of a breadcrumb trail. The last has no Href.
type Crumb struct{ Label, Href string }

// stackView is the stack template's data: the page and its frame.
type stackView struct {
	StackPage
	Crumbs []Crumb
	Down   []DownSource
	// Logs is whether the page has a Logs tab: every stack but _unmanaged.
	Logs bool
	// GrafanaBase is the Grafana base URL for the logs island, "" without Grafana.
	GrafanaBase string
	// Metrics is whether the page has a Metrics tab: every stack but _unmanaged.
	Metrics bool
	// Charts are the figures of the Metrics tab, one per chart the API can return.
	Charts []ChartSlot
	// Targets are the stack's scrape targets, each with its Explore link.
	Targets []TargetRow
	// TargetsDown says Prometheus is unreachable, so the targets are unknown.
	TargetsDown bool
	// MetricsOff and LogsOff say Prometheus or Loki is not configured: the
	// tab then says so instead of loading its island.
	MetricsOff bool
	LogsOff    bool
	// Diagrams is whether the page has a Diagrams tab: every stack but
	// _unmanaged. TrafficGraph, LoggingGraph and StorageGraph are its laid-out graphs.
	Diagrams     bool
	TrafficGraph topology.Graph
	LoggingGraph topology.Graph
	StorageGraph topology.Graph
	// Alerts is whether the page has an Alerts tab: every stack but
	// _unmanaged. AlertsView is its content.
	Alerts     bool
	AlertsView AlertsView
	// History is whether the page has a History tab, with HistoryView its
	// content: every stack but _unmanaged.
	History     bool
	HistoryView HistoryView
}

// alertsView is the /alerts template's data. Host adds the Stack column.
type alertsView struct {
	AlertsView
	Host bool
	Down []DownSource
}

// containerView is the container template's data: the page and its frame.
type containerView struct {
	ContainerPage
	GrafanaURL string // Grafana cadvisor dashboard for the container, "" without Grafana
	// Metrics is whether the page has a Metrics section: not for _unmanaged,
	// whose metrics API answers 404.
	Metrics bool
	// MetricsOff says Prometheus is not configured: the section says so
	// instead of loading its island.
	MetricsOff bool
	Charts     []ChartSlot
	Crumbs     []Crumb
	Down       []DownSource
}

// stackCrumbs is the trail to a stack, or to one of its containers.
func stackCrumbs(stack, container string) []Crumb {
	if container == "" {
		return []Crumb{{"Stacks", "/"}, {stack, ""}}
	}
	return []Crumb{{"Stacks", "/"}, {stack, "/stacks/" + stack}, {container, ""}}
}

// DownSource is a source that is down. Stale marks the one whose data the
// page still shows from before it went down: Docker's.
type DownSource struct {
	inventory.SourceStatus
	Stale bool
}

// downSources lists the sources a snapshot reports down, in order. While the
// metrics notice is up (r is disabled or has problems), the Prometheus-backed
// sources are left out: one outage gets one notice.
func downSources(snap inventory.Snapshot, r readings.Readings) []DownSource {
	metricsNotice := len(metricsNotices(r)) > 0
	var out []DownSource
	for _, st := range snap.Sources {
		if st.State != inventory.StateDown {
			continue
		}
		if metricsNotice && (st.Name == inventory.NamePrometheus || st.Name == inventory.NameDatasets) {
			continue
		}
		out = append(out, DownSource{SourceStatus: st, Stale: st.Name == inventory.NameDocker})
	}
	return out
}

// promDown reports whether Prometheus is unreachable: the inventory's
// Prometheus source is down, or it answered none of the readings.
func promDown(snap inventory.Snapshot, r readings.Readings) bool {
	for _, st := range snap.Sources {
		if st.Name == inventory.NamePrometheus && st.State == inventory.StateDown {
			return true
		}
	}
	return r.Unreachable()
}

// ChartSlot is one chart's figure as the page renders it before any data
// arrives. ID is the chart ID the metrics API answers with.
type ChartSlot struct{ ID, Title, Unit string }

// stackChartSlots and containerChartSlots mirror the chart IDs of
// readings.StackCharts and readings.ContainerCharts. A chart the API leaves
// out shows its empty state.
var (
	containerChartSlots = []ChartSlot{
		{"cpu", "CPU", "cores"}, {"memory", "Memory", "bytes"},
		{"network", "Network", "bytes/s"}, {"blockio", "Block I/O", "bytes/s"},
	}
	stackChartSlots = append(append([]ChartSlot(nil), containerChartSlots...),
		ChartSlot{"requests", "Requests", "req/s"}, ChartSlot{"status", "Status codes", "req/s"})
)

// TargetRow is one scrape target of the stack. Explore is the Grafana Explore
// link for its up series, "" without Grafana.
type TargetRow struct {
	inventory.MetricTarget
	Explore string
}
