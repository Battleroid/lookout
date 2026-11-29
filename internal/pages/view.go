package pages

import (
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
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
}

// containerView is the container template's data: the page and its frame.
type containerView struct {
	ContainerPage
	GrafanaURL string // Grafana cadvisor dashboard for the container, "" without Grafana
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
