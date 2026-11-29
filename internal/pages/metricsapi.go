package pages

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/web"
)

const msgNoContainer = "No such container."

type metricsSeries struct {
	Name   string       `json:"name"`
	Points [][2]float64 `json:"points"`
}

type metricsChart struct {
	ID      string          `json:"id"`
	Title   string          `json:"title"`
	Unit    string          `json:"unit"`
	Series  []metricsSeries `json:"series"`
	More    int             `json:"more"`
	Limit   *float64        `json:"limit"`
	Grafana string          `json:"grafana"`
}

type metricsWindow struct {
	From int64 `json:"from"` // unix ms
	To   int64 `json:"to"`   // unix ms
	Step int64 `json:"step"` // seconds
}

type metricsResponse struct {
	Charts   []metricsChart `json:"charts"`
	Problems []string       `json:"problems"`
	Window   metricsWindow  `json:"window"`
}

// grafanaFormat maps a chart ID to the Grafana format string of its series.
// A chart of two series (network, block i/o) links its first, receive or
// read: PromQL's "or" would drop the second, whose labels equal the first's.
var grafanaFormat = map[string]string{
	"cpu":      readings.GrafanaCPU,
	"memory":   readings.GrafanaMem,
	"network":  readings.GrafanaNetRx,
	"blockio":  readings.GrafanaDiskRead,
	"requests": readings.GrafanaRequests,
	"status":   readings.GrafanaStatus,
}

// hostCharts are the charts matched on route hosts, not container names.
var hostCharts = map[string]bool{"requests": true, "status": true}

// matcher is the quoted regexp for a label matcher: each value through
// regexp.QuoteMeta, joined with "|", the whole through httpx.QuoteLabel. It
// is "" for no values, which gets no link rather than =~"". It only ever
// goes into a Grafana URL, never to Prometheus.
func matcher(values []string) string {
	if len(values) == 0 {
		return ""
	}
	q := make([]string, len(values))
	for i, v := range values {
		q[i] = regexp.QuoteMeta(v)
	}
	return httpx.QuoteLabel(strings.Join(q, "|"))
}

// chartLink is the Grafana Explore link for chart id, or "".
func (p *Pages) chartLink(id, names, hosts string, w readings.Window) string {
	format, ok := grafanaFormat[id]
	if !ok {
		return ""
	}
	m := names
	if hostCharts[id] {
		m = hosts
	}
	if m == "" {
		return ""
	}
	return p.d.Grafana.ExplorePrometheus(fmt.Sprintf(format, m), w.From, w.To)
}

// stackHosts are the stack's route hosts as readings keys them (ASCII
// lowercase), sorted and deduplicated; a host with no key is left out.
func stackHosts(st inventory.Stack) []string {
	seen := map[string]bool{}
	var out []string
	for _, rt := range st.Routes {
		if k, ok := readings.HostKey(rt.FQDN); ok && k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// metricsStack finds the stack named in the path. It answers 404 for an
// invalid or unknown stack, and for _unmanaged, which has no stack charts.
func (p *Pages) metricsStack(w http.ResponseWriter, r *http.Request) (inventory.Stack, bool) {
	name := r.PathValue("name")
	if inventory.ValidStackName(name) {
		if st, ok := p.d.Inv.Snapshot().Stack(name); ok {
			return st, true
		}
	}
	web.APIError(w, http.StatusNotFound, "not_found", msgNoStack)
	return inventory.Stack{}, false
}

func (p *Pages) metricsWindow(w http.ResponseWriter, r *http.Request) (readings.Window, bool) {
	win, err := readings.ParseWindow(r.URL.Query().Get("from"), r.URL.Query().Get("to"), p.tail.now())
	if err != nil {
		web.APIError(w, http.StatusBadRequest, "bad_window", msgBadWindow)
		return win, false
	}
	return win, true
}

func (p *Pages) metricsReply(w http.ResponseWriter, charts []readings.Chart, problems []string, win readings.Window, names, hosts []string) {
	nm, hm := matcher(names), matcher(hosts)
	out := metricsResponse{
		Charts:   make([]metricsChart, 0, len(charts)),
		Problems: problems,
		Window:   metricsWindow{From: win.From.UnixMilli(), To: win.To.UnixMilli(), Step: int64(win.Step / time.Second)},
	}
	if out.Problems == nil {
		out.Problems = []string{}
	}
	for _, c := range charts {
		mc := metricsChart{ID: c.ID, Title: c.Title, Unit: c.Unit, More: c.More, Limit: c.Limit,
			Series: make([]metricsSeries, len(c.Series)), Grafana: p.chartLink(c.ID, nm, hm, win)}
		for i, s := range c.Series {
			pts := s.Points
			if pts == nil {
				pts = [][2]float64{}
			}
			mc.Series[i] = metricsSeries{Name: s.Name, Points: pts}
		}
		out.Charts = append(out.Charts, mc)
	}
	web.JSON(w, http.StatusOK, out)
}

// metricsStackFetch answers GET /api/stacks/{name}/metrics.
func (p *Pages) metricsStackFetch(w http.ResponseWriter, r *http.Request) {
	st, ok := p.metricsStack(w, r)
	if !ok {
		return
	}
	win, ok := p.metricsWindow(w, r)
	if !ok {
		return
	}
	names := make([]string, 0, len(st.Containers))
	for _, c := range st.Containers {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	charts, problems := p.d.Readings.StackCharts(r.Context(), st, win)
	p.metricsReply(w, charts, problems, win, names, stackHosts(st))
}

// metricsContainerFetch answers GET /api/stacks/{name}/c/{container}/metrics.
func (p *Pages) metricsContainerFetch(w http.ResponseWriter, r *http.Request) {
	st, ok := p.metricsStack(w, r)
	if !ok {
		return
	}
	cname := r.PathValue("container")
	var c inventory.Container
	found := false
	for _, sc := range st.Containers {
		if sc.Name == cname {
			c, found = sc, true
			break
		}
	}
	if !found {
		web.APIError(w, http.StatusNotFound, "not_found", msgNoContainer)
		return
	}
	win, ok := p.metricsWindow(w, r)
	if !ok {
		return
	}
	charts, problems := p.d.Readings.ContainerCharts(r.Context(), c, win)
	p.metricsReply(w, charts, problems, win, []string{c.Name}, nil)
}
