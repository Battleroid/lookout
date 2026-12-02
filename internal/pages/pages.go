// Package pages serves the host, stack and container pages: the read-only
// views of the inventory and its readings.
package pages

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/topology"
	"github.com/Battleroid/lookout/internal/web"
)

// InventoryReader is the inventory as the pages see it.
type InventoryReader interface {
	Snapshot() inventory.Snapshot
}

// Deps are the pages' dependencies.
type Deps struct {
	Render   *web.Renderer
	Errors   *web.ErrorPages
	Inv      InventoryReader
	Readings *readings.Reader // nil when Prometheus is not configured
	Grafana  *grafana.Links   // nil when Grafana is not configured; links are then ""
	Logs     *logs.Service    // nil when Loki is not configured
	// Silences and Rules list Alertmanager silences and Prometheus rules.
	// nil, not a typed nil pointer, when the source is not configured.
	Silences SilenceSource
	Rules    RuleSource
	// History is the change history; nil when it is not available, and the
	// History tab and /changes then show a Notice.
	History *history.Store
	// Shutdown is done when the server starts shutting down; open log tails
	// then end. nil: they end only with their request.
	Shutdown context.Context
	// Logs's activity is reported to LogsObs (internal/metrics); nil: not.
	LogsObs LogsObserver
}

// LogsObserver is told about the live log tails and refused log fetches.
type LogsObserver interface {
	TailOpened()
	TailClosed()
	LogsBusy() // a fetch was refused as busy
}

type noLogsObserver struct{}

func (noLogsObserver) TailOpened() {}
func (noLogsObserver) TailClosed() {}
func (noLogsObserver) LogsBusy()   {}

// Pages serves the pages.
type Pages struct {
	d     Deps
	tail  tailOptions
	tails *tailLimiter // per Pages, so each App counts its own tails
	// fetches holds a token per logs fetch in flight, at most maxFetches.
	fetches chan struct{}
	// rates looks up a stack's container log rates: d.Logs.ContainerRates,
	// which a test may replace.
	rates func(ctx context.Context, stack string, end time.Time) (map[string]logs.Rate, error)
	// alerts looks up silences and rules, cached.
	alerts *alertFetcher
	// now is the clock the Timeline's day headings use.
	now func() time.Time
}

// New builds the pages.
func New(d Deps) *Pages {
	if d.LogsObs == nil {
		d.LogsObs = noLogsObserver{}
	}
	return &Pages{d: d, tail: defaultTailOptions(), tails: newTailLimiter(), fetches: make(chan struct{}, maxFetches),
		rates: d.Logs.ContainerRates, alerts: newAlertFetcher(d.Silences, d.Rules, time.Now), now: time.Now}
}

// loadingRefresh is how often the loading page reloads itself, in seconds.
const loadingRefresh = 5

// Register adds the pages' routes and the logs and metrics APIs, all for signed-in readers.
func (p *Pages) Register(r *web.Router) {
	r.Handle(web.Route{Pattern: "GET /api/stacks/{name}/logs", Access: web.AccessReader, Handler: http.HandlerFunc(p.logsFetch)})
	r.Handle(web.Route{Pattern: "GET /api/stacks/{name}/logs/tail", Access: web.AccessReader, Handler: http.HandlerFunc(p.logsTail)})
	r.Handle(web.Route{Pattern: "GET /api/stacks/{name}/metrics", Access: web.AccessReader, Handler: http.HandlerFunc(p.metricsStackFetch)})
	r.Handle(web.Route{Pattern: "GET /api/stacks/{name}/c/{container}/metrics", Access: web.AccessReader, Handler: http.HandlerFunc(p.metricsContainerFetch)})
	r.Handle(web.Route{Pattern: "GET /api/search", Access: web.AccessReader, Handler: http.HandlerFunc(p.search)})
	r.Handle(web.Route{Pattern: "GET /{$}", Access: web.AccessReader, Handler: http.HandlerFunc(p.host)})
	r.Handle(web.Route{Pattern: "GET /alerts", Access: web.AccessReader, Handler: http.HandlerFunc(p.alertsPage)})
	r.Handle(web.Route{Pattern: "GET /changes", Access: web.AccessReader, Handler: http.HandlerFunc(p.changesPage)})
	r.Handle(web.Route{Pattern: "GET /stacks/{name}", Access: web.AccessReader, Handler: http.HandlerFunc(p.stack)})
	r.Handle(web.Route{Pattern: "GET /stacks/{name}/c/{container}", Access: web.AccessReader, Handler: http.HandlerFunc(p.container)})
}

// built returns the snapshot, or answers with the loading page and reports
// false while the first build has not finished.
func (p *Pages) built(w http.ResponseWriter, r *http.Request) (inventory.Snapshot, bool) {
	snap := p.d.Inv.Snapshot()
	if snap.BuiltAt.IsZero() {
		p.d.Render.Page(w, r, http.StatusOK, "pages/loading", web.View{Path: r.URL.Path, Refresh: loadingRefresh})
		return snap, false
	}
	return snap, true
}

func (p *Pages) host(w http.ResponseWriter, r *http.Request) {
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	// The last change times are looked up alongside the readings, never after.
	var last map[string]time.Time
	lastDone := make(chan struct{})
	go func() {
		defer close(lastDone)
		defer func() {
			if recover() != nil {
				last = nil
				slog.Error("pages: last change lookup panicked; the column shows dashes")
			}
		}()
		last = p.lastChanges(r.Context(), snap)
	}()
	hp := HostView(snap, p.d.Readings.Read(r.Context()))
	<-lastDone
	for i := range hp.Stacks {
		hp.Stacks[i].LastChange = last[hp.Stacks[i].Name]
	}
	hp.NodeURL, hp.SmartURL = p.dash(grafana.DashNode, nil), p.dash(grafana.DashSmart, nil)
	p.d.Render.Page(w, r, http.StatusOK, "pages/host", web.View{Path: r.URL.Path, Data: hp})
}

func (p *Pages) stack(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validStack(name) {
		p.d.Errors.NotFound(w, r)
		return
	}
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	rd := p.d.Readings.Read(r.Context())
	sp, found := StackView(snap, rd, name)
	if !found {
		p.d.Errors.NotFound(w, r)
		return
	}
	for i := range sp.Routes {
		if sp.Routes[i].Host != "" {
			sp.Routes[i].ProbeURL = p.dash(grafana.DashBlackbox, url.Values{"var-target": {"https://" + sp.Routes[i].Host + "/"}})
		}
	}
	hasLogs := name != inventory.UnmanagedStack
	now := time.Now()
	var rates map[string]logs.Rate // nil with Loki down or off: the logging diagram shows no rates
	var ad alertsData
	if hasLogs {
		// Silences and rules are looked up alongside Loki, never after it.
		alertsDone := make(chan struct{})
		go func() {
			defer close(alertsDone)
			defer func() {
				if recover() != nil {
					slog.Error("pages: alerts lookup panicked; the Alerts tab has no silences or rules")
				}
			}()
			ad = p.alerts.get(r.Context())
		}()
		// The container rates and the error tile are fetched together, so a
		// stalled Loki holds the page for one Loki timeout, not two.
		ratesDone := make(chan struct{})
		go func() {
			defer close(ratesDone)
			// A panic here would end the process: it isn't the handler's
			// goroutine, so the router's recovery can't see it. The page
			// then draws without rates.
			defer func() {
				if recover() != nil {
					rates = nil
					slog.Error("pages: container log rates lookup panicked; the logging diagram has no rates")
				}
			}()
			if m, err := p.rates(r.Context(), name, now); err == nil {
				rates = m
			}
		}()
		sp.Tiles = append(sp.Tiles, p.errorRateTile(r.Context(), name))
		<-ratesDone
		<-alertsDone
	}
	sv := stackView{
		StackPage: sp, Crumbs: stackCrumbs(name, ""), Down: downSources(snap, rd),
		Logs: hasLogs, GrafanaBase: p.d.Grafana.Base(),
		Metrics: hasLogs, Charts: stackChartSlots, Targets: p.targetRows(sp.Stack.Targets), TargetsDown: promDown(snap, rd),
		MetricsOff: p.d.Readings == nil, LogsOff: p.d.Logs == nil,
		Diagrams: hasLogs, Alerts: hasLogs, History: hasLogs,
	}
	if hasLogs {
		sv.TrafficGraph = topology.Traffic(sp.Stack, rd)
		sv.LoggingGraph = topology.Logging(sp.Stack, rates)
		sv.StorageGraph = topology.Storage(sp.Stack, rd, now)
		sv.AlertsView = StackAlerts(sp.Stack, ad.Silences, ad.Rules).withSources(ad)
		sv.HistoryView = p.stackHistory(r.Context(), name)
	}
	p.d.Render.Page(w, r, http.StatusOK, "pages/stack", web.View{Title: name, Path: r.URL.Path, Data: sv})
}

// targetRows adds each target's Explore link: its up series over the last hour.
func (p *Pages) targetRows(targets []inventory.MetricTarget) []TargetRow {
	now := time.Now()
	rows := make([]TargetRow, len(targets))
	for i, t := range targets {
		expr := fmt.Sprintf("up{job=%s,instance=%s}", httpx.QuoteLabel(t.Job), httpx.QuoteLabel(t.Instance))
		rows[i] = TargetRow{MetricTarget: t, Explore: p.d.Grafana.ExplorePrometheus(expr, now.Add(-time.Hour), now)}
	}
	return rows
}

// errorRateTile is the stack's "Log errors / min" tile. It shows a dash when
// Loki is not configured (saying so) or does not answer.
func (p *Pages) errorRateTile(ctx context.Context, stack string) StackTile {
	t := StackTile{Label: "Log errors / min", Text: "—"}
	if p.d.Logs == nil {
		t.Note = msgLogsOff
		return t
	}
	if ser, err := p.d.Logs.ErrorRate(ctx, stack, time.Now()); err == nil {
		t.Text, t.Series = "", ser
	}
	return t
}

// alertsPage is /alerts: firing and suppressed alerts from the snapshot, with
// the silences and rules the sources give.
func (p *Pages) alertsPage(w http.ResponseWriter, r *http.Request) {
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	// Silences and rules are looked up alongside the readings, never after
	// them, so the page waits for one lookup timeout, not two.
	var ad alertsData
	alertsDone := make(chan struct{})
	go func() {
		defer close(alertsDone)
		defer func() {
			if recover() != nil {
				ad = alertsData{}
				slog.Error("pages: alerts lookup panicked; /alerts has no silences or rules")
			}
		}()
		ad = p.alerts.get(r.Context())
	}()
	rd := p.d.Readings.Read(r.Context())
	<-alertsDone
	v := HostAlerts(snap, ad.Silences, ad.Rules).withSources(ad)
	p.d.Render.Page(w, r, http.StatusOK, "pages/alerts", web.View{Title: "Alerts", Path: r.URL.Path, Data: alertsView{AlertsView: v, Host: true, Down: downSources(snap, rd)}})
}

func (p *Pages) container(w http.ResponseWriter, r *http.Request) {
	name, cname := r.PathValue("name"), r.PathValue("container")
	if !validStack(name) || !inventory.ValidContainerName(cname) {
		p.d.Errors.NotFound(w, r)
		return
	}
	snap, ok := p.built(w, r)
	if !ok {
		return
	}
	rd := p.d.Readings.Read(r.Context())
	cp, found := ContainerView(snap, rd, name, cname)
	if !found {
		p.d.Errors.NotFound(w, r)
		return
	}
	p.d.Render.Page(w, r, http.StatusOK, "pages/container", web.View{Title: cname, Path: r.URL.Path, Data: containerView{
		ContainerPage: cp, GrafanaURL: p.dash(grafana.DashCadvisor, url.Values{"var-container": {cname}}), Crumbs: stackCrumbs(name, cname), Down: downSources(snap, rd),
		Metrics: name != inventory.UnmanagedStack, MetricsOff: p.d.Readings == nil, Charts: containerChartSlots,
	}})
}

// validStack accepts a compose stack name or the _unmanaged pseudo-stack.
func validStack(name string) bool {
	return name == inventory.UnmanagedStack || inventory.ValidStackName(name)
}

// dash is the Grafana dashboard link for the last hour, or "" without Grafana.
func (p *Pages) dash(uid string, vars url.Values) string {
	now := time.Now()
	return p.d.Grafana.Dashboard(uid, vars, now.Add(-time.Hour), now)
}
