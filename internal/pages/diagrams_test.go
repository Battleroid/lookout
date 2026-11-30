package pages_test

import (
	"context"
	"errors"
	"html"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/loki"
	"github.com/Battleroid/lookout/internal/sources/prom"
	"github.com/Battleroid/lookout/internal/web"
)

// failProm is a Prometheus that answers nothing.
type failProm struct{}

func (failProm) Query(context.Context, string, time.Time) (prom.Vector, error) {
	return prom.Vector{}, errors.New("prom: down")
}

func (failProm) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) (prom.Matrix, error) {
	return prom.Matrix{}, errors.New("prom: down")
}

// newSnapRouter serves the pages over snap, with Prometheus api (nil: not
// configured) and no Loki.
func newSnapRouter(t *testing.T, snap inventory.Snapshot, api readings.PromAPI) *web.Router {
	t.Helper()
	return newSnapRouterLoki(t, snap, api, nil)
}

// newSnapRouterLoki is newSnapRouter with Loki lk (nil: not configured); each
// opt then adjusts the pages before they are registered.
func newSnapRouterLoki(t *testing.T, snap inventory.Snapshot, api readings.PromAPI, lk logs.LokiAPI, opts ...func(*pages.Pages)) *web.Router {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	assets, err := web.NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		t.Fatal(err)
	}
	errs := &web.ErrorPages{R: rd}
	rt := web.NewRouter(log, "", false, web.RouterOptions{CSRF: web.NewCSRF([]byte(strings.Repeat("k", 32)))})
	rt.SetErrorPages(errs)
	rt.SetAuthenticator(sessionAuthn{})
	var rdr *readings.Reader
	if api != nil {
		if rdr, err = readings.New(api, "", time.Now, nil); err != nil {
			t.Fatal(err)
		}
	}
	var svc *logs.Service
	if lk != nil {
		svc = logs.New(lk, time.Now)
	}
	p := pages.New(pages.Deps{Render: rd, Errors: errs, Inv: snapInv{snap}, Readings: rdr, Logs: svc})
	for _, o := range opts {
		o(p)
	}
	p.Register(rt)
	return rt
}

const hostileFQDN = "<img>.crowd.example.com"

// diagramSnap is a stack shaped like the crowd stack: containers, a hostile
// route host, a depends_on edge, mounts with a dataset and a volume.
func diagramSnap() inventory.Snapshot {
	return inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks: []inventory.Stack{{
			Name: "crowd",
			Containers: []inventory.Container{
				{Name: "crowd-web", Service: "web", DependsOn: []string{"api"}},
				{Name: "crowd-api", Service: "api"},
			},
			Routes: []inventory.Route{
				{FQDN: hostileFQDN, Path: "/", Exposure: "public", Container: "crowd-web", Upstream: "crowd-web:8080"},
				{FQDN: "lan.crowd.example.com", Path: "/", Exposure: "lan_only", Container: "crowd-api", Upstream: "crowd-api:8081"},
			},
			Mounts: []inventory.MountRef{
				{Container: "crowd-api", Type: "bind", Source: "/srv/crowd/data", Destination: "/data", RW: true, Dataset: "tank/crowd"},
				{Container: "crowd-web", Type: "volume", Source: "crowd_cache", Volume: "crowd_cache", Destination: "/cache", RW: true},
			},
		}, {Name: "odd", Containers: []inventory.Container{{Name: "odd-web", Service: "web"}},
			Routes: []inventory.Route{{FQDN: "odd.example.com", Path: "/", Container: "odd-web"}}},
			{Name: "bare", Containers: []inventory.Container{{Name: "bare-one", Service: "one"}}}},
		Unmanaged: []inventory.Container{{Name: "loose-one"}},
	}
}

var (
	nodeRE    = regexp.MustCompile(`<div class="pb-node"[^>]*>`)
	dataIDRE  = regexp.MustCompile(`data-id="([^"]*)"`)
	safeIDRE  = regexp.MustCompile(`^n[0-9a-f]{12}$`)
	styleRE   = regexp.MustCompile(`data-style="([^"]*)"`)
	styleOKRE = regexp.MustCompile(`^(left|top|width|height|min-width):\d+px(;(left|top|width|height|min-width):\d+px)*$`)
	edgeLIRE  = regexp.MustCompile(`<li data-from="([^"]*)" data-to="([^"]*)" data-state="([^"]*)">([^<]*)</li>`)
)

func diagramsPage(t *testing.T, snap inventory.Snapshot, api readings.PromAPI, stack string) string {
	t.Helper()
	rec := apiGet(newSnapRouter(t, snap, api), "/stacks/"+stack, "")
	if rec.Code != 200 {
		t.Fatalf("%s: %d", stack, rec.Code)
	}
	return rec.Body.String()
}

func TestStackDiagramsPanel(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "crowd")
	for _, want := range []string{`id="tab-diagrams"`, `id="panel-diagrams"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if i, j, k := strings.Index(body, `id="tab-metrics"`), strings.Index(body, `id="tab-diagrams"`), strings.Index(body, `id="tab-networks"`); i > j || j > k {
		t.Errorf("Diagrams tab is not between Metrics and Networks")
	}
	for _, p := range []string{"traffic", "logging", "storage"} {
		if n := strings.Count(body, `data-diagram="`+p+`"`); n != 1 {
			t.Errorf("%s: %d diagrams", p, n)
		}
	}
	nodes := nodeRE.FindAllString(body, -1)
	// traffic: 2 containers + Caddy, Internet, Router, LAN, 2 routes = 8;
	// logging: 7 pipeline + 2 containers = 9; storage: 2 containers, path,
	// volume, dataset, pool = 6.
	if len(nodes) != 8+9+6 {
		t.Errorf("%d nodes, want 23", len(nodes))
	}
	for _, n := range nodes {
		m := dataIDRE.FindStringSubmatch(n)
		if m == nil || !safeIDRE.MatchString(m[1]) {
			t.Errorf("node id in %q", n)
		}
	}
	if n := strings.Count(body, `<ul hidden data-edges>`); n != 3 {
		t.Errorf("%d edge lists, want 3", n)
	}
	for _, e := range edgeLIRE.FindAllStringSubmatch(body, -1) {
		if !safeIDRE.MatchString(e[1]) || !safeIDRE.MatchString(e[2]) {
			t.Errorf("edge ids %q %q", e[1], e[2])
		}
		switch e[3] {
		case "", "active", "async", "down":
		default:
			t.Errorf("edge state %q", e[3])
		}
	}
	for _, want := range []string{`pb-icon--cloud`, `pb-icon--network`, `pb-icon--lock`, `pb-icon--link`, `pb-icon--folder`, `pb-icon--database`, `pb-icon--activity`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s icon", want)
		}
	}
	// Traffic mixes the request path with a dependency, logging the request
	// and alert paths; storage has plain mount edges only, so no legend.
	if n := strings.Count(body, `class="pb-legend"`); n != 2 {
		t.Errorf("%d legends, want traffic and logging", n)
	}
	for _, want := range []string{">depends on</span>", ">log path</span>", ">alert path</span>"} {
		if !strings.Contains(body, want) {
			t.Errorf("no legend entry %s", want)
		}
	}
	if !strings.Contains(body, `href="/stacks/crowd/c/crowd-web"`) {
		t.Errorf("no container link")
	}
}

func TestDiagramsDataStyleNumeric(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "crowd")
	// Only diagram and node attributes: other panels may carry their own.
	panel := body[strings.Index(body, `id="panel-diagrams"`):]
	panel = panel[:strings.Index(panel, `id="panel-networks"`)]
	ms := styleRE.FindAllStringSubmatch(panel, -1)
	if len(ms) != 3+23 {
		t.Errorf("%d data-style attributes, want 26", len(ms))
	}
	for _, m := range ms {
		if !styleOKRE.MatchString(m[1]) {
			t.Errorf("data-style %q", m[1])
		}
	}
	if strings.Contains(panel, ` style=`) {
		t.Errorf("inline style in the panel")
	}
}

func TestDiagramsHostileText(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "crowd")
	if strings.Contains(body, "<img>") {
		t.Errorf("unescaped hostile host")
	}
	if !strings.Contains(body, html.EscapeString(hostileFQDN)) && !strings.Contains(body, "&lt;img&gt;.crowd.example.com") {
		t.Errorf("hostile host does not appear as text")
	}
	panel := body[strings.Index(body, `id="panel-diagrams"`):]
	panel = panel[:strings.Index(panel, `id="panel-networks"`)]
	if !strings.Contains(panel, `<span class="pb-node__name pb-truncate" title="&lt;img&gt;.crowd.example.com">&lt;img&gt;.crowd.example.com</span>`) {
		t.Errorf("hostile host is not escaped text, and an escaped title, in a node name")
	}
}

func TestDiagramsUnmanaged(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "_unmanaged")
	if strings.Contains(body, "tab-diagrams") || strings.Contains(body, "panel-diagrams") {
		t.Errorf("_unmanaged has a Diagrams tab")
	}
}

func TestDiagramsDegraded(t *testing.T) {
	snap := inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks: []inventory.Stack{{
			Name:       "plain",
			Containers: []inventory.Container{{Name: "plain-web", Service: "web"}},
			Routes:     []inventory.Route{{FQDN: "plain.example.com", Path: "/", Exposure: "public", Container: "plain-web"}},
			Mounts:     []inventory.MountRef{{Container: "plain-web", Type: "bind", Source: "/srv/plain", Destination: "/data", Dataset: "tank/plain"}},
		}},
	}
	body := diagramsPage(t, snap, failProm{}, "plain")
	edges := edgeLIRE.FindAllStringSubmatch(body, -1)
	if len(edges) == 0 {
		t.Fatalf("no edges")
	}
	for _, e := range edges {
		if e[4] != "" && !strings.HasPrefix(e[4], "rw /") && !strings.HasPrefix(e[4], "ro /") {
			// The mount edges carry their mode and destination, not a reading.
			t.Errorf("edge label %q with Prometheus and Loki down", e[4])
		}
		if strings.Contains(e[4], "req/s") || strings.Contains(e[4], "lines/min") {
			t.Errorf("reading label %q", e[4])
		}
	}
	if strings.Contains(diagramsPanel(body), "/min") {
		t.Errorf("a log rate with Loki not configured")
	}
	// Without Prometheus configured at all, too.
	body = diagramsPage(t, snap, nil, "plain")
	if strings.Contains(body, "req/s") || strings.Contains(body, "lines/min") {
		t.Errorf("reading label without sources")
	}
}

func TestDiagramsEmptyStates(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "bare")
	if !strings.Contains(body, "No mounts.") || !strings.Contains(body, "No routes point at this stack.") {
		t.Errorf("empty states missing")
	}
	if n := strings.Count(body, `data-diagram="`); n != 2 {
		t.Errorf("%d diagrams, want traffic and logging", n)
	}
}

func TestDiagramsLegend(t *testing.T) {
	// An unknown exposure draws a dashed edge, named "unknown", beside the
	// request path.
	body := diagramsPage(t, diagramSnap(), nil, "odd")
	for _, want := range []string{`<div class="pb-legend">`, "request path", ">unknown</span>", `data-state="async"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "failing") {
		t.Errorf("legend names a state no edge has")
	}
}

// probeProm is a Prometheus whose only series is a failing blackbox probe of
// lan.crowd.example.com; every other query answers empty.
type probeProm struct{}

func (probeProm) Query(_ context.Context, q string, _ time.Time) (prom.Vector, error) {
	if q == "probe_success" {
		return prom.Vector{Samples: []prom.Sample{{Metric: map[string]string{"instance": "https://lan.crowd.example.com/"}, Value: 0}}}, nil
	}
	return prom.Vector{}, nil
}

func (probeProm) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) (prom.Matrix, error) {
	return prom.Matrix{}, nil
}

var downNodeRE = regexp.MustCompile(`<div class="pb-node"[^>]*data-status="down"[^>]*>.*?</div>`)

func TestDiagramsDownNodeDot(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), probeProm{}, "crowd")
	nodes := downNodeRE.FindAllString(body, -1)
	if len(nodes) != 1 {
		t.Fatalf("%d down nodes, want 1", len(nodes))
	}
	n := nodes[0]
	if !strings.Contains(n, "lan.crowd.example.com") {
		t.Errorf("down node is not the probed route: %s", n)
	}
	if !strings.Contains(n, `<span class="pb-dot" data-status="down" aria-hidden="true"></span><span class="pb-sr">down</span>`) {
		t.Errorf("down node lacks the dot and its word: %s", n)
	}
	if !strings.Contains(body, `data-state="down"`) {
		t.Errorf("no down edge to the failing route")
	}
	if strings.Count(body, `class="pb-dot" data-status="down"`) != 1 {
		t.Errorf("a dot on a node that is not down")
	}
}

func TestDiagramsHeadingOrder(t *testing.T) {
	body := diagramsPage(t, diagramSnap(), nil, "bare")
	panel := body[strings.Index(body, `id="panel-diagrams"`):]
	panel = panel[:strings.Index(panel, `id="panel-networks"`)]
	// Card titles sit under the page's h1, as on the other tabs; the
	// storage card's EmptyState title sits under its card title.
	if n := strings.Count(panel, `<h2 class="pb-card__title"`); n != 3 {
		t.Errorf("%d h2 card titles, want 3", n)
	}
	if !strings.Contains(panel, `<h3 class="pb-empty__title">Nothing to draw</h3>`) {
		t.Errorf("EmptyState title is not an h3")
	}
	if strings.Contains(panel, "<h4") || strings.Contains(panel, `<h2 class="pb-empty__title"`) {
		t.Errorf("heading level skipped or repeated in the panel")
	}
}

// diagramsPanel is the Diagrams tab's markup in a stack page.
func diagramsPanel(body string) string {
	i := strings.Index(body, `id="panel-diagrams"`)
	if i < 0 {
		return ""
	}
	panel := body[i:]
	return panel[:strings.Index(panel, `id="panel-networks"`)]
}

// lokiStub is a Loki that fails every query, or, with stall, answers none
// until the caller gives up.
type lokiStub struct{ stall bool }

func (l lokiStub) wait(ctx context.Context) error {
	if l.stall {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("loki: down")
}

func (l lokiStub) QueryRange(ctx context.Context, _ string, _, _ time.Time, _ int) (loki.QueryRangeResult, error) {
	return loki.QueryRangeResult{}, l.wait(ctx)
}

func (l lokiStub) QueryRangeForward(ctx context.Context, _ string, _, _ time.Time, _ int) (loki.QueryRangeResult, error) {
	return loki.QueryRangeResult{}, l.wait(ctx)
}

func (l lokiStub) QueryMatrix(ctx context.Context, _ string, _, _ time.Time, _ time.Duration) (loki.Matrix, error) {
	return loki.Matrix{}, l.wait(ctx)
}

// With Loki configured but failing, the page still answers, the logging
// diagram shows each container's service, and no rate appears.
func TestDiagramsLokiFailing(t *testing.T) {
	rec := apiGet(newSnapRouterLoki(t, diagramSnap(), nil, lokiStub{}), "/stacks/crowd", "")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	panel := diagramsPanel(rec.Body.String())
	if strings.Contains(panel, "/min") || strings.Contains(panel, "lines/min") {
		t.Errorf("a log rate with Loki failing")
	}
	logging := panel[strings.Index(panel, `data-diagram="logging"`):]
	for _, want := range []string{`title="web">web</span>`, `title="api">api</span>`} {
		if !strings.Contains(logging, want) {
			t.Errorf("logging diagram lacks the service host line %s", want)
		}
	}
}

// A stalled Loki holds the stack page for one Loki timeout, not one per
// lookup: the error tile and the container rates are fetched together.
func TestStackPageLokiStalled(t *testing.T) {
	h := newSnapRouterLoki(t, diagramSnap(), nil, lokiStub{stall: true})
	start := time.Now()
	rec := apiGet(h, "/stacks/crowd", "")
	took := time.Since(start)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	// One Loki timeout is 5s and two in a row were 10s; 8s leaves room for
	// -race on a slow runner.
	if took > 8*time.Second {
		t.Errorf("page took %v with Loki stalled, want under 8s", took)
	}
}

// Inventory strings that reach the diagrams (a mount destination, a volume
// name and a dataset name) render as escaped text only.
func TestDiagramsHostileStorageText(t *testing.T) {
	snap := diagramSnap()
	st := &snap.Stacks[0]
	st.Mounts = []inventory.MountRef{
		{Container: "crowd-api", Type: "bind", Source: "/srv/crowd/x", Destination: `/<img src=x>"d`, RW: true, Dataset: `tank/<img>"ds`},
		{Container: "crowd-web", Type: "volume", Source: `vol<img>"v`, Volume: `vol<img>"v`, Destination: "/v", RW: true},
	}
	panel := diagramsPanel(diagramsPage(t, snap, nil, "crowd"))
	if strings.Contains(panel, "<img") {
		t.Errorf("unescaped <img in the panel")
	}
	for _, want := range []string{
		`>rw /&lt;img src=x&gt;&#34;d</li>`,                              // the mount edge label
		`title="tank/&lt;img&gt;&#34;ds">tank/&lt;img&gt;&#34;ds</span>`, // the dataset node name
		`title="vol&lt;img&gt;&#34;v">vol&lt;img&gt;&#34;v</span>`,       // the volume host line
	} {
		if !strings.Contains(panel, want) {
			t.Errorf("panel lacks %s", want)
		}
	}
}

// A panic while reading the container rates costs the page its rates, not
// the request: it answers 200 with the services on the logging nodes.
func TestStackPageRatesPanic(t *testing.T) {
	h := newSnapRouterLoki(t, diagramSnap(), nil, lokiStub{}, func(p *pages.Pages) {
		p.SetContainerRates(func(context.Context, string, time.Time) (map[string]logs.Rate, error) {
			panic("rates source broke")
		})
	})
	rec := apiGet(h, "/stacks/crowd", "")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	panel := diagramsPanel(rec.Body.String())
	logging := panel[strings.Index(panel, `data-diagram="logging"`):]
	if strings.Contains(logging, "/min") {
		t.Errorf("a log rate after the panic")
	}
	for _, want := range []string{`title="web">web</span>`, `title="api">api</span>`} {
		if !strings.Contains(logging, want) {
			t.Errorf("logging diagram lacks the service host line %s", want)
		}
	}
}
