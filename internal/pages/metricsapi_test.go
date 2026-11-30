package pages_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/fakes"
	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/prom"
	"github.com/Battleroid/lookout/internal/web"
)

// recordingProm passes queries to a PromAPI and records every one.
type recordingProm struct {
	next readings.PromAPI
	mu   sync.Mutex
	qs   []string
}

func (r *recordingProm) rec(q string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.qs = append(r.qs, q)
}

func (r *recordingProm) queries() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.qs...)
}

func (r *recordingProm) Query(ctx context.Context, q string, at time.Time) (prom.Vector, error) {
	r.rec(q)
	return r.next.Query(ctx, q, at)
}

func (r *recordingProm) QueryRange(ctx context.Context, q string, s, e time.Time, step time.Duration) (prom.Matrix, error) {
	r.rec(q)
	return r.next.QueryRange(ctx, q, s, e, step)
}

type downProm struct{}

func (downProm) Query(context.Context, string, time.Time) (prom.Vector, error) {
	return prom.Vector{}, errors.New("down")
}

func (downProm) QueryRange(context.Context, string, time.Time, time.Time, time.Duration) (prom.Matrix, error) {
	return prom.Matrix{}, errors.New("down")
}

func metricsSnap() inventory.Snapshot {
	return inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks: []inventory.Stack{{
			Name:       "shop",
			Containers: []inventory.Container{{Name: "shop-web"}, {Name: "shop-api"}, {Name: "shop-db"}, {Name: "we.ird|name"}},
			Routes:     []inventory.Route{{FQDN: "Shop.example.com"}, {FQDN: "api.example.com"}},
			Targets: []inventory.MetricTarget{
				{Job: "cadvisor", Instance: "shop-api:8080", Health: "up"},
				{Job: "app", Instance: `x"><b>y:9100`, Health: "down", LastError: "dial tcp: connection refused"},
			},
		}, {Name: "empty"}},
		Unmanaged: []inventory.Container{{Name: "loose-one"}},
	}
}

func newMetricsRouter(t *testing.T, api readings.PromAPI, links *grafana.Links) *web.Router {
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
	pages.New(pages.Deps{Render: rd, Errors: errs, Inv: snapInv{metricsSnap()}, Readings: rdr, Grafana: links}).Register(rt)
	return rt
}

func fakeProm(t *testing.T) *recordingProm {
	t.Helper()
	_, p, _, _ := fakes.New().Handlers()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return &recordingProm{next: prom.New(srv.URL, httpx.New(5*time.Second, 16<<20))}
}

type metricsBody struct {
	Charts []struct {
		ID     string
		Series []struct {
			Name   string
			Points [][2]float64
		}
		Grafana string
	}
	Problems []string
	Window   struct{ From, To, Step int64 }
}

func getMetrics(t *testing.T, rt *web.Router, path string) metricsBody {
	t.Helper()
	rec := apiGet(rt, path, "")
	if rec.Code != 200 {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
	}
	var b metricsBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func chartIDs(b metricsBody) string {
	var ids []string
	for _, c := range b.Charts {
		ids = append(ids, c.ID)
	}
	return strings.Join(ids, ",")
}

func TestMetricsAPI(t *testing.T) {
	rt := newMetricsRouter(t, fakeProm(t), nil)
	b := getMetrics(t, rt, "/api/stacks/shop/metrics")
	if got := chartIDs(b); got != "cpu,memory,network,blockio,requests,status" {
		t.Errorf("stack charts %s, problems %v", got, b.Problems)
	}
	if b.Window.Step < 15 || b.Window.Step%15 != 0 || b.Window.To-b.Window.From != time.Hour.Milliseconds() || len(b.Problems) != 0 {
		t.Errorf("window %+v problems %v", b.Window, b.Problems)
	}
	for _, c := range b.Charts {
		if c.Grafana != "" {
			t.Errorf("%s: link without Grafana: %s", c.ID, c.Grafana)
		}
		if len(c.Series) > 4 {
			t.Errorf("%s: %d series", c.ID, len(c.Series))
		}
		for _, s := range c.Series {
			if len(s.Points) > 241 {
				t.Errorf("%s/%s: %d points", c.ID, s.Name, len(s.Points))
			}
		}
	}
}

func TestMetricsAPIContainer(t *testing.T) {
	rt := newMetricsRouter(t, fakeProm(t), nil)
	b := getMetrics(t, rt, "/api/stacks/shop/c/shop-api/metrics")
	if got := chartIDs(b); got != "cpu,memory,network,blockio" {
		t.Errorf("container charts %s, problems %v", got, b.Problems)
	}
}

func TestMetricsAPIErrors(t *testing.T) {
	rt := newMetricsRouter(t, fakeProm(t), nil)
	now := time.Now().UnixMilli()
	for _, q := range []string{
		"?from=abc", "?to=abc", fmt.Sprintf("?from=%d&to=%d", now, now-1000), fmt.Sprintf("?from=%d&to=%d", now, now),
		fmt.Sprintf("?from=%d&to=%d", now-90*24*3600*1000, now), fmt.Sprintf("?from=%d&to=%d", now, now+3600*1000),
		fmt.Sprintf("?from=%d&to=%d", now-60000, now),
	} {
		for _, p := range []string{"/api/stacks/shop/metrics", "/api/stacks/shop/c/shop-api/metrics"} {
			wantAPIError(t, p+q, apiGet(rt, p+q, ""), 400, "bad_window")
		}
	}
	for _, p := range []string{
		"/api/stacks/nope/metrics", "/api/stacks/_unmanaged/metrics", "/api/stacks/Bad%20Name/metrics",
		"/api/stacks/shop/c/nope/metrics", "/api/stacks/shop/c/loose-one/metrics", "/api/stacks/_unmanaged/c/loose-one/metrics",
		"/api/stacks/wiki/c/shop-api/metrics",
	} {
		wantAPIError(t, p, apiGet(rt, p, ""), 404, "not_found")
	}
	if rec := apiGet(rt, "/api/stacks/shop/metrics", "none"); rec.Code == 200 {
		t.Errorf("signed out: %d", rec.Code)
	}
}

func TestMetricsAPIPromDown(t *testing.T) {
	for name, api := range map[string]readings.PromAPI{"unconfigured": nil, "down": downProm{}} {
		rt := newMetricsRouter(t, api, nil)
		for _, p := range []string{"/api/stacks/shop/metrics", "/api/stacks/shop/c/shop-api/metrics"} {
			rec := apiGet(rt, p, "")
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"charts":[]`) || strings.Contains(rec.Body.String(), `"problems":[]`) {
				t.Errorf("%s %s: %d %s", name, p, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestChartGrafanaExpr(t *testing.T) {
	links, err := grafana.New("https://grafana.example.com")
	if err != nil {
		t.Fatal(err)
	}
	rec := fakeProm(t)
	rt := newMetricsRouter(t, rec, links)
	b := getMetrics(t, rt, "/api/stacks/shop/metrics")
	exprs := map[string]string{}
	for _, c := range b.Charts {
		u, err := url.Parse(c.Grafana)
		if err != nil || !strings.HasPrefix(c.Grafana, "https://grafana.example.com/explore?") {
			t.Fatalf("%s: link %q", c.ID, c.Grafana)
		}
		var panes map[string]struct {
			Queries []struct{ Expr string }
		}
		if err := json.Unmarshal([]byte(u.Query().Get("panes")), &panes); err != nil || len(panes["a"].Queries) != 1 {
			t.Fatalf("%s: panes %v %v", c.ID, err, u.Query().Get("panes"))
		}
		exprs[c.ID] = panes["a"].Queries[0].Expr
	}
	// Names are escaped for the regexp, then quoted once.
	wantNames := `"shop-api|shop-db|shop-web|we\\.ird\\|name"`
	for _, id := range []string{"cpu", "memory", "network", "blockio"} {
		if !strings.Contains(exprs[id], "name=~"+wantNames+"") {
			t.Errorf("%s: expr %s lacks name=~%s", id, exprs[id], wantNames)
		}
	}
	for _, id := range []string{"requests", "status"} {
		if !strings.Contains(exprs[id], `host=~"api\\.example\\.com|shop\\.example\\.com"`) {
			t.Errorf("%s: expr %s", id, exprs[id])
		}
	}
	if !strings.Contains(exprs["network"], "container_network_receive_bytes_total") || !strings.Contains(exprs["blockio"], "container_fs_reads_bytes_total") {
		t.Errorf("two-series charts link their first series: %s / %s", exprs["network"], exprs["blockio"])
	}
	// The container endpoint scopes to that one container.
	cb := getMetrics(t, rt, "/api/stacks/shop/c/shop-api/metrics")
	u, _ := url.Parse(cb.Charts[0].Grafana)
	if p := u.Query().Get("panes"); !strings.Contains(p, `name=~\"shop-api\"`) || strings.Contains(p, "shop-web") {
		t.Errorf("container link panes %s", p)
	}
	// A stack with no containers or routes has no charts and so no links.
	if eb := getMetrics(t, rt, "/api/stacks/empty/metrics"); len(eb.Charts) != 0 {
		t.Errorf("empty stack charts %s", chartIDs(eb))
	}
	// Prometheus only ever gets the unfiltered fetch constants: the set it
	// received is exactly theirs, so no Grafana expression, matcher or other
	// query reaches it, whatever its form.
	got := map[string]bool{}
	for _, q := range rec.queries() {
		got[q] = true
	}
	for q := range got {
		if !chartFetchQueries[q] {
			t.Errorf("query sent to Prometheus is not a fetch constant: %s", q)
		}
	}
	for q := range chartFetchQueries {
		if !got[q] {
			t.Errorf("fetch constant never sent: %s", q)
		}
	}
}

// chartFetchQueries mirrors the fetch constants of
// internal/readings/chartqueries.go (unexported there): the stack and
// container charts send exactly these, unfiltered.
var chartFetchQueries = map[string]bool{
	`sum by (name) (rate(container_cpu_usage_seconds_total{job="cadvisor",name!=""}[5m]))`:      true,
	`sum by (name) (container_memory_working_set_bytes{job="cadvisor",name!=""})`:               true,
	`sum by (name) (rate(container_network_receive_bytes_total{job="cadvisor",name!=""}[5m]))`:  true,
	`sum by (name) (rate(container_network_transmit_bytes_total{job="cadvisor",name!=""}[5m]))`: true,
	`sum by (name) (rate(container_fs_reads_bytes_total{job="cadvisor",name!=""}[5m]))`:         true,
	`sum by (name) (rate(container_fs_writes_bytes_total{job="cadvisor",name!=""}[5m]))`:        true,
	`sum by (host) (rate(caddy_http_requests_total[5m]))`:                                       true,
	`sum by (host, code) (rate(caddy_http_request_duration_seconds_count[5m]))`:                 true,
}
