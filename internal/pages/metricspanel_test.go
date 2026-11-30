package pages_test

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/grafana"
)

func TestStackMetricsPanel(t *testing.T) {
	links, err := grafana.New("https://grafana.example.com/g")
	if err != nil {
		t.Fatal(err)
	}
	body := apiGet(newMetricsRouter(t, nil, links), "/stacks/shop", "").Body.String()
	for _, want := range []string{
		`id="tab-metrics"`, `id="panel-metrics"`, `data-metrics`, `data-stack-name="shop"`, `data-lazy`, `js/metrics.js`,
		`data-trange`, `data-refresh`, `data-interval="0"`, `data-interval="30"`, `data-interval="60"`,
		`data-metrics-notice`, `Targets`, `cadvisor`, `shop-api:8080`, `connection refused`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, id := range []string{"cpu", "memory", "network", "blockio", "requests", "status"} {
		if !strings.Contains(body, `data-chart="`+id+`"`) {
			t.Errorf("no figure for %s", id)
		}
	}
	if n := strings.Count(body, `<figure class="pb-ts"`); n != 6 {
		t.Errorf("%d figures, want 6", n)
	}
	if i, j := strings.Index(body, `id="tab-logs"`), strings.Index(body, `id="tab-metrics"`); i > j || j > strings.Index(body, `id="tab-networks"`) {
		t.Errorf("tab order wrong")
	}
	if strings.Contains(body, `<b>y`) || !strings.Contains(body, `x&#34;&gt;&lt;b&gt;y:9100`) {
		t.Errorf("hostile instance not escaped")
	}
	// The Explore link of a target carries its quoted selector.
	found := false
	for _, x := range regexp.MustCompile(`href="(https://grafana\.example\.com/g/explore\?[^"]*)"`).FindAllStringSubmatch(body, -1) {
		u, err := url.Parse(strings.ReplaceAll(x[1], "&amp;", "&"))
		if err != nil {
			t.Fatal(err)
		}
		var panes map[string]struct{ Queries []struct{ Expr string } }
		if err := json.Unmarshal([]byte(u.Query().Get("panes")), &panes); err != nil {
			t.Fatal(err)
		}
		if panes["a"].Queries[0].Expr == `up{job="app",instance="x\"><b>y:9100"}` {
			found = true
		}
	}
	if !found {
		t.Errorf("no Explore link for the hostile target")
	}
	// JSON data blocks are the kit's; any other script must have no body.
	for _, mm := range regexp.MustCompile(`(?s)<script([^>]*)>(.*?)</script>`).FindAllStringSubmatch(body, -1) {
		if !strings.Contains(mm[1], "application/json") && strings.TrimSpace(mm[2]) != "" {
			t.Errorf("inline script body: %q", mm[2])
		}
	}

	plain := apiGet(newMetricsRouter(t, nil, nil), "/stacks/shop", "").Body.String()
	if strings.Contains(plain, "explore") || strings.Contains(plain, "Open in Explore") {
		t.Errorf("explore link without Grafana")
	}

	rec := apiGet(newMetricsRouter(t, nil, links), "/stacks/_unmanaged", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "panel-metrics") || strings.Contains(rec.Body.String(), "tab-metrics") {
		t.Errorf("_unmanaged: %d, has a Metrics tab", rec.Code)
	}
	empty := apiGet(newMetricsRouter(t, nil, nil), "/stacks/empty", "").Body.String()
	if !strings.Contains(empty, "No scrape targets") {
		t.Errorf("no empty targets state")
	}
}

func TestContainerMetricsSection(t *testing.T) {
	body := apiGet(newMetricsRouter(t, nil, nil), "/stacks/shop/c/shop-api", "").Body.String()
	for _, want := range []string{`data-metrics`, `data-stack-name="shop"`, `data-container-name="shop-api"`, `js/metrics.js`, `data-trange`, `data-refresh`, `data-metrics-notice`, `>Metrics<`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "data-lazy") {
		t.Errorf("container section is lazy")
	}
	for _, id := range []string{"cpu", "memory", "network", "blockio"} {
		if !strings.Contains(body, `data-chart="`+id+`"`) {
			t.Errorf("no figure for %s", id)
		}
	}
	if n := strings.Count(body, `<figure class="pb-ts"`); n != 4 {
		t.Errorf("%d figures, want 4", n)
	}
	rec := apiGet(newMetricsRouter(t, nil, nil), "/stacks/_unmanaged/c/loose-one", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "data-metrics") {
		t.Errorf("unmanaged container: %d, has a Metrics section", rec.Code)
	}
}

// With Prometheus unreachable, the Targets card says so instead of claiming
// the stack has no scrape targets.
func TestStackTargetsWhilePrometheusDown(t *testing.T) {
	for _, path := range []string{"/stacks/shop", "/stacks/empty"} {
		body := apiGet(newMetricsRouter(t, downProm{}, nil), path, "").Body.String()
		if !strings.Contains(body, "Scrape targets are unavailable while Prometheus is down.") {
			t.Errorf("%s: no unavailable state", path)
		}
		if strings.Contains(body, "Prometheus has no scrape targets") || strings.Contains(body, "connection refused") {
			t.Errorf("%s: targets shown as known while Prometheus is down", path)
		}
	}
	// Up, the card is unchanged.
	if body := apiGet(newMetricsRouter(t, fakeProm(t), nil), "/stacks/empty", "").Body.String(); !strings.Contains(body, "No scrape targets") || strings.Contains(body, "Targets unavailable") {
		t.Errorf("empty stack with Prometheus up")
	}
}
