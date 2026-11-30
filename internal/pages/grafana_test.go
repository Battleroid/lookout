package pages_test

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/grafana"
	"github.com/Battleroid/lookout/internal/inventory"
)

func grafanaSnap() inventory.Snapshot {
	return inventory.Snapshot{
		BuiltAt: time.Now(),
		Stacks: []inventory.Stack{{
			Name:       "shop",
			Containers: []inventory.Container{{Name: "shop-api", State: "running"}},
			Routes:     []inventory.Route{{FQDN: "shop.example.com", Exposure: "public"}, {FQDN: "api.example.com", Exposure: "public"}},
		}},
	}
}

func TestGrafanaLinks(t *testing.T) {
	links, err := grafana.New("https://grafana.example.com/g")
	if err != nil {
		t.Fatal(err)
	}
	rt := newRouterGrafana(t, grafanaSnap(), true, links)
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/", []string{"https://grafana.example.com/g/d/node-exporter-full?", "https://grafana.example.com/g/d/smartctl?", "Host metrics in Grafana", `pb-dl__act`}},
		{"/stacks/shop", []string{"https://grafana.example.com/g/d/blackbox?", `aria-label="unknown: probe dashboard for shop.example.com"`,
			"var-target=https%3A%2F%2Fshop.example.com%2F", "var-target=https%3A%2F%2Fapi.example.com%2F"}},
		{"/stacks/shop/c/shop-api", []string{"https://grafana.example.com/g/d/cadvisor?", "var-container=shop-api", "Open in Grafana"}},
	} {
		body := get(rt, tc.path).Body.String()
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", tc.path, w)
			}
		}
		// Every Grafana anchor carries rel="noopener noreferrer", and its range is the last hour.
		anchors := regexp.MustCompile(`<a [^>]*grafana\.example\.com[^>]*>`).FindAllString(body, -1)
		if len(anchors) == 0 {
			t.Errorf("%s: no grafana anchors", tc.path)
		}
		for _, a := range anchors {
			if !strings.Contains(a, `rel="noopener noreferrer"`) {
				t.Errorf("%s: anchor without rel: %s", tc.path, a)
			}
			m := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(a)
			u, err := url.Parse(strings.ReplaceAll(m[1], "&amp;", "&"))
			if err != nil {
				t.Fatal(err)
			}
			var from, to int64
			if _, err := fmt.Sscan(u.Query().Get("from"), &from); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Sscan(u.Query().Get("to"), &to); err != nil {
				t.Fatal(err)
			}
			if to-from != time.Hour.Milliseconds() || time.Since(time.UnixMilli(to)) > time.Minute {
				t.Errorf("%s: bad range %d..%d", tc.path, from, to)
			}
		}
	}
}

func TestNoGrafanaLinksWhenUnset(t *testing.T) {
	rt := newRouter(t, grafanaSnap(), true)
	for _, p := range []string{"/", "/stacks/shop", "/stacks/shop/c/shop-api"} {
		body := get(rt, p).Body.String()
		for _, bad := range []string{"/explore", "/d/", "Open in Grafana", "dashboard"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: contains %q", p, bad)
			}
		}
	}
}
