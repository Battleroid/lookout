package topology

import (
	"testing"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
)

func TestLoggingGraph(t *testing.T) {
	st := inventory.Stack{Name: "shop", Containers: []inventory.Container{ctr("shop-web", "web"), ctr("shop-api", "api")}}
	rates := map[string]logs.Rate{
		"shop-web": {LinesPerMin: fp(12.34), ErrorsPerMin: fp(0.5)},
		"outsider": {LinesPerMin: fp(99), ErrorsPerMin: fp(9)},
	}
	g := Logging(st, rates)
	checkIDs(t, g)
	if kinds(g)[KindContainer] != 2 || kinds(g)[KindPipeline] != 7 {
		t.Fatalf("kinds %v", kinds(g))
	}
	if _, ok := find(g, KindContainer, "outsider"); ok {
		t.Fatal("outsider shown")
	}
	n := func(name string) Node {
		x, ok := find(g, KindPipeline, name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		return x
	}
	web, _ := find(g, KindContainer, "shop-web")
	api, _ := find(g, KindContainer, "shop-api")
	d, v, l, gr, ru, am, no := n("Docker"), n("Vector"), n("Loki"), n("Grafana"), n("Rules"), n("Alertmanager"), n("Notify")
	if web.Host != "12.3/min · 0.5 err" || web.HostLong != "12.3 lines/min · 0.5 errors/min" || api.Host != "api" || api.HostLong != "" {
		t.Fatalf("hosts %q %q, %q %q", web.Host, web.HostLong, api.Host, api.HostLong)
	}
	if !hasEdge(g, web, d, "", EdgeActive) || !hasEdge(g, api, d, "", EdgeActive) ||
		!hasEdge(g, d, v, "", EdgeActive) || !hasEdge(g, v, l, "", EdgeActive) || !hasEdge(g, l, gr, "", EdgeActive) ||
		!hasEdge(g, l, ru, "", EdgeNormal) || !hasEdge(g, ru, am, "", EdgeNormal) || !hasEdge(g, am, no, "", EdgeNormal) {
		t.Fatalf("edges %+v", g.Edges)
	}
	ranks := []int{web.Rank, d.Rank, v.Rank, l.Rank, gr.Rank, ru.Rank, am.Rank, no.Rank}
	want := []int{0, 1, 2, 3, 4, 4, 5, 6}
	for i := range want {
		if ranks[i] != want[i] {
			t.Fatalf("ranks %v", ranks)
		}
	}
}

func TestLoggingLokiDown(t *testing.T) {
	st := inventory.Stack{Name: "shop", Containers: []inventory.Container{ctr("shop-web", "web")}}
	g := Logging(st, nil)
	for _, e := range g.Edges {
		if e.Label != "" {
			t.Fatalf("label %q", e.Label)
		}
	}
	if len(g.Edges) != 7 {
		t.Fatalf("%d edges", len(g.Edges))
	}
	if web, _ := find(g, KindContainer, "shop-web"); web.Host != "web" || web.HostLong != "" {
		t.Fatalf("host %q %q without Loki", web.Host, web.HostLong)
	}
	if s, l := rateLabels(logs.Rate{LinesPerMin: fp(0.04), ErrorsPerMin: nil}); s != "<0.1/min" || l != "0.04 lines/min" {
		t.Fatal(s, l)
	}
	if s, l := rateLabels(logs.Rate{LinesPerMin: fp(8.2), ErrorsPerMin: fp(0.4)}); s != "8.2/min · 0.4 err" || l != "8.2 lines/min · 0.4 errors/min" {
		t.Fatal(s, l)
	}
}
