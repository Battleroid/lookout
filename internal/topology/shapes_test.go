package topology

import (
	"testing"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/readings"
)

// Layout drops leading empty columns but keeps gaps in the middle.
func TestLayoutDropsLeadingEmptyColumns(t *testing.T) {
	g := &Graph{}
	a := node(g, "a", 4)
	b := node(g, "b", 4)
	g.AddEdge(a, b, "", "")
	Layout(g)
	for _, n := range g.Nodes {
		if n.X != 8 {
			t.Errorf("%s at x %d, want 8", n.Name, n.X)
		}
	}
	if g.Width != colPitch-48+2*pad {
		t.Errorf("width %d for one column", g.Width)
	}

	g = &Graph{}
	l := node(g, "lan", 2)
	c := node(g, "caddy", 4)
	g.AddEdge(l, c, "", "")
	Layout(g)
	if byID(g, l).X != 8 || byID(g, c).X != 2*colPitch+8 {
		t.Errorf("lan %d caddy %d: the middle gap must stay", byID(g, l).X, byID(g, c).X)
	}
	if byID(g, l).Rank != 2 || byID(g, c).Rank != 4 {
		t.Error("Layout changed the builder's ranks")
	}
}

func TestTrafficNoRoutesStartsLeft(t *testing.T) {
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{ctr("web-a-1", "a", "b"), ctr("web-b-1", "b")}}
	g := Traffic(st, readings.Readings{})
	for _, n := range g.Nodes {
		if n.X != 8 {
			t.Errorf("%s at x %d, want 8", n.Name, n.X)
		}
	}
	if g.Width != colPitch-48+2*pad {
		t.Errorf("width %d", g.Width)
	}
}

func TestStorageDataMountsOnlyStartsLeft(t *testing.T) {
	st := inventory.Stack{Name: "shop", Mounts: []inventory.MountRef{
		{Source: "/srv/bulk/media", Type: "bind", DataMount: true, Dataset: "bulk/media"},
	}}
	g := Storage(st, readings.Readings{}, storeNow)
	p, _ := find(g, KindPath, "/srv/bulk/media")
	if p.X != 8 {
		t.Errorf("path at x %d, want 8", p.X)
	}
}

func TestLowRates(t *testing.T) {
	for v, want := range map[float64]string{0.0167: "<0.1 req/s", 0.0999: "<0.1 req/s", 0.1: "0.1 req/s", 0: "0 req/s", 12.34: "12.3 req/s"} {
		if got := reqLabel(v); got != want {
			t.Errorf("reqLabel(%v) = %q, want %q", v, got, want)
		}
	}
	s, l := rateLabels(logs.Rate{LinesPerMin: fp(0.04), ErrorsPerMin: fp(0.01)})
	if s != "<0.1/min · <0.1 err" || l != "0.04 lines/min · 0.01 errors/min" {
		t.Errorf("short %q long %q", s, l)
	}
	if s, _ := rateLabels(logs.Rate{LinesPerMin: fp(8.2), ErrorsPerMin: fp(0)}); s != "8.2/min · 0 err" {
		t.Errorf("short %q", s)
	}
}

func legendTexts(g Graph) []string {
	var out []string
	for _, it := range g.Legend() {
		out = append(out, it.Text)
	}
	return out
}

func TestLegendCountsPlainEdges(t *testing.T) {
	snap := storeNow.Add(-1 * 3600e9)
	r := readings.Readings{Datasets: map[string]readings.DatasetReading{"fast/a": {NewestSnapshot: &snap}}}
	st := inventory.Stack{Name: "shop", Containers: []inventory.Container{ctr("shop-a", "a", "b"), ctr("shop-b", "b")},
		Mounts: []inventory.MountRef{mnt("shop-a", "bind", "/srv/a", "/a", true, "fast/a")}}
	cases := map[string]struct {
		g    Graph
		want []string
	}{
		// Plain mount edges plus the dashed snapshot edge.
		"storage": {Storage(st, r, storeNow), []string{"data path", "scheduled"}},
		// The request path plus the plain alert path.
		"logging": {Logging(st, nil), []string{"request path", "alert path"}},
		// Dependency lanes draw no text, so the legend names them even alone.
		"traffic, depends_on only": {Traffic(st, readings.Readings{}), []string{"depends on"}},
		// Unknown exposure is not scheduled work.
		"traffic, unknown": {Traffic(inventory.Stack{Name: "odd", Containers: []inventory.Container{ctr("odd-web", "web")},
			Routes: []inventory.Route{rt("odd.example.com", "", "odd-web", "odd-web:80")}}, readings.Readings{}), []string{"request path", "unknown"}},
		// One style and no dependency lanes: no legend.
		"storage, plain only": {Storage(st, readings.Readings{}, storeNow), nil},
	}
	for name, c := range cases {
		got := legendTexts(c.g)
		if len(got) != len(c.want) {
			t.Errorf("%s: legend %v, want %v", name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: legend %v, want %v", name, got, c.want)
			}
		}
	}
}
