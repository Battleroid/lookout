package topology

import (
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/readings"
)

// TestNoEdgeRunsUnderANode checks, for every builder on stacks shaped like the
// e2e fakes, that an edge spanning more than one rank has no node in any rank
// strictly between its ends. Edges are drawn with their vertical run at the
// midpoint x, which for such an edge is the column in between: a node there
// would sit on top of the edge and seem to be on its path.
func TestNoEdgeRunsUnderANode(t *testing.T) {
	snap := storeNow.Add(-time.Hour)
	ctrs := []inventory.Container{ctr("shop-web", "web", "api"), ctr("shop-api", "api", "db"), ctr("shop-db", "db", "api")}
	stack := func(routes ...inventory.Route) inventory.Stack {
		return inventory.Stack{Name: "shop", Containers: ctrs, Routes: routes, Mounts: []inventory.MountRef{
			mnt("shop-api", "bind", "/srv/fast/appdata/shop/config", "/config", false, "fast/appdata/shop/config"),
			mnt("shop-db", "bind", "/srv/fast/appdata/shop/data", "/data", true, "fast/appdata/shop/data"),
			mnt("shop-web", "volume", "shop_cache", "/cache", true, ""),
			{Type: "bind", Source: "/srv/bulk/media", Destination: "/media", DataMount: true, Dataset: "bulk/media"},
		}}
	}
	pub := rt("shop.example.com", "public", "shop-web", "shop-web:8080")
	lan := rt("docs.lan.example.com", "lan_only", "shop-api", "shop-api:3004")
	unk := rt("odd.example.com", "", "shop-api", "shop-api:9000")
	r := readings.Readings{Datasets: map[string]readings.DatasetReading{
		"fast/appdata/shop/config": {Used: fp(2 << 30), NewestSnapshot: &snap},
		"fast/appdata/shop/data":   {Used: fp(3 << 30), NewestSnapshot: &snap},
		"bulk/media":               {NewestSnapshot: &snap},
	}}
	rates := map[string]logs.Rate{"shop-web": {LinesPerMin: fp(8), ErrorsPerMin: fp(0.4)}}

	graphs := map[string]Graph{
		"traffic public":      Traffic(stack(pub), r),
		"traffic lan only":    Traffic(stack(lan), r),
		"traffic public, lan": Traffic(stack(pub, lan), r),
		"traffic unknown":     Traffic(stack(unk), r),
		"traffic all":         Traffic(stack(pub, lan, unk), r),
		"logging":             Logging(stack(), rates),
		"storage":             Storage(stack(), r, storeNow),
	}
	for name, g := range graphs {
		if len(g.Edges) == 0 {
			t.Errorf("%s: no edges", name)
		}
		rank := map[string]int{}
		names := map[string]string{}
		for _, n := range g.Nodes {
			rank[n.ID], names[n.ID] = n.Rank, n.Name
		}
		for _, e := range g.Edges {
			lo, hi := min(rank[e.From], rank[e.To]), max(rank[e.From], rank[e.To])
			for _, n := range g.Nodes {
				if n.Rank > lo && n.Rank < hi {
					t.Errorf("%s: %s -> %s runs under %s (rank %d between %d and %d)", name, names[e.From], names[e.To], n.Name, n.Rank, lo, hi)
				}
			}
		}
	}
	// LAN sits beside the router when there is one, and first otherwise.
	for name, want := range map[string]int{"traffic lan only": rankEntry, "traffic public, lan": rankRouter, "traffic all": rankRouter} {
		if l, ok := find(graphs[name], KindLAN, "LAN"); !ok || l.Rank != want {
			t.Errorf("%s: LAN rank %d, want %d", name, l.Rank, want)
		}
	}
}
