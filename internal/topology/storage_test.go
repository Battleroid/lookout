package topology

import (
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

var storeNow = time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)

func fp(v float64) *float64 { return &v }

func mnt(container, typ, src, dst string, rw bool, dataset string) inventory.MountRef {
	return inventory.MountRef{Container: container, Type: typ, Source: src, Destination: dst, RW: rw, Dataset: dataset}
}

func TestStorageGraph(t *testing.T) {
	snap := storeNow.Add(-3 * time.Hour)
	st := inventory.Stack{Name: "shop", Containers: []inventory.Container{ctr("shop-api", "api")},
		Mounts: []inventory.MountRef{
			mnt("shop-api", "bind", "/srv/fast/appdata/shop", "/data", true, "fast/appdata/shop"),
			mnt("shop-api", "volume", "", "/cache", true, ""),
			mnt("shop-api", "tmpfs", "", "/tmp", true, ""),
		}}
	st.Mounts[1].Volume = "shop_cache"
	r := readings.Readings{
		Datasets: map[string]readings.DatasetReading{"fast/appdata/shop": {
			Used: fp(1.5 * 1024 * 1024 * 1024), Quota: fp(10 * 1024 * 1024 * 1024), NewestSnapshot: &snap}},
		Host: readings.Host{Pools: []readings.Pool{{Name: "fast", HealthKnown: true, Healthy: false}}},
	}
	g := Storage(st, r, storeNow)
	checkIDs(t, g)
	c, _ := find(g, KindContainer, "shop-api")
	path, _ := find(g, KindPath, "/srv/fast/appdata/shop")
	vol, ok := find(g, KindVolume, "volume")
	ds, _ := find(g, KindDataset, "fast/appdata/shop")
	pool, _ := find(g, KindPool, "fast")
	sn, _ := find(g, KindSnapshots, "snapshots")
	if !ok || vol.Host != "shop_cache" || kinds(g)[KindPath] != 1 || len(g.Nodes) != 6 {
		t.Fatalf("nodes %+v", g.Nodes)
	}
	if !hasEdge(g, c, path, "/data · rw", EdgeNormal) || !hasEdge(g, c, vol, "/cache · rw", EdgeNormal) ||
		!hasEdge(g, path, ds, "", EdgeNormal) || !hasEdge(g, ds, pool, "", EdgeNormal) ||
		!hasEdge(g, ds, sn, "newest 3h", EdgeAsync) {
		t.Fatalf("edges %+v", g.Edges)
	}
	if ds.Host != "1.5 GiB / 10.0 GiB" || pool.Status != "down" || c.Href != "/stacks/shop/c/shop-api" {
		t.Fatalf("ds %q pool %q href %q", ds.Host, pool.Status, c.Href)
	}
	if ds.Rank != 2 || pool.Rank != 3 || sn.Rank != 3 || path.Rank != 1 || c.Rank != 0 {
		t.Fatal("ranks")
	}
}

func TestStorageUnknowns(t *testing.T) {
	st := inventory.Stack{Name: "shop", Mounts: []inventory.MountRef{
		mnt("shop-api", "bind", "/srv/plain", "/p", false, ""),
		mnt("shop-api", "bind", "/srv/z/a", "/a", true, "z/a"),
		mnt("shop-api", "bind", "/srv/y/b", "/b", true, "y/b"),
	}}
	r := readings.Readings{
		Datasets: map[string]readings.DatasetReading{"y/b": {Used: fp(2048)}},
		Host:     readings.Host{Pools: []readings.Pool{{Name: "z", Healthy: false}}}, // health unknown
	}
	g := Storage(st, r, storeNow)
	checkIDs(t, g)
	plain, _ := find(g, KindPath, "/srv/plain")
	for _, e := range g.Edges {
		if e.From == plain.ID {
			t.Fatalf("path without dataset has an out edge: %+v", e)
		}
	}
	c, _ := find(g, KindContainer, "shop-api")
	if !hasEdge(g, c, plain, "/p · ro", EdgeNormal) {
		t.Fatal("ro label")
	}
	z, _ := find(g, KindPool, "z")
	y, _ := find(g, KindPool, "y") // no reading at all
	if z.Status != "" || y.Status != "" {
		t.Fatalf("status %q %q", z.Status, y.Status)
	}
	za, _ := find(g, KindDataset, "z/a")
	yb, _ := find(g, KindDataset, "y/b")
	if za.Host != "—" || yb.Host != "2.0 KiB" {
		t.Fatalf("hosts %q %q", za.Host, yb.Host)
	}
	if kinds(g)[KindSnapshots] != 0 {
		t.Fatal("snapshot node without a known age")
	}
}

func TestStorageDataMountWithoutContainer(t *testing.T) {
	st := inventory.Stack{Name: "shop", Mounts: []inventory.MountRef{
		{Source: "/srv/bulk/media", Type: "bind", DataMount: true, ReadOnly: true, Dataset: "bulk/media"},
		{Container: "shop-api", Type: "bind", Source: "/srv/x", Destination: "/x", RW: true, ReadOnly: true},
	}}
	g := Storage(st, readings.Readings{}, storeNow)
	if kinds(g)[KindContainer] != 1 {
		t.Fatalf("kinds %v", kinds(g))
	}
	p, _ := find(g, KindPath, "/srv/bulk/media")
	ds, _ := find(g, KindDataset, "bulk/media")
	if !hasEdge(g, p, ds, "", EdgeNormal) {
		t.Fatal("path -> dataset")
	}
	c, _ := find(g, KindContainer, "shop-api")
	x, _ := find(g, KindPath, "/srv/x")
	if !hasEdge(g, c, x, "/x · ro", EdgeNormal) {
		t.Fatal("manifest read_only wins over rw")
	}
	if mountMode(inventory.MountRef{DataMount: true}) != "rw" || mountMode(inventory.MountRef{DataMount: true, ReadOnly: true}) != "ro" {
		t.Fatal("unused data mount mode")
	}
}

func TestStorageEmpty(t *testing.T) {
	for _, st := range []inventory.Stack{
		{Name: "shop"},
		{Name: "shop", Mounts: []inventory.MountRef{mnt("a", "tmpfs", "", "/tmp", true, "")}},
	} {
		g := Storage(st, readings.Readings{}, storeNow)
		if g.Empty != "No mounts." || len(g.Nodes) != 0 {
			t.Fatalf("%+v", g)
		}
	}
}

func TestStorageHostileDataset(t *testing.T) {
	name := `evil"><img src=x>/data`
	st := inventory.Stack{Name: "shop", Mounts: []inventory.MountRef{
		mnt("shop-api", "bind", `/srv/"><b>`, "/d", true, name)}}
	g := Storage(st, readings.Readings{}, storeNow)
	checkIDs(t, g)
	ds, ok := find(g, KindDataset, name)
	if !ok || strings.Contains(ds.ID, `"`) || ds.ID != NodeID(KindDataset, name) {
		t.Fatalf("%+v", ds)
	}
	if _, ok := find(g, KindPool, `evil"><img src=x>`); !ok {
		t.Fatal("pool is the first segment, as text")
	}
}

func TestFormatting(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{-time.Minute, "0m"}, {59 * time.Minute, "59m"}, {time.Hour, "1h"}, {47*time.Hour + 59*time.Minute, "47h"},
		{48 * time.Hour, "2d"}, {100 * time.Hour, "4d"}} {
		if got := ageLabel(c.d); got != c.want {
			t.Errorf("%v = %q, want %q", c.d, got, c.want)
		}
	}
	if s, _ := byteLabel(fp(512)); s != "512 B" {
		t.Error(s)
	}
	if s, _ := byteLabel(fp(1536)); s != "1.5 KiB" {
		t.Error(s)
	}
	if _, ok := byteLabel(fp(-1)); ok {
		t.Error("negative")
	}
}
