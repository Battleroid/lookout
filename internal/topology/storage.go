package topology

import (
	"fmt"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

// Storage ranks, left to right. Every edge spans exactly one rank, so none
// runs under a node: 0 containers, 1 host paths and volumes, 2 datasets,
// 3 pools and snapshots.
const (
	rankStoreContainer = iota
	rankStorePath      // host path or named volume
	rankDataset
	rankPool      // pools and snapshots share this column
	rankSnapshots = rankPool
)

// noMounts is the EmptyState text of a stack without mounts.
const noMounts = "No mounts."

// containerHref is the in-app page of a container, or "" when the stack or
// container name is not safe to put in a path.
func containerHref(st inventory.Stack, name string) string {
	if st.Name == inventory.UnmanagedStack || !inventory.ValidStackName(st.Name) || !inventory.ValidContainerName(name) {
		return ""
	}
	return "/stacks/" + url.PathEscape(st.Name) + "/c/" + url.PathEscape(name)
}

// Storage builds the data path of a stack: each container to the host path or
// named volume it mounts, then to its ZFS dataset, the pool and the newest
// snapshot. tmpfs mounts are skipped. The result is laid out.
func Storage(st inventory.Stack, r readings.Readings, now time.Time) Graph {
	g := Graph{PlainLegend: "data path"}
	pools := map[string]readings.Pool{}
	for _, p := range r.Host.Pools {
		pools[p.Name] = p
	}
	for _, m := range st.Mounts {
		if m.Type == "tmpfs" {
			continue
		}
		var store string
		if m.Type == "volume" {
			name := m.Volume
			if name == "" {
				name = m.Source
			}
			store = g.AddNode(Node{ID: NodeID(KindVolume, "volume\x00"+name), Kind: KindVolume, Name: "volume",
				Host: name, Rank: rankStorePath})
		} else {
			store = g.AddNode(Node{ID: NodeID(KindPath, m.Source), Kind: KindPath, Name: m.Source,
				Rank: rankStorePath})
		}
		if m.Container != "" {
			c := g.AddNode(Node{ID: NodeID(KindContainer, m.Container), Kind: KindContainer, Name: m.Container,
				Href: containerHref(st, m.Container), Rank: rankStoreContainer})
			g.AddEdge(c, store, mountMode(m)+" "+m.Destination, EdgeNormal) // mode first, so a cut label keeps it
		}
		if m.Dataset != "" {
			addDataset(&g, store, m.Dataset, r, pools, now)
		}
	}
	if len(g.Nodes) == 0 {
		g.Empty = noMounts
	}
	Layout(&g)
	return g
}

// addDataset adds the dataset, its pool and its snapshot edge below store.
func addDataset(g *Graph, store, name string, r readings.Readings, pools map[string]readings.Pool, now time.Time) {
	dr := r.Datasets[name]
	ds := g.AddNode(Node{ID: NodeID(KindDataset, name), Kind: KindDataset, Name: name, Host: usageLabel(dr),
		Rank: rankDataset})
	g.AddEdge(store, ds, "", EdgeNormal)

	poolName, _, _ := strings.Cut(name, "/")
	pn := Node{ID: NodeID(KindPool, poolName), Kind: KindPool, Name: poolName, Rank: rankPool}
	if p, ok := pools[poolName]; ok && p.HealthKnown && !p.Healthy {
		pn.Status = "down"
	}
	g.AddEdge(ds, g.AddNode(pn), "", EdgeNormal)

	if dr.NewestSnapshot != nil {
		sn := g.AddNode(Node{ID: NodeID(KindSnapshots, "snapshots\x00"+name), Kind: KindSnapshots, Name: "snapshots",
			Host: name, Rank: rankSnapshots})
		g.AddEdge(ds, sn, "newest "+ageLabel(now.Sub(*dr.NewestSnapshot)), EdgeAsync)
	}
}

// mountMode is "ro" or "rw" by the M4 rule: a manifest data mount no container
// uses has no Docker mode and takes the manifest's read_only alone; any other
// mount is ro when the manifest says read_only or Docker does not mount it
// read-write.
func mountMode(m inventory.MountRef) string {
	if m.DataMount && m.Container == "" {
		if m.ReadOnly {
			return "ro"
		}
		return "rw"
	}
	if m.ReadOnly || !m.RW {
		return "ro"
	}
	return "rw"
}

// usageLabel is "used / quota", "used" or "—".
func usageLabel(d readings.DatasetReading) string {
	used, ok := byteLabel(d.Used)
	if !ok {
		return "—"
	}
	if quota, ok := byteLabel(d.Quota); ok {
		return used + " / " + quota
	}
	return used
}

// byteLabel formats a byte count in IEC units with one decimal.
func byteLabel(p *float64) (string, bool) {
	if p == nil || math.IsNaN(*p) || math.IsInf(*p, 0) || *p < 0 {
		return "", false
	}
	v := *p
	if v < 1024 {
		return fmt.Sprintf("%.0f B", v), true
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	i := -1
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i]), true
}

// ageLabel is "Nm" under an hour, "Nh" under 48 hours, else "Nd".
func ageLabel(d time.Duration) string {
	d = max(d, 0)
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}
