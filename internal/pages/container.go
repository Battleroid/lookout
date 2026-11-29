package pages

import (
	"sort"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

// Dependency is one service a container depends on. Container is the name of
// the sibling container that runs it, or "" when the stack has none.
type Dependency struct {
	Service   string
	Container string
}

// ContainerPage is everything the container page shows.
type ContainerPage struct {
	Stack   string
	Row     ContainerRow
	Labels  [][2]string // the kept labels, sorted by key
	Mounts  []StorageRow
	Depends []Dependency
	Notices []Notice
}

// ContainerView builds a container's page from a snapshot and the readings.
// It reports false unless the container belongs to the stack; _unmanaged
// counts as a stack here. Missing readings leave the numbers empty.
func ContainerView(s inventory.Snapshot, r readings.Readings, stack, name string) (ContainerPage, bool) {
	st, ok := s.Stack(stack)
	if !ok {
		return ContainerPage{}, false
	}
	for _, c := range st.Containers {
		if c.Name != name {
			continue
		}
		cp := ContainerPage{Stack: st.Name, Row: containerRow(c, r), Notices: metricsNotices(r)}
		for k, v := range c.Labels {
			cp.Labels = append(cp.Labels, [2]string{k, v})
		}
		sort.Slice(cp.Labels, func(i, j int) bool { return cp.Labels[i][0] < cp.Labels[j][0] })
		rows, _ := storageRows(st, r)
		for _, m := range rows {
			if m.Container == c.Name {
				cp.Mounts = append(cp.Mounts, m)
			}
		}
		for _, svc := range c.DependsOn {
			d := Dependency{Service: svc}
			for _, sib := range st.Containers {
				if sib.Service == svc && sib.Name != c.Name {
					d.Container = sib.Name
					break
				}
			}
			cp.Depends = append(cp.Depends, d)
		}
		return cp, true
	}
	return ContainerPage{}, false
}

// CPULimit is the container's CPU limit in cores, or 0 for none.
func (c ContainerRow) CPULimit() float64 { return float64(c.NanoCPUs) / 1e9 }
