package topology

import "sort"

const (
	colPitch = 268 // 220 column + 48 gap
	rowPitch = 72
	nodeW    = 180
	pad      = 8
)

// Layout positions every node by Rank (column) and a row index, with one
// left-to-right barycenter pass to reduce crossings. It is deterministic.
// Leading empty columns are dropped (a stack without routes draws its
// containers from the left), but empty columns between used ones stay, so an
// edge across one still has room. Ranks themselves are left as built.
func Layout(g *Graph) {
	g.Width, g.Height = 0, 0
	if len(g.Nodes) == 0 {
		return
	}
	// Columns hold node indexes; initial rows follow input order.
	cols := map[int][]int{}
	minRank, maxRank := -1, 0
	for i := range g.Nodes {
		r := g.Nodes[i].Rank
		if r < 0 {
			r = 0
			g.Nodes[i].Rank = 0
		}
		cols[r] = append(cols[r], i)
		if r > maxRank {
			maxRank = r
		}
		if minRank < 0 || r < minRank {
			minRank = r
		}
	}
	ranks := make([]int, 0, len(cols))
	for r := range cols {
		ranks = append(ranks, r)
	}
	sort.Ints(ranks)

	idx := make(map[string]int, len(g.Nodes))
	for i, n := range g.Nodes {
		idx[n.ID] = i
	}
	nbrs := make([][]int, len(g.Nodes)) // neighbours in either direction
	for _, e := range g.Edges {
		f, okF := idx[e.From]
		t, okT := idx[e.To]
		if !okF || !okT {
			continue
		}
		nbrs[f] = append(nbrs[f], t)
		nbrs[t] = append(nbrs[t], f)
	}

	row := make([]int, len(g.Nodes))
	for _, r := range ranks {
		for i, n := range cols[r] {
			row[n] = i
		}
	}
	for ci, r := range ranks {
		if ci == 0 {
			continue
		}
		col := cols[r]
		keys := make(map[int]float64, len(col))
		for _, n := range col {
			sum, cnt := 0, 0
			for _, m := range nbrs[n] {
				if g.Nodes[m].Rank < r {
					sum += row[m]
					cnt++
				}
			}
			if cnt == 0 {
				keys[n] = float64(row[n])
			} else {
				keys[n] = float64(sum) / float64(cnt)
			}
		}
		sort.SliceStable(col, func(a, b int) bool { return keys[col[a]] < keys[col[b]] })
		for i, n := range col {
			row[n] = i
		}
	}

	maxRows := 0
	for i := range g.Nodes {
		n := &g.Nodes[i]
		n.X = (n.Rank-minRank)*colPitch + pad
		n.Y = row[i]*rowPitch + pad
		n.W = nodeW
		if row[i]+1 > maxRows {
			maxRows = row[i] + 1
		}
	}
	g.Width = (maxRank-minRank+1)*colPitch - 48 + 2*pad
	g.Height = maxRows*rowPitch + 2*pad
}
