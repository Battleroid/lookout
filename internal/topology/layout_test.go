package topology

import (
	"fmt"
	"reflect"
	"regexp"
	"testing"
)

func TestNodeIDSafe(t *testing.T) {
	re := regexp.MustCompile(`^n[0-9a-f]{12}$`)
	for _, key := range []string{`"><img>`, "a.b", "../x", ""} {
		id := NodeID(KindContainer, key)
		if !re.MatchString(id) {
			t.Errorf("NodeID(%q) = %q, not safe", key, id)
		}
		if id != NodeID(KindContainer, key) {
			t.Errorf("NodeID(%q) not stable", key)
		}
	}
	if NodeID(KindContainer, "a") == NodeID(KindRoute, "a") {
		t.Error("kind must be part of the id")
	}
}

func node(g *Graph, key string, rank int) string {
	return g.AddNode(Node{ID: NodeID(KindContainer, key), Kind: KindContainer, Name: key, Rank: rank})
}

func byID(g *Graph, id string) Node {
	for _, n := range g.Nodes {
		if n.ID == id {
			return n
		}
	}
	return Node{}
}

func TestLayoutColumnsRows(t *testing.T) {
	g := &Graph{}
	a := node(g, "a", 0)
	b := node(g, "b", 0)
	c := node(g, "c", 2)
	Layout(g)
	for _, id := range []string{a, b} {
		if x := byID(g, id).X; x != 8 {
			t.Errorf("rank 0 x = %d", x)
		}
	}
	if x := byID(g, c).X; x != 2*268+8 {
		t.Errorf("rank 2 x = %d", x)
	}
	if byID(g, a).Y == byID(g, b).Y {
		t.Error("same-column nodes overlap")
	}
	if byID(g, a).W != 180 {
		t.Error("width")
	}
	if g.Width != 3*268-48+16 || g.Height != 2*72+16 {
		t.Errorf("size %dx%d", g.Width, g.Height)
	}
}

func TestLayoutBarycenter(t *testing.T) {
	g := &Graph{}
	a := node(g, "a", 0)
	b := node(g, "b", 0)
	x := node(g, "x", 1) // input row 0, linked to b
	y := node(g, "y", 1) // input row 1, linked to a
	g.AddEdge(a, y, "", "")
	g.AddEdge(b, x, "", "")
	Layout(g)
	if byID(g, y).Y >= byID(g, x).Y {
		t.Errorf("crossing not resolved: y=%d x=%d", byID(g, y).Y, byID(g, x).Y)
	}

	// ties are stable
	g = &Graph{}
	a = node(g, "a", 0)
	p := node(g, "p", 1)
	q := node(g, "q", 1)
	g.AddEdge(a, p, "", "")
	g.AddEdge(a, q, "", "")
	Layout(g)
	if byID(g, p).Y >= byID(g, q).Y {
		t.Error("tie order changed")
	}
}

func TestAddEdgeGuards(t *testing.T) {
	g := &Graph{}
	a := node(g, "a", 0)
	b := node(g, "b", 1)
	if again := node(g, "a", 5); again != a || len(g.Nodes) != 2 || g.Nodes[0].Rank != 0 {
		t.Error("AddNode must keep the first node")
	}
	g.AddEdge(a, "nope", "", "")
	g.AddEdge("nope", a, "", "")
	g.AddEdge(a, a, "", "")
	g.AddEdge(a, b, "l", "active")
	g.AddEdge(a, b, "l", "active")
	if len(g.Edges) != 1 {
		t.Errorf("edges = %d", len(g.Edges))
	}
}

func TestLayoutCycle(t *testing.T) {
	g := &Graph{}
	a := node(g, "a", 1)
	b := node(g, "b", 1)
	g.AddEdge(a, b, "", "")
	g.AddEdge(b, a, "", "")
	Layout(g)
	if len(g.Edges) != 2 {
		t.Errorf("edges = %d", len(g.Edges))
	}
	if byID(g, a).Y == byID(g, b).Y {
		t.Error("overlap")
	}
}

func TestLayoutBig(t *testing.T) {
	g := &Graph{}
	var cs, rs []string
	for i := 0; i < 30; i++ {
		cs = append(cs, node(g, fmt.Sprintf("c%d", i), 4))
	}
	for i := 0; i < 40; i++ {
		k := fmt.Sprintf("r%d", i)
		rs = append(rs, g.AddNode(Node{ID: NodeID(KindRoute, k), Kind: KindRoute, Name: k, Rank: 3}))
	}
	for i, r := range rs {
		g.AddEdge(r, cs[i%30], "", "")
	}
	Layout(g)
	seen := map[[2]int]bool{}
	for _, n := range g.Nodes {
		p := [2]int{n.X, n.Y}
		if seen[p] {
			t.Fatalf("duplicate position %v", p)
		}
		seen[p] = true
	}
	if g.Height != 40*72+16 {
		t.Errorf("height = %d", g.Height)
	}
}

func TestLayoutDeterministic(t *testing.T) {
	build := func() *Graph {
		g := &Graph{}
		var ids []string
		for i := 0; i < 20; i++ {
			ids = append(ids, node(g, fmt.Sprintf("n%d", i), i%4))
		}
		for i := 0; i < 20; i++ {
			g.AddEdge(ids[i], ids[(i*7+3)%20], "", "")
		}
		return g
	}
	a, b := build(), build()
	Layout(a)
	Layout(b)
	if !reflect.DeepEqual(a, b) {
		t.Error("layout not deterministic")
	}
}

func TestLayoutEmpty(t *testing.T) {
	g := &Graph{}
	Layout(g)
	if g.Width != 0 || g.Height != 0 {
		t.Errorf("empty size %dx%d", g.Width, g.Height)
	}
}
