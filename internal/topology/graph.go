// Package topology is the graph model and layered layout behind the stack
// page diagrams. It knows nothing about pages or HTTP; builders fill a Graph
// and Layout positions it.
package topology

import (
	"crypto/sha256"
	"encoding/hex"
)

// Kind is the type of a node.
type Kind string

const (
	KindInternet  Kind = "internet"
	KindLAN       Kind = "lan"
	KindRouter    Kind = "router"
	KindProxy     Kind = "proxy"
	KindRoute     Kind = "route"
	KindContainer Kind = "container"
	KindPipeline  Kind = "pipeline"
	KindPath      Kind = "path"
	KindVolume    Kind = "volume"
	KindDataset   Kind = "dataset"
	KindPool      Kind = "pool"
	KindSnapshots Kind = "snapshots"
)

// EdgeState selects the edge style.
type EdgeState string

const (
	EdgeNormal EdgeState = ""
	EdgeActive EdgeState = "active"
	EdgeAsync  EdgeState = "async"
	EdgeDown   EdgeState = "down"
)

// Node is one box in a diagram. Layout fills X, Y and W.
type Node struct {
	ID       string // see NodeID
	Kind     Kind
	Name     string // .pb-node__name text
	Host     string // .pb-node__host text, optional
	HostLong string // Host in full, for its title and screen readers, when Host is short; optional
	Icon     string // kit icon name, from a fixed per-Kind map only
	Role     string // "", "edge", "core" (kit data-role)
	Status   string // "", "down" (kit data-status)
	Href     string // optional in-app link, set only by builders from validated names
	Rank     int    // column, set by the builder
	X, Y, W  int    // set by Layout, px
}

// Edge joins two nodes by ID.
type Edge struct {
	From, To string
	Label    string
	State    EdgeState
}

// Graph is a set of nodes and edges plus the laid-out size in px.
type Graph struct {
	Nodes         []Node
	Edges         []Edge
	Width, Height int
	Empty         string // fixed EmptyState text when nothing to draw
	// ActiveLegend, PlainLegend and AsyncLegend name active, plain and async
	// edges in the legend (defaults "request path", "link" and "scheduled").
	// Fixed text, set by the builders.
	ActiveLegend, PlainLegend, AsyncLegend string
}

// NodeID returns "n" plus the first 12 hex characters of
// SHA-256(kind + "\x00" + key), so no inventory string becomes an id.
func NodeID(kind Kind, key string) string {
	sum := sha256.Sum256([]byte(string(kind) + "\x00" + key))
	return "n" + hex.EncodeToString(sum[:])[:12]
}

// AddNode appends n, with its icon set from the fixed maps, unless a node with the same ID exists (the first wins)
// and returns the ID.
func (g *Graph) AddNode(n Node) string {
	for _, e := range g.Nodes {
		if e.ID == n.ID {
			return n.ID
		}
	}
	n.Icon = iconFor(n.Kind, n.Name)
	g.Nodes = append(g.Nodes, n)
	return n.ID
}

// AddEdge appends an edge, ignoring unknown ids, self-loops and exact
// duplicates.
func (g *Graph) AddEdge(from, to, label string, st EdgeState) {
	if from == to {
		return
	}
	var haveFrom, haveTo bool
	for _, n := range g.Nodes {
		haveFrom = haveFrom || n.ID == from
		haveTo = haveTo || n.ID == to
	}
	if !haveFrom || !haveTo {
		return
	}
	e := Edge{From: from, To: to, Label: label, State: st}
	for _, x := range g.Edges {
		if x == e {
			return
		}
	}
	g.Edges = append(g.Edges, e)
}
