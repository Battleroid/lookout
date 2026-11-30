package topology

import "sort"

// fallbackIcon is the icon of a node whose kind or name is not in the maps.
const fallbackIcon = "server"

// kindIcons maps a node kind to a kit icon. Icons are never taken from
// inventory strings.
var kindIcons = map[Kind]string{
	KindInternet:  "cloud",
	KindLAN:       "home",
	KindRouter:    "network",
	KindProxy:     "lock",
	KindRoute:     "link",
	KindContainer: "server",
	KindPath:      "folder",
	KindVolume:    "database",
	KindDataset:   "database",
	KindPool:      "database",
	KindSnapshots: "refresh",
}

// pipelineIcons maps the fixed pipeline node names to a kit icon.
var pipelineIcons = map[string]string{
	"Docker":       "server",
	"Vector":       "activity",
	"Loki":         "file",
	"Grafana":      "chart",
	"Rules":        "shield",
	"Alertmanager": "bell",
	"Notify":       "inbox",
}

// iconFor is the icon of a node: by kind, and by name for pipeline nodes.
func iconFor(k Kind, name string) string {
	if k == KindPipeline {
		if i, ok := pipelineIcons[name]; ok {
			return i
		}
		return fallbackIcon
	}
	if i, ok := kindIcons[k]; ok {
		return i
	}
	return fallbackIcon
}

// Icons lists every icon name the maps can produce, sorted and without
// duplicates, so a test can check them against the kit.
func Icons() []string {
	set := map[string]bool{fallbackIcon: true}
	for _, i := range kindIcons {
		set[i] = true
	}
	for _, i := range pipelineIcons {
		set[i] = true
	}
	out := make([]string, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	sort.Strings(out)
	return out
}

// LegendItem is one swatch of a diagram's legend. Text is fixed.
type LegendItem struct {
	Text   string
	Color  string // CSS custom property value for the swatch, from a fixed set
	Dashed bool
}

// Legend lists the swatches for the edge states the graph uses, plain edges
// included. It is empty unless more than one style is in use or an edge joins
// two nodes of one column: such a (dependency) edge is drawn without text, so
// the legend is what names it.
func (g Graph) Legend() []LegendItem {
	used := map[EdgeState]bool{}
	rank := make(map[string]int, len(g.Nodes))
	for _, n := range g.Nodes {
		rank[n.ID] = n.Rank
	}
	sameColumn := false
	for _, e := range g.Edges {
		used[e.State] = true
		fromRank, okF := rank[e.From]
		toRank, okT := rank[e.To]
		sameColumn = sameColumn || (okF && okT && fromRank == toRank)
	}
	if len(used) < 2 && !sameColumn {
		return nil
	}
	active, plain, async := g.ActiveLegend, g.PlainLegend, g.AsyncLegend
	if active == "" {
		active = "request path"
	}
	if plain == "" {
		plain = "link"
	}
	if async == "" {
		async = "scheduled"
	}
	var out []LegendItem
	if used[EdgeActive] {
		out = append(out, LegendItem{Text: active, Color: "--c:var(--accent)"})
	}
	if used[EdgeNormal] {
		out = append(out, LegendItem{Text: plain, Color: "--c:var(--ink-muted)"})
	}
	if used[EdgeAsync] {
		out = append(out, LegendItem{Text: async, Color: "--c:var(--ink-muted)", Dashed: true})
	}
	if used[EdgeDown] {
		out = append(out, LegendItem{Text: "failing", Color: "--c:var(--down)", Dashed: true})
	}
	return out
}
