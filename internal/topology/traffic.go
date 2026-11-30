package topology

import (
	"math"
	"strconv"
	"strings"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

// Traffic ranks, left to right: 0 Internet (and LAN without a router), 1
// Router (and LAN beside it), 2 Caddy, 3 routes, 4 containers. Every edge but
// depends_on spans one rank, or LAN's two across an empty column, so none
// runs under a node.
const (
	rankEntry = iota
	rankRouter
	rankProxy
	rankRoute
	rankContainer
)

// noRoutes is the note shown when no route points at the stack.
const noRoutes = "No routes point at this stack."

// Traffic builds the request path of a stack: internet and LAN through the
// router and Caddy to each route, then to its container, plus depends_on
// edges between containers. Every container of the stack appears. The result
// is laid out.
func Traffic(st inventory.Stack, r readings.Readings) Graph {
	g := Graph{PlainLegend: "depends on", AsyncLegend: "unknown"}
	// Containers first, so every one appears.
	svc := map[string][]string{} // service -> container node ids
	byName := map[string]string{}
	for _, c := range st.Containers {
		id := g.AddNode(Node{ID: NodeID(KindContainer, c.Name), Kind: KindContainer, Name: c.Name, Host: c.Service,
			Href: containerHref(st, c.Name), Rank: rankContainer})
		byName[c.Name] = id
		if c.Service != "" {
			svc[c.Service] = append(svc[c.Service], id)
		}
	}

	if len(st.Routes) > 0 {
		addRoutes(&g, st, r, byName)
	} else {
		g.Empty = noRoutes
	}

	for _, c := range st.Containers {
		from := byName[c.Name]
		for _, dep := range c.DependsOn {
			for _, to := range svc[dep] {
				g.AddEdge(from, to, "depends on", EdgeNormal)
			}
		}
	}
	Layout(&g)
	return g
}

// addRoutes adds the entry points, Caddy, the routes and their container edges.
func addRoutes(g *Graph, st inventory.Stack, r readings.Readings, byName map[string]string) {
	var inet, lan, unknown bool
	for _, rt := range st.Routes {
		switch rt.Exposure {
		case "public", "basic_auth", "basic_auth_external":
			inet = true
		case "lan_only":
			lan = true
		default:
			unknown = true
		}
	}
	caddy := g.AddNode(Node{ID: NodeID(KindProxy, string(KindProxy)), Kind: KindProxy, Name: "Caddy",
		Role: "core", Rank: rankProxy})
	if inet || unknown {
		in := g.AddNode(Node{ID: NodeID(KindInternet, string(KindInternet)), Kind: KindInternet, Name: "Internet",
			Role: "edge", Rank: rankEntry})
		router := g.AddNode(Node{ID: NodeID(KindRouter, string(KindRouter)), Kind: KindRouter, Name: "Router",
			Role: "edge", Rank: rankRouter})
		if inet {
			g.AddEdge(in, router, "", EdgeActive)
		} else {
			g.AddEdge(in, router, "unknown", EdgeAsync)
		}
		g.AddEdge(router, caddy, "", EdgeActive)
	}
	if lan || unknown {
		// Beside the router when there is one, so LAN -> Caddy does not run under it.
		lanRank := rankEntry
		if inet || unknown {
			lanRank = rankRouter
		}
		l := g.AddNode(Node{ID: NodeID(KindLAN, string(KindLAN)), Kind: KindLAN, Name: "LAN",
			Role: "edge", Rank: lanRank})
		if lan {
			g.AddEdge(l, caddy, "", EdgeActive)
		} else {
			g.AddEdge(l, caddy, "unknown", EdgeAsync)
		}
	}

	for _, rt := range st.Routes {
		path := rt.Path
		if path == "" {
			path = "/"
		}
		exp := rt.Exposure
		if exp == "" {
			exp = "unknown"
		}
		n := Node{ID: NodeID(KindRoute, rt.FQDN+"\x00"+rt.Path), Kind: KindRoute, Name: rt.FQDN,
			Host: path + " · " + exp, Rank: rankRoute}
		var hr readings.HostReading
		if k, ok := readings.HostKey(rt.FQDN); ok {
			hr = r.Hosts[k]
		}
		state := EdgeActive
		if hr.ProbeUp != nil && !*hr.ProbeUp {
			n.Status = "down"
			state = EdgeDown
		}
		id := g.AddNode(n)
		label := ""
		if v, ok := hr.Requests.Last(); ok {
			label = reqLabel(v)
		}
		g.AddEdge(caddy, id, label, state)
		if c, ok := byName[rt.Container]; ok {
			g.AddEdge(id, c, portLabel(rt.Upstream), EdgeActive)
		}
	}
}

// reqLabel formats a request rate with three significant digits, "<0.1"
// below 0.1, or "" when the value is not a usable rate.
func reqLabel(v float64) string {
	s, ok := shortRate(v)
	if !ok {
		return ""
	}
	return s + " req/s"
}

// shortRate is sigDigits, but "<0.1" for a rate above 0 and below 0.1, so a
// label stays short enough to fit between two columns.
func shortRate(v float64) (string, bool) {
	if v > 0 && v < 0.1 {
		return "<0.1", true
	}
	return sigDigits(v)
}

// sigDigits formats v with three significant digits and no trailing zeros. It
// reports false when v is NaN, infinite or negative.
func sigDigits(v float64) (string, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return "", false
	}
	dec := 2
	if v > 0 {
		dec = 2 - int(math.Floor(math.Log10(v)))
	}
	dec = max(0, min(dec, 12))
	s := strconv.FormatFloat(v, 'f', dec, 64)
	if dec > 0 && strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s, true
}

// portLabel is the part of upstream after the last ":", or "" when that is
// not a number.
func portLabel(upstream string) string {
	i := strings.LastIndexByte(upstream, ':')
	if i < 0 {
		return ""
	}
	p := upstream[i+1:]
	if p == "" || len(p) > 5 {
		return ""
	}
	for _, c := range p {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return p
}
