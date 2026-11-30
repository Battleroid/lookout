package topology

import (
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

var safeID = regexp.MustCompile(`^n[0-9a-f]{12}$`)

func ctr(name, svc string, deps ...string) inventory.Container {
	return inventory.Container{Name: name, Service: svc, DependsOn: deps}
}

func rt(fqdn, exposure, container, upstream string) inventory.Route {
	return inventory.Route{FQDN: fqdn, Path: "/", Exposure: exposure, Container: container, Upstream: upstream}
}

func kinds(g Graph) map[Kind]int {
	m := map[Kind]int{}
	for _, n := range g.Nodes {
		m[n.Kind]++
	}
	return m
}

func find(g Graph, k Kind, name string) (Node, bool) {
	for _, n := range g.Nodes {
		if n.Kind == k && n.Name == name {
			return n, true
		}
	}
	return Node{}, false
}

func hasEdge(g Graph, from, to Node, label string, st EdgeState) bool {
	for _, e := range g.Edges {
		if e.From == from.ID && e.To == to.ID && e.Label == label && e.State == st {
			return true
		}
	}
	return false
}

func checkIDs(t *testing.T, g Graph) {
	t.Helper()
	for _, n := range g.Nodes {
		if !safeID.MatchString(n.ID) {
			t.Errorf("unsafe id %q", n.ID)
		}
	}
}

func upReadings(fqdn string, rate float64, up *bool) readings.Readings {
	k, _ := readings.HostKey(fqdn)
	return readings.Readings{Hosts: map[string]readings.HostReading{k: {
		Requests: readings.Series{Points: []float64{rate}}, ProbeUp: up,
	}}}
}

func TestTrafficPublicAndLan(t *testing.T) {
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{ctr("web-app-1", "app"), ctr("web-db-1", "db")},
		Routes: []inventory.Route{
			rt("app.example.com", "public", "web-app-1", "web-app-1:8080"),
			rt("lan.example.com", "lan_only", "web-db-1", "web-db-1:5432"),
		}}
	g := Traffic(st, upReadings("app.example.com", 12.34, nil))
	checkIDs(t, g)
	k := kinds(g)
	if k[KindInternet] != 1 || k[KindLAN] != 1 || k[KindRouter] != 1 || k[KindProxy] != 1 || k[KindRoute] != 2 || k[KindContainer] != 2 {
		t.Fatalf("kinds = %v", k)
	}
	inet, _ := find(g, KindInternet, "Internet")
	lan, _ := find(g, KindLAN, "LAN")
	router, _ := find(g, KindRouter, "Router")
	caddy, _ := find(g, KindProxy, "Caddy")
	if caddy.Role != "core" {
		t.Errorf("caddy role %q", caddy.Role)
	}
	ra, _ := find(g, KindRoute, "app.example.com")
	rl, _ := find(g, KindRoute, "lan.example.com")
	ca, _ := find(g, KindContainer, "web-app-1")
	cd, _ := find(g, KindContainer, "web-db-1")
	if ra.Host != "/ · public" {
		t.Errorf("host %q", ra.Host)
	}
	if ra.Href != "" || rl.Href != "" {
		t.Error("route has href")
	}
	if ca.Href != "/stacks/web/c/web-app-1" {
		t.Errorf("href %q", ca.Href)
	}
	for _, c := range []struct {
		f, t  Node
		l     string
		state EdgeState
	}{
		{inet, router, "", EdgeActive}, {router, caddy, "", EdgeActive}, {lan, caddy, "", EdgeActive},
		{caddy, ra, "12.3 req/s", EdgeActive}, {caddy, rl, "", EdgeActive},
		{ra, ca, "8080", EdgeActive}, {rl, cd, "5432", EdgeActive},
	} {
		if !hasEdge(g, c.f, c.t, c.l, c.state) {
			t.Errorf("missing edge %s -> %s %q %q in %+v", c.f.Name, c.t.Name, c.l, c.state, g.Edges)
		}
	}
	if len(g.Edges) != 7 {
		t.Errorf("edges = %d: %+v", len(g.Edges), g.Edges)
	}
	if ra.Rank != 3 || ca.Rank != 4 || caddy.Rank != 2 || router.Rank != 1 || lan.Rank != 1 || inet.Rank != 0 || g.Width == 0 {
		t.Errorf("ranks/layout: %+v %+v", ra, g)
	}
}

func TestTrafficProbeDown(t *testing.T) {
	down := false
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{ctr("web-app-1", "app")},
		Routes: []inventory.Route{rt("app.example.com", "basic_auth", "web-app-1", "web-app-1:80")}}
	g := Traffic(st, upReadings("App.Example.com", 0.5, &down))
	r, _ := find(g, KindRoute, "app.example.com")
	caddy, _ := find(g, KindProxy, "Caddy")
	if r.Status != "down" {
		t.Errorf("status %q", r.Status)
	}
	if !hasEdge(g, caddy, r, "0.5 req/s", EdgeDown) {
		t.Errorf("edges %+v", g.Edges)
	}
	if _, ok := find(g, KindInternet, "Internet"); !ok {
		t.Error("basic_auth should be reachable from the internet")
	}
}

func TestTrafficUnknownExposure(t *testing.T) {
	for _, exp := range []string{"unknown", ""} {
		st := inventory.Stack{Name: "web", Routes: []inventory.Route{rt("a.example.com", exp, "", "")}}
		g := Traffic(st, readings.Readings{})
		inet, ok1 := find(g, KindInternet, "Internet")
		lan, ok2 := find(g, KindLAN, "LAN")
		router, _ := find(g, KindRouter, "Router")
		caddy, _ := find(g, KindProxy, "Caddy")
		if !ok1 || !ok2 {
			t.Fatalf("%q: entries missing", exp)
		}
		if !hasEdge(g, inet, router, "unknown", EdgeAsync) || !hasEdge(g, lan, caddy, "unknown", EdgeAsync) {
			t.Errorf("%q: edges %+v", exp, g.Edges)
		}
		if !hasEdge(g, router, caddy, "", EdgeActive) {
			t.Errorf("%q: router->caddy missing: %+v", exp, g.Edges)
		}
	}
}

func TestTrafficDependsCycleMissing(t *testing.T) {
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{
		ctr("web-a-1", "a", "b", "a", "ghost"), ctr("web-b-1", "b", "a"),
	}}
	g := Traffic(st, readings.Readings{})
	checkIDs(t, g)
	a, _ := find(g, KindContainer, "web-a-1")
	b, _ := find(g, KindContainer, "web-b-1")
	if !hasEdge(g, a, b, "depends on", EdgeNormal) || !hasEdge(g, b, a, "depends on", EdgeNormal) {
		t.Errorf("cycle edges missing: %+v", g.Edges)
	}
	if len(g.Edges) != 2 {
		t.Errorf("edges %+v", g.Edges)
	}
	if g.Height == 0 {
		t.Error("not laid out")
	}
}

func TestTrafficNoRoutes(t *testing.T) {
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{ctr("web-a-1", "a"), ctr("web-b-1", "b")}}
	g := Traffic(st, readings.Readings{})
	if g.Empty != "No routes point at this stack." {
		t.Errorf("empty %q", g.Empty)
	}
	k := kinds(g)
	if k[KindContainer] != 2 || k[KindRoute] != 0 || k[KindInternet] != 0 || k[KindLAN] != 0 || k[KindRouter] != 0 {
		t.Errorf("kinds %v", k)
	}
}

func TestTrafficHostileFQDN(t *testing.T) {
	st := inventory.Stack{Name: "crowd", Containers: []inventory.Container{ctr("crowd.web.1", "web")},
		Routes: []inventory.Route{
			rt("<img>.crowd.example.com", "public", "crowd.web.1", "crowd.web.1:80"),
			{FQDN: "<img>.crowd.example.com", Path: "/api", Exposure: "public"},
		}}
	g := Traffic(st, readings.Readings{})
	checkIDs(t, g)
	n := 0
	for _, x := range g.Nodes {
		if x.Kind == KindRoute {
			n++
			if x.Name != "<img>.crowd.example.com" || x.Href != "" {
				t.Errorf("route %+v", x)
			}
		}
	}
	if n != 2 {
		t.Errorf("same fqdn, different path must be two nodes, got %d", n)
	}
}

func TestTrafficPromDown(t *testing.T) {
	st := inventory.Stack{Name: "web", Containers: []inventory.Container{ctr("web-a-1", "a")},
		Routes: []inventory.Route{rt("a.example.com", "public", "web-a-1", "web-a-1:80"), rt("é.example.com", "public", "web-a-1", "weird")}}
	for _, r := range []readings.Readings{{}, upReadings("a.example.com", math.NaN(), nil)} {
		g := Traffic(st, r)
		for _, e := range g.Edges {
			if strings.Contains(e.Label, "req/s") {
				t.Errorf("label %q", e.Label)
			}
		}
	}
	g := Traffic(st, readings.Readings{})
	caddy, _ := find(g, KindProxy, "Caddy")
	r, _ := find(g, KindRoute, "a.example.com")
	if !hasEdge(g, caddy, r, "", EdgeActive) {
		t.Errorf("edges %+v", g.Edges)
	}
}

func TestTrafficUnmanagedNoHref(t *testing.T) {
	st := inventory.Stack{Name: inventory.UnmanagedStack, Containers: []inventory.Container{ctr("loose", "")}}
	g := Traffic(st, readings.Readings{})
	if c, _ := find(g, KindContainer, "loose"); c.Href != "" {
		t.Errorf("href %q", c.Href)
	}
}
