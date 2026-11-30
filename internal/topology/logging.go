package topology

import (
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
)

// Logging ranks, left to right: 0 containers, 1 Docker, 2 Vector, 3 Loki,
// 4 Grafana and Rules, 5 Alertmanager, 6 Notify. Every edge spans one rank.
const (
	rankLogContainer = iota
	rankDocker
	rankVector
	rankLoki
	rankGrafana // Grafana and the alert rules share this column
	rankAlertmanager
	rankNotify
)

// noContainers is the EmptyState text of a stack without containers.
const noContainers = "No containers."

// Logging builds the log pipeline of a stack: each container through Docker
// and Vector to Loki, then Grafana, and from Loki through the rules and
// Alertmanager to notifications. Each container's host line shows its rates
// from rates, keyed by container name, or its service when it has none; its
// edge to Docker has no label, since every container edge meets on one node.
// Only the stack's own containers appear. The result is laid out.
func Logging(st inventory.Stack, rates map[string]logs.Rate) Graph {
	g := Graph{}
	if len(st.Containers) == 0 {
		g.Empty = noContainers
		return g
	}
	pipe := func(name string, rank int) string {
		return g.AddNode(Node{ID: NodeID(KindPipeline, name), Kind: KindPipeline, Name: name,
			Role: "core", Rank: rank})
	}
	docker := pipe("Docker", rankDocker)
	vector := pipe("Vector", rankVector)
	lk := pipe("Loki", rankLoki)
	grafana := pipe("Grafana", rankGrafana)
	rules := pipe("Rules", rankGrafana)
	am := pipe("Alertmanager", rankAlertmanager)
	notify := pipe("Notify", rankNotify)

	for _, c := range st.Containers {
		host := rateLabel(rates[c.Name])
		if host == "" {
			host = c.Service
		}
		id := g.AddNode(Node{ID: NodeID(KindContainer, c.Name), Kind: KindContainer, Name: c.Name, Host: host,
			Href: containerHref(st, c.Name), Rank: rankLogContainer})
		g.AddEdge(id, docker, "", EdgeActive)
	}
	g.AddEdge(docker, vector, "", EdgeActive)
	g.AddEdge(vector, lk, "", EdgeActive)
	g.AddEdge(lk, grafana, "", EdgeActive)
	g.AddEdge(lk, rules, "", EdgeNormal)
	g.AddEdge(rules, am, "", EdgeNormal)
	g.AddEdge(am, notify, "", EdgeNormal)
	Layout(&g)
	return g
}

// rateLabel is "12.3 lines/min · 0.5 errors/min", or "" when the lines rate
// is unknown. An unknown errors rate is left out.
func rateLabel(r logs.Rate) string {
	if r.LinesPerMin == nil {
		return ""
	}
	l, ok := sigDigits(*r.LinesPerMin)
	if !ok {
		return ""
	}
	s := l + " lines/min"
	if r.ErrorsPerMin != nil {
		if e, ok := sigDigits(*r.ErrorsPerMin); ok {
			s += " · " + e + " errors/min"
		}
	}
	return s
}
