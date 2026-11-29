package inventory

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

// inputs is the last good data of every source. build only reads it.
type inputs struct {
	containers []docker.Container
	networks   []docker.Network
	targets    []prom.Target
	datasets   []prom.Sample // the dataset-usage instant query
	alerts     []alertmanager.Alert
	manifests  map[string]manifest.Manifest
	routes     []caddyfile.Route
}

// placedTarget is a target joined to a stack, kept for the alert job rule.
type placedTarget struct {
	t     MetricTarget
	stack string
}

type builder struct {
	in        inputs
	snap      Snapshot
	stacks    map[string]*Stack
	hosts     hostIndex
	byName    map[string]*docker.Container
	usage     datasetUsage
	placedTgt []placedTarget
}

// build joins in into a Snapshot. It is pure: no I/O, no clock.
func build(in inputs, now time.Time) Snapshot {
	b := &builder{
		in: in, stacks: map[string]*Stack{},
		hosts: newHostIndex(in.containers), byName: map[string]*docker.Container{},
		usage: newDatasetUsage(in.datasets),
	}
	b.snap.BuiltAt = now
	for i := range in.containers {
		b.byName[in.containers[i].Name] = &in.containers[i]
	}
	b.containers()
	b.manifestStacks()
	b.networks()
	b.mounts()
	b.routes()
	b.targets()
	b.alerts()

	names := make([]string, 0, len(b.stacks))
	for n := range b.stacks {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		st := b.stacks[n]
		st.Health = health(st)
		sortStack(st)
		b.snap.Stacks = append(b.snap.Stacks, *st)
	}
	slices.SortFunc(b.snap.Unmanaged, func(a, c Container) int { return cmp.Compare(a.Name, c.Name) })
	slices.SortFunc(b.snap.HostTargets, cmpTarget)
	slices.SortFunc(b.snap.HostAlerts, cmpAlert)
	return b.snap
}

func (b *builder) stack(name string) *Stack {
	st := b.stacks[name]
	if st == nil {
		st = &Stack{Name: name}
		b.stacks[name] = st
	}
	return st
}

func (b *builder) containers() {
	for _, c := range b.in.containers {
		out := toContainer(c)
		if c.Project == "" {
			b.snap.Unmanaged = append(b.snap.Unmanaged, out)
			continue
		}
		st := b.stack(c.Project)
		st.Source = SourceDocker
		st.Containers = append(st.Containers, out)
		if c.Service != "" && !slices.Contains(st.Services, c.Service) {
			st.Services = append(st.Services, c.Service)
		}
	}
}

func toContainer(c docker.Container) Container {
	return Container{
		ID: c.ID, Name: c.Name, Project: c.Project, Service: c.Service, Image: c.Image, ImageID: c.ImageID,
		State: c.State, Health: c.Health, RestartCount: c.RestartCount, StartedAt: c.StartedAt, CreatedAt: c.CreatedAt,
		DependsOn: c.DependsOn, EnvKeys: c.EnvKeys, Ports: c.Ports, Networks: c.Networks, Mounts: c.Mounts,
		MemLimit: c.MemLimit, NanoCPUs: c.NanoCPUs,
	}
}

func (b *builder) manifestStacks() {
	for name, m := range b.in.manifests {
		st := b.stack(name)
		if st.Source == SourceDocker {
			st.Source = SourceBoth
		} else {
			st.Source = SourceManifest
		}
		st.Description, st.ReadmeURL = m.Description, m.ReadmeURL
		for _, v := range m.Volumes {
			st.Volumes = append(st.Volumes, Volume{
				Name: v.Name, Class: v.Class, Dataset: v.Dataset, Path: v.Path,
				QuotaBytes: v.QuotaBytes, Snapshot: v.Snapshot, UsedBytes: b.usage.used(v.Dataset),
			})
		}
	}
}

func (b *builder) networks() {
	type netInfo struct {
		driver   string
		internal bool
	}
	info := map[string]netInfo{}
	for _, n := range b.in.networks {
		info[n.Name] = netInfo{n.Driver, n.Internal}
	}
	projects := map[string]map[string]bool{} // network -> projects ("" for unmanaged)
	for _, c := range b.in.containers {
		for _, n := range c.Networks {
			if projects[n.Name] == nil {
				projects[n.Name] = map[string]bool{}
			}
			projects[n.Name][c.Project] = true
		}
	}
	for _, c := range b.in.containers {
		if c.Project == "" {
			continue
		}
		st := b.stacks[c.Project]
		for _, n := range c.Networks {
			i := slices.IndexFunc(st.Networks, func(r NetworkRef) bool { return r.Name == n.Name })
			if i < 0 {
				st.Networks = append(st.Networks, NetworkRef{
					Name: n.Name, Driver: info[n.Name].driver, Internal: info[n.Name].internal,
					Shared: len(projects[n.Name]) > 1,
				})
				i = len(st.Networks) - 1
			}
			st.Networks[i].Containers = append(st.Networks[i].Containers, c.Name)
		}
	}
}

func (b *builder) mounts() {
	for _, c := range b.in.containers {
		if c.Project == "" {
			continue
		}
		st := b.stacks[c.Project]
		vols := b.in.manifests[c.Project].Volumes
		for _, m := range c.Mounts {
			ref := MountRef{Container: c.Name, Type: m.Type, Source: m.Source, Destination: m.Destination, RW: m.RW}
			i := slices.IndexFunc(vols, func(v manifest.Volume) bool { return v.Path != "" && v.Path == m.Source })
			if i >= 0 {
				ref.Volume = vols[i].Name
				ref.Dataset = vols[i].Dataset
			}
			if ref.Dataset == "" {
				ref.Dataset, ref.Inferred = b.usage.infer(m.Source)
			}
			if ref.Dataset != "" {
				ref.UsedBytes = b.usage.used(ref.Dataset)
			}
			st.Mounts = append(st.Mounts, ref)
		}
	}
}

// routes merges manifest and Caddyfile routes. A manifest route wins over any
// Caddyfile route with the same (FQDN, path); between manifests, the first
// stack by name wins, as the manifest loader reports.
func (b *builder) routes() {
	var all []Route
	seen := map[string]bool{}
	names := make([]string, 0, len(b.in.manifests))
	for n := range b.in.manifests {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		for _, r := range b.in.manifests[n].Routes {
			k := routeKey(r.FQDN, r.Path)
			if seen[k] {
				continue
			}
			seen[k] = true
			all = append(all, Route{
				Stack: n, FQDN: r.FQDN, Path: r.Path, Upstream: r.Upstream, Static: r.Static,
				Exposure: r.Exposure, Verified: true, Source: RouteManifest,
			})
		}
	}
	for _, r := range b.in.routes {
		if seen[routeKey(r.FQDN, r.Path)] {
			continue
		}
		all = append(all, Route{
			Stack: r.Stack, FQDN: r.FQDN, Path: r.Path, Upstream: r.Upstream,
			Static: r.Static != "", StaticDir: r.Static,
			Exposure: string(r.Exposure), Verified: r.Verified, Source: RouteCaddyfile,
		})
	}
	for _, r := range all {
		if r.Path == "" {
			r.Path = "/"
		}
		var c *docker.Container
		reason, cands := "", []string(nil)
		if r.Upstream != "" {
			c, reason, cands = b.hosts.resolve(hostOf(r.Upstream))
			if c != nil {
				r.Container = c.Name
			}
		}
		st := b.stacks[r.Stack]
		switch {
		case st != nil:
		case c != nil && c.Project != "":
			r.Stack = c.Project
			st = b.stacks[c.Project]
		case c != nil:
			reason = ReasonUnmanaged
		case reason == "":
			reason = ReasonNoStack
		}
		if st != nil {
			st.Routes = append(st.Routes, r)
		}
		if reason != "" {
			b.snap.Unmatched.Routes = append(b.snap.Unmatched.Routes, UnmatchedRoute{Route: r, Reason: reason, Candidates: cands})
		}
	}
	slices.SortFunc(b.snap.Unmatched.Routes, func(a, c UnmatchedRoute) int { return cmpRoute(a.Route, c.Route) })
}

func (b *builder) targets() {
	for _, t := range b.in.targets {
		mt := MetricTarget{Job: t.Job, Instance: t.ScrapeURL, Health: t.Health, LastError: t.LastError}
		host := hostOf(t.ScrapeURL)
		if host == hostAgent {
			b.snap.HostTargets = append(b.snap.HostTargets, mt)
			continue
		}
		c, reason, cands := b.hosts.resolve(host)
		if c == nil {
			b.snap.Unmatched.Targets = append(b.snap.Unmatched.Targets, UnmatchedTarget{Target: mt, Reason: reason, Candidates: cands})
			continue
		}
		mt.Container = c.Name
		if c.Project == "" {
			b.snap.HostTargets = append(b.snap.HostTargets, mt)
			continue
		}
		st := b.stacks[c.Project]
		st.Targets = append(st.Targets, mt)
		b.placedTgt = append(b.placedTgt, placedTarget{mt, c.Project})
	}
	slices.SortFunc(b.snap.Unmatched.Targets, func(a, c UnmatchedTarget) int { return cmpTarget(a.Target, c.Target) })
}

// alerts places each alert by the first rule that names exactly one stack:
// compose_project, then container or name, then job via its targets, then the
// instance host via route FQDNs. The rest go to HostAlerts.
func (b *builder) alerts() {
	for _, a := range b.in.alerts {
		out := Alert{
			Fingerprint: a.Fingerprint, Name: a.Name, Severity: a.Severity, State: a.State,
			Labels: a.Labels, Annotations: a.Annotations, StartsAt: a.StartsAt,
			SilencedBy: a.SilencedBy, InhibitedBy: a.InhibitedBy,
		}
		out.Stack, out.MatchedBy = b.placeAlert(a.Labels)
		if out.Stack == "" {
			b.snap.HostAlerts = append(b.snap.HostAlerts, out)
			continue
		}
		st := b.stacks[out.Stack]
		st.Alerts = append(st.Alerts, out)
	}
}

func (b *builder) placeAlert(l map[string]string) (stack, rule string) {
	if p := l["compose_project"]; p != "" && b.stacks[p] != nil {
		return p, MatchProject
	}
	for _, k := range []string{"container", "name"} {
		if c := b.byName[l[k]]; l[k] != "" && c != nil && c.Project != "" {
			return c.Project, MatchContainer
		}
	}
	if job := l["job"]; job != "" {
		var cands []placedTarget
		for _, p := range b.placedTgt {
			if p.t.Job == job {
				cands = append(cands, p)
			}
		}
		if inst := l["instance"]; inst != "" {
			var narrowed []placedTarget
			for _, p := range cands {
				if strings.EqualFold(p.t.Instance, inst) {
					narrowed = append(narrowed, p)
				}
			}
			if len(narrowed) > 0 {
				cands = narrowed
			}
		}
		if s := onlyStack(cands, func(p placedTarget) string { return p.stack }); s != "" {
			return s, MatchJob
		}
	}
	if host := hostOf(l["instance"]); host != "" {
		var stacks []string
		for _, st := range b.stacks {
			for _, r := range st.Routes {
				if strings.EqualFold(r.FQDN, host) {
					stacks = append(stacks, st.Name)
				}
			}
		}
		if s := onlyStack(stacks, func(s string) string { return s }); s != "" {
			return s, MatchInstance
		}
	}
	return "", ""
}

// onlyStack returns the stack every item names, or "" for none or several.
func onlyStack[T any](items []T, stackOf func(T) string) string {
	s := ""
	for _, it := range items {
		switch v := stackOf(it); {
		case s == "":
			s = v
		case v != s:
			return ""
		}
	}
	return s
}

// health is: empty with no containers; down when none is running; degraded
// when any is unhealthy or exited, or any of the stack's targets is down; ok
// otherwise.
func health(st *Stack) string {
	if len(st.Containers) == 0 {
		return HealthEmpty
	}
	running := false
	degraded := false
	for _, c := range st.Containers {
		if c.State == "running" {
			running = true
		}
		if c.Health == "unhealthy" || c.State == "exited" {
			degraded = true
		}
	}
	for _, t := range st.Targets {
		if t.Health == "down" {
			degraded = true
		}
	}
	switch {
	case !running:
		return HealthDown
	case degraded:
		return HealthDegraded
	}
	return HealthOK
}

func sortStack(st *Stack) {
	slices.Sort(st.Services)
	slices.SortFunc(st.Containers, func(a, c Container) int { return cmp.Compare(a.Name, c.Name) })
	slices.SortFunc(st.Networks, func(a, c NetworkRef) int { return cmp.Compare(a.Name, c.Name) })
	for i := range st.Networks {
		slices.Sort(st.Networks[i].Containers)
	}
	slices.SortFunc(st.Mounts, func(a, c MountRef) int {
		return cmp.Or(cmp.Compare(a.Container, c.Container), cmp.Compare(a.Destination, c.Destination))
	})
	slices.SortFunc(st.Routes, cmpRoute)
	slices.SortFunc(st.Volumes, func(a, c Volume) int { return cmp.Compare(a.Name, c.Name) })
	slices.SortFunc(st.Targets, cmpTarget)
	slices.SortFunc(st.Alerts, cmpAlert)
}

func cmpRoute(a, c Route) int {
	return cmp.Or(cmp.Compare(strings.ToLower(a.FQDN), strings.ToLower(c.FQDN)), cmp.Compare(a.Path, c.Path), cmp.Compare(a.Source, c.Source))
}

func cmpTarget(a, c MetricTarget) int {
	return cmp.Or(cmp.Compare(a.Job, c.Job), cmp.Compare(a.Instance, c.Instance))
}

func cmpAlert(a, c Alert) int {
	return cmp.Or(cmp.Compare(a.Name, c.Name), cmp.Compare(a.Fingerprint, c.Fingerprint))
}
