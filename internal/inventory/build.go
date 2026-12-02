package inventory

import (
	"cmp"
	"net"
	"net/url"
	"path"
	"reflect"
	"regexp"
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
	containers   []docker.Container
	networks     []docker.Network
	targets      []prom.Target
	datasets     []prom.Sample // the dataset-usage instant query
	alerts       []alertmanager.Alert
	manifests    map[string]manifest.Manifest
	problems     []manifest.Problem
	routes       []caddyfile.Route
	caddyStats   caddyfile.Stats
	caddyEnabled bool                 // whether manifest routes can be checked against the Caddyfile
	oomAt        map[string]time.Time // newest oom event time by container ID
}

// targetRec is every target, placed or not, kept for the alert job rule.
type targetRec struct {
	t     MetricTarget
	stack string // "" for host and unmatched targets
	// probe is true when the instance label names something other than the
	// scraped host (a blackbox probe, say): the scraped container is then
	// not what the target is about.
	probe bool
}

type builder struct {
	in      inputs
	snap    Snapshot
	stacks  map[string]*Stack
	hosts   hostIndex
	byName  map[string]*docker.Container
	usage   datasetUsage
	targets []targetRec
}

// build joins in into a Snapshot. It is pure: no I/O, no clock.
func build(in inputs, now time.Time) Snapshot {
	b := &builder{
		in: in, stacks: map[string]*Stack{},
		hosts: newHostIndex(in.containers), byName: map[string]*docker.Container{},
		usage: newDatasetUsage(in.datasets),
	}
	b.snap.BuiltAt = now
	for _, p := range in.problems {
		b.snap.ManifestProblems = append(b.snap.ManifestProblems, ManifestProblem{File: p.File, Reason: p.Reason})
	}
	st := in.caddyStats
	b.snap.Caddyfile = CaddyfileStats{Routes: st.Routes, Skipped: st.Skipped, Unverified: st.Unverified, Truncated: st.Truncated}
	for i := range in.containers {
		b.byName[in.containers[i].Name] = &in.containers[i]
	}
	b.addContainers()
	b.addManifests()
	b.addNetworks()
	b.addMounts()
	b.addRoutes()
	b.addTargets()
	b.addAlerts()

	for _, n := range sortedKeys(b.stacks) {
		st := b.stacks[n]
		st.Health = health(st)
		sortStack(st)
		b.snap.Stacks = append(b.snap.Stacks, *st)
	}
	slices.SortFunc(b.snap.Unmanaged, func(a, c Container) int { return cmp.Compare(a.Name, c.Name) })
	slices.SortFunc(b.snap.HostTargets, cmpTarget)
	slices.SortFunc(b.snap.HostAlerts, cmpAlert)
	slices.SortFunc(b.snap.Unmatched.Targets, func(a, c UnmatchedTarget) int { return cmpTarget(a.Target, c.Target) })
	slices.SortFunc(b.snap.Unmatched.Routes, func(a, c UnmatchedRoute) int { return cmpRoute(a.Route, c.Route) })
	slices.SortStableFunc(b.snap.Unmatched.RouteConflicts, func(a, c RouteConflict) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.FQDN), strings.ToLower(c.FQDN)), cmp.Compare(a.Path, c.Path))
	})
	fillNil(reflect.ValueOf(&b.snap).Elem())
	return b.snap
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (b *builder) stack(name string) *Stack {
	st := b.stacks[name]
	if st == nil {
		st = &Stack{Name: name}
		b.stacks[name] = st
	}
	return st
}

func (b *builder) addContainers() {
	for _, c := range b.in.containers {
		out := toContainer(c)
		out.LastOOMAt = b.in.oomAt[c.ID]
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

// toContainer copies the redacted docker shape into inventory-owned types, so
// no docker type is ever part of the snapshot.
func toContainer(c docker.Container) Container {
	out := Container{
		ID: c.ID, Name: c.Name, Project: c.Project, Service: c.Service, Image: c.Image, ImageID: c.ImageID,
		State: c.State, Health: c.Health, RestartCount: c.RestartCount, ExitCode: c.ExitCode, OOMKilled: c.OOMKilled, StartedAt: c.StartedAt, CreatedAt: c.CreatedAt,
		DependsOn: slices.Clone(c.DependsOn), EnvKeys: slices.Clone(c.EnvKeys),
		MemLimit: c.MemLimit, NanoCPUs: c.NanoCPUs,
		Labels: keptLabels(c.Labels),
	}
	for _, p := range c.Ports {
		out.Ports = append(out.Ports, Port{Private: p.Private, Public: p.Public, Type: p.Type, IP: p.IP})
	}
	for _, n := range c.Networks {
		out.Networks = append(out.Networks, NetAttach{Name: n.Name, IP: n.IP, Aliases: slices.Clone(n.Aliases)})
	}
	for _, m := range c.Mounts {
		out.Mounts = append(out.Mounts, Mount{Type: m.Type, Source: m.Source, Destination: m.Destination, RW: m.RW})
	}
	return out
}

// keptLabels copies the labels whose values the Docker client kept. The
// client lists every key but hides the values of the others, and those keys
// are not shown either.
func keptLabels(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		if v == docker.Hidden || !slices.ContainsFunc(docker.KeptLabelPrefixes(), func(p string) bool { return strings.HasPrefix(k, p) }) {
			continue
		}
		out[k] = v
	}
	return out
}

func (b *builder) addManifests() {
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

func (b *builder) addNetworks() {
	info := map[string]docker.Network{}
	for _, n := range b.in.networks {
		info[n.Name] = n
	}
	projects := map[string]map[string]bool{} // network -> projects ("" for unmanaged)
	members := map[string][]NetMember{}      // network -> every container on it
	for _, c := range b.in.containers {
		for _, n := range c.Networks {
			if projects[n.Name] == nil {
				projects[n.Name] = map[string]bool{}
			}
			projects[n.Name][c.Project] = true
			members[n.Name] = append(members[n.Name], NetMember{Container: c.Name, Stack: c.Project, IP: n.IP})
		}
	}
	for _, ms := range members {
		slices.SortFunc(ms, func(a, c NetMember) int {
			return cmp.Or(cmp.Compare(a.Stack, c.Stack), cmp.Compare(a.Container, c.Container))
		})
	}
	add := func(refs []NetworkRef, c docker.Container) []NetworkRef {
		for _, n := range c.Networks {
			i := slices.IndexFunc(refs, func(r NetworkRef) bool { return r.Name == n.Name })
			if i < 0 {
				refs = append(refs, NetworkRef{
					Name: n.Name, Driver: info[n.Name].Driver, Internal: info[n.Name].Internal,
					Shared:  len(projects[n.Name]) > 1,
					Subnets: slices.Clone(info[n.Name].Subnets), Members: slices.Clone(members[n.Name]),
				})
				i = len(refs) - 1
			}
			refs[i].Containers = append(refs[i].Containers, c.Name)
		}
		return refs
	}
	for _, c := range b.in.containers {
		if c.Project == "" {
			b.snap.unmanagedNetworks = add(b.snap.unmanagedNetworks, c)
		} else {
			st := b.stacks[c.Project]
			st.Networks = add(st.Networks, c)
		}
	}
	slices.SortFunc(b.snap.unmanagedNetworks, func(a, c NetworkRef) int { return cmp.Compare(a.Name, c.Name) })
	for i := range b.snap.unmanagedNetworks {
		slices.Sort(b.snap.unmanagedNetworks[i].Containers)
	}
}

// cleanPath is path.Clean for absolute paths, "" for anything else.
func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return path.Clean(p)
}

// addMounts joins container mounts to datasets: a manifest volume whose path
// equals the mount source first; for a manifest data mount, nothing more;
// otherwise the appdata path convention (Inferred). Manifest data mounts no
// container uses are listed on their own.
func (b *builder) addMounts() {
	usedData := map[string]map[string]bool{} // stack -> data mount paths seen on a container
	for _, c := range b.in.containers {
		var st *Stack
		if c.Project != "" {
			st = b.stacks[c.Project]
		}
		m := b.in.manifests[c.Project]
		for _, mt := range c.Mounts {
			src := cleanPath(mt.Source)
			ref := MountRef{Container: c.Name, Type: mt.Type, Source: mt.Source, Destination: mt.Destination, RW: mt.RW}
			if i := slices.IndexFunc(m.Volumes, func(v manifest.Volume) bool { return src != "" && cleanPath(v.Path) == src }); i >= 0 {
				ref.Volume, ref.Dataset = m.Volumes[i].Name, m.Volumes[i].Dataset
			}
			if i := slices.IndexFunc(m.DataMounts, func(d manifest.DataMount) bool { return src != "" && cleanPath(d.Path) == src }); i >= 0 {
				ref.DataMount, ref.ReadOnly, ref.Note = true, m.DataMounts[i].ReadOnly, m.DataMounts[i].Note
				if usedData[c.Project] == nil {
					usedData[c.Project] = map[string]bool{}
				}
				usedData[c.Project][src] = true
			}
			if ref.Dataset == "" && !ref.DataMount {
				ref.Dataset, ref.Inferred = b.usage.infer(src)
			}
			if ref.Dataset != "" {
				ref.UsedBytes = b.usage.used(ref.Dataset)
			}
			if st == nil {
				b.snap.unmanagedMounts = append(b.snap.unmanagedMounts, ref)
				continue
			}
			st.Mounts = append(st.Mounts, ref)
		}
	}
	slices.SortFunc(b.snap.unmanagedMounts, cmpMount)
	for name, m := range b.in.manifests {
		st := b.stacks[name]
		for _, d := range m.DataMounts {
			if usedData[name][cleanPath(d.Path)] {
				continue
			}
			ref := MountRef{Source: d.Path, DataMount: true, ReadOnly: d.ReadOnly, Note: d.Note}
			if i := slices.IndexFunc(m.Volumes, func(v manifest.Volume) bool { return cleanPath(v.Path) == cleanPath(d.Path) }); i >= 0 {
				ref.Volume, ref.Dataset = m.Volumes[i].Name, m.Volumes[i].Dataset
				ref.UsedBytes = b.usage.used(ref.Dataset)
			}
			st.Mounts = append(st.Mounts, ref)
		}
	}
}

// addRoutes merges manifest and Caddyfile routes by (FQDN, path).
//   - Between Caddyfile routes, the first in file order wins; the rest are
//     ConflictDuplicate.
//   - Between manifests, the first stack by name wins, as the manifest loader
//     reports.
//   - A manifest route wins over the Caddyfile on upstream and exposure. With
//     the Caddyfile source on, it is Verified only when a verified Caddyfile
//     route with the same key agrees on upstream, exposure and static; any
//     difference is a ConflictManifest. With it off, it is Verified as
//     declared.
//   - Caddyfile routes keep their own Exposure and Verified as parsed.
func (b *builder) addRoutes() {
	var caddy []caddyfile.Route
	caddyAt := map[string]int{}
	for _, r := range b.in.routes {
		k := routeKey(r.FQDN, r.Path)
		if j, dup := caddyAt[k]; dup {
			first := caddy[j]
			b.conflict(ConflictDuplicate, r.FQDN, r.Path, routeDiff(first.Upstream, r.Upstream, string(first.Exposure), string(r.Exposure), first.Static != "", r.Static != ""),
				first.Upstream, r.Upstream, string(first.Exposure), string(r.Exposure))
			continue
		}
		caddyAt[k] = len(caddy)
		caddy = append(caddy, r)
	}

	var all []Route
	claimed := map[string]bool{}
	for _, n := range sortedKeys(b.in.manifests) {
		for _, r := range b.in.manifests[n].Routes {
			k := routeKey(r.FQDN, r.Path)
			if claimed[k] {
				continue
			}
			claimed[k] = true
			rt := Route{Stack: n, FQDN: r.FQDN, Path: r.Path, Upstream: r.Upstream, Static: r.Static, Exposure: r.Exposure, Source: RouteManifest}
			rt.Verified = !b.in.caddyEnabled
			if b.in.caddyEnabled {
				if j, ok := caddyAt[k]; ok {
					c := caddy[j]
					fields := routeDiff(r.Upstream, c.Upstream, r.Exposure, string(c.Exposure), r.Static, c.Static != "")
					if !c.Verified {
						fields = append(fields, "verified")
					}
					rt.Verified = len(fields) == 0
					if !rt.Verified {
						b.conflict(ConflictManifest, r.FQDN, r.Path, fields, r.Upstream, c.Upstream, r.Exposure, string(c.Exposure))
					}
				} else {
					b.conflict(ConflictManifest, r.FQDN, r.Path, []string{"missing"}, r.Upstream, "", r.Exposure, "")
				}
			}
			all = append(all, rt)
		}
	}
	for _, r := range caddy {
		if claimed[routeKey(r.FQDN, r.Path)] {
			continue
		}
		all = append(all, Route{
			Stack: r.Stack, FQDN: r.FQDN, Path: r.Path, Upstream: r.Upstream,
			Static: r.Static != "", StaticDir: r.Static,
			Exposure: string(r.Exposure), Verified: r.Verified, Source: RouteCaddyfile,
		})
	}
	for _, r := range all {
		b.placeRoute(r)
	}
}

// routeDiff names the fields two routes for one key disagree on.
func routeDiff(up1, up2, exp1, exp2 string, static1, static2 bool) []string {
	var f []string
	if !strings.EqualFold(up1, up2) {
		f = append(f, "upstream")
	}
	if exp1 != exp2 {
		f = append(f, "exposure")
	}
	if static1 != static2 {
		f = append(f, "static")
	}
	return f
}

// conflict records a disagreement: the key, the fields, and only the
// upstream host:port and exposure values (kept first).
func (b *builder) conflict(kind, fqdn, p string, fields []string, keptUp, otherUp, keptExp, otherExp string) {
	if p == "" {
		p = "/"
	}
	c := RouteConflict{FQDN: fqdn, Path: p, Kind: kind, Fields: fields, Upstreams: []string{keptUp}, Exposures: []string{keptExp}}
	if !slices.Equal(fields, []string{"missing"}) {
		c.Upstreams, c.Exposures = append(c.Upstreams, otherUp), append(c.Exposures, otherExp)
	}
	b.snap.Unmatched.RouteConflicts = append(b.snap.Unmatched.RouteConflicts, c)
}

// placeRoute puts a route in its declared stack, else in the stack of the one
// container its upstream names, else in Unmatched.Routes. A placed route
// whose upstream is unresolved is listed in Unmatched.Routes too.
func (b *builder) placeRoute(r Route) {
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

// addTargets places each scrape target: a manifest metrics entry that names
// it wins; otherwise host agents go to HostTargets, and the rest must name
// exactly one container.
func (b *builder) addTargets() {
	for _, t := range b.in.targets {
		mt := MetricTarget{Job: t.Job, Instance: t.ScrapeURL, Health: t.Health, LastError: t.LastError, instance: t.Labels["instance"]}
		host := hostOf(t.ScrapeURL)
		probe := mt.instance != "" && hostOf(mt.instance) != host
		var c *docker.Container
		reason, cands := ReasonNoHost, []string(nil)
		if host != hostAgent {
			c, reason, cands = b.hosts.resolve(host)
		}
		if c != nil {
			mt.Container = c.Name
		}
		stack := b.declaredStack(t, c)
		switch {
		case stack != "":
			mt.Declared = true
			if reason == ReasonAmbiguous {
				// Placed by its declaration, but still shown to check-sources.
				b.snap.Unmatched.Targets = append(b.snap.Unmatched.Targets, UnmatchedTarget{Target: mt, Reason: reason, Candidates: cands})
			}
		case host == hostAgent:
			mt.Container = ""
		case c == nil:
			b.snap.Unmatched.Targets = append(b.snap.Unmatched.Targets, UnmatchedTarget{Target: mt, Reason: reason, Candidates: cands})
		case c.Project != "":
			stack = c.Project
		}
		b.targets = append(b.targets, targetRec{t: mt, stack: stack, probe: probe})
		switch {
		case stack != "":
			st := b.stacks[stack]
			st.Targets = append(st.Targets, mt)
		case host == hostAgent || c != nil:
			b.snap.HostTargets = append(b.snap.HostTargets, mt)
		}
	}
}

// declaredStack returns the first stack (by name) whose manifest metrics
// entry names t: by target host:port (same port, and the same host or the
// same one container by name or alias), or by job when the entry has no
// target.
func (b *builder) declaredStack(t prom.Target, c *docker.Container) string {
	host, port := splitHostPort(t.ScrapeURL)
	for _, n := range sortedKeys(b.in.manifests) {
		for _, m := range b.in.manifests[n].Metrics {
			if m.Target == "" {
				if m.Job == t.Job {
					return n
				}
				continue
			}
			mh, mp := splitHostPort(m.Target)
			if mp == "" || mp != port {
				continue
			}
			if strings.EqualFold(mh, host) {
				return n
			}
			if mc, _, _ := b.hosts.resolve(mh); c != nil && mc == c {
				return n
			}
		}
	}
	return ""
}

func splitHostPort(hp string) (string, string) {
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		return "", ""
	}
	return strings.ToLower(h), p
}

// addAlerts places each alert by the first rule that names exactly one
// stack; the rest go to HostAlerts.
func (b *builder) addAlerts() {
	for _, a := range b.in.alerts {
		out := Alert{
			Fingerprint: a.Fingerprint, Name: a.Name, Severity: a.Severity, State: a.State,
			Labels: maskLabels(a.Labels), Annotations: a.Annotations, StartsAt: a.StartsAt,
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

// maskLabels applies the Docker label rule to alert labels at the inventory
// boundary: cAdvisor can export every container label as container_label_*
// and env as container_env_*, and non-aggregating rules carry them into
// alerts. Env labels are dropped. A container label is mapped back to its
// Docker key (a kept prefix with "." written as "_") and cleaned by
// docker.CleanLabelValue, the same rule the Docker client applies.
func maskLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if strings.HasPrefix(k, "container_env_") {
			continue
		}
		if rest, ok := strings.CutPrefix(k, "container_label_"); ok {
			v = docker.CleanLabelValue(dockerLabelKey(rest), v)
		}
		if k == "instance" {
			v = scrubInstance(v)
		}
		out[k] = v
	}
	return out
}

// scrubInstance removes userinfo, query and fragment from an instance label,
// which can be a probed URL (blackbox). Only a value that starts with a
// scheme and "://" is parsed as a URL; one that does not parse, parses as
// opaque or without a host, or still holds an "@" once cleaned, becomes
// "[url]". Anything else is cut at "?" or "#" and loses what
// precedes the last "@" before the first "/"; if an "@" still remains, it
// becomes "[url]" too.
func scrubInstance(v string) string {
	if schemeRE.MatchString(v) {
		u, err := url.Parse(v)
		if err != nil || u.Opaque != "" || u.Host == "" {
			return "[url]"
		}
		u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
		if out := u.String(); !strings.Contains(out, "@") {
			return out
		}
		return "[url]"
	}
	if j := strings.IndexAny(v, "?#"); j >= 0 {
		v = v[:j]
	}
	host, rest, hasPath := strings.Cut(v, "/")
	if j := strings.LastIndex(host, "@"); j >= 0 {
		v = host[j+1:]
		if hasPath {
			v += "/" + rest
		}
	}
	if strings.Contains(v, "@") {
		return "[url]"
	}
	return v
}

var schemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// dockerLabelKey maps a Prometheus-sanitized label name back to a Docker key
// when it starts with a kept prefix; other names are returned unchanged,
// which no kept prefix matches.
func dockerLabelKey(sanitized string) string {
	for _, p := range docker.KeptLabelPrefixes() {
		if rest, ok := strings.CutPrefix(sanitized, strings.ReplaceAll(p, ".", "_")); ok {
			return p + rest
		}
	}
	return sanitized
}

// placeAlert tries, in order:
//  1. compose_project (or cAdvisor's container_label_com_docker_compose_project);
//  2. container, then name → a container in a stack;
//  3. job → its targets: with an instance label, the job's targets (placed or
//     not) with that instance; without, all the job's targets. Every one must
//     sit in the same stack and be about the scraped container (not a probe);
//  4. instance host → route FQDN.
func (b *builder) placeAlert(l map[string]string) (stack, rule string) {
	for _, k := range []string{"compose_project", "container_label_com_docker_compose_project"} {
		if p := l[k]; p != "" && b.stacks[p] != nil {
			return p, MatchProject
		}
	}
	for _, k := range []string{"container", "name"} {
		if c := b.byName[l[k]]; l[k] != "" && c != nil && c.Project != "" {
			return c.Project, MatchContainer
		}
	}
	if job := l["job"]; job != "" {
		var recs []targetRec
		for _, r := range b.targets {
			if r.t.Job == job && (l["instance"] == "" || strings.EqualFold(r.t.instance, l["instance"])) {
				recs = append(recs, r)
			}
		}
		if s := oneStack(recs); s != "" {
			return s, MatchJob
		}
	}
	if host := hostOf(l["instance"]); host != "" {
		var stacks []string
		for _, n := range sortedKeys(b.stacks) {
			for _, r := range b.stacks[n].Routes {
				if strings.EqualFold(r.FQDN, host) && !slices.Contains(stacks, n) {
					stacks = append(stacks, n)
				}
			}
		}
		if len(stacks) == 1 {
			return stacks[0], MatchInstance
		}
	}
	return "", ""
}

// oneStack returns the stack all recs are placed in, or "" when there are
// none, any is unplaced or a probe, or they span several stacks.
func oneStack(recs []targetRec) string {
	s := ""
	for _, r := range recs {
		if r.stack == "" || r.probe || (s != "" && r.stack != s) {
			return ""
		}
		s = r.stack
	}
	return s
}

// health is: empty with no containers; down when none is running; degraded
// when any is unhealthy, exited non-zero, restarting, dead or paused, or any of the
// stack's targets is down; ok otherwise.
func health(st *Stack) string {
	if len(st.Containers) == 0 {
		return HealthEmpty
	}
	running := false
	degraded := false
	for _, c := range st.Containers {
		switch c.State {
		case "running":
			running = true
		case "exited":
			// A one-shot container that finished cleanly is not a fault.
			degraded = degraded || c.ExitCode != 0
		case "restarting", "dead", "paused":
			degraded = true
		}
		if c.Health == "unhealthy" {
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
	slices.SortFunc(st.Mounts, cmpMount)
	slices.SortFunc(st.Routes, cmpRoute)
	slices.SortFunc(st.Volumes, func(a, c Volume) int { return cmp.Compare(a.Name, c.Name) })
	slices.SortFunc(st.Targets, cmpTarget)
	slices.SortFunc(st.Alerts, cmpAlert)
}

func cmpMount(a, c MountRef) int {
	return cmp.Or(cmp.Compare(a.Container, c.Container), cmp.Compare(a.Destination, c.Destination), cmp.Compare(a.Source, c.Source))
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
