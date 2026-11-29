package inventory

import (
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

func TestBuildGroupsStacks(t *testing.T) {
	r := newRig(t)
	r.addManifest(t, map[string]any{
		"version": 1, "stack": "site", "description": "Static site",
		"routes": []map[string]any{{"fqdn": "www.example.com", "static": true, "exposure": "public"}},
	})
	s := built(t, r.deps())

	if got, want := stackNames(s), []string{"edge", "shop", "site", "wiki"}; !slices.Equal(got, want) {
		t.Fatalf("stacks %v, want %v", got, want)
	}
	shop := stackOf(t, s, "shop")
	if shop.Source != SourceBoth || shop.Health != HealthOK || len(shop.Containers) != 3 ||
		!slices.Equal(shop.Services, []string{"api", "db", "web"}) || shop.Description != "Synthetic shop stack" {
		t.Fatalf("shop %+v", shop)
	}
	nets := map[string]NetworkRef{}
	for _, n := range shop.Networks {
		nets[n.Name] = n
	}
	if !nets["proxy"].Shared || nets["shop_default"].Shared || !slices.Equal(nets["shop_default"].Containers, []string{"shop-api", "shop-db", "shop-web"}) {
		t.Fatalf("shop networks %+v", shop.Networks)
	}
	if wiki := stackOf(t, s, "wiki"); wiki.Source != SourceDocker || wiki.Health != HealthDegraded {
		t.Fatalf("wiki %+v", wiki) // unhealthy container, down target
	}
	if edge := stackOf(t, s, "edge"); edge.Source != SourceDocker || edge.Health != HealthOK {
		t.Fatalf("edge %+v", edge)
	}
	site := stackOf(t, s, "site")
	if site.Source != SourceManifest || site.Health != HealthEmpty || len(site.Containers) != 0 ||
		len(site.Routes) != 1 || site.Routes[0].Source != RouteManifest || !site.Routes[0].Static {
		t.Fatalf("site %+v", site)
	}
	if len(s.Unmanaged) != 1 || s.Unmanaged[0].Name != "metrics-ui" || s.Unmanaged[0].Project != "" {
		t.Fatalf("unmanaged %+v", s.Unmanaged)
	}
	if s.BuiltAt.IsZero() {
		t.Fatal("BuiltAt not set")
	}
	for _, st := range s.Sources {
		if st.State != StateOK {
			t.Fatalf("source %+v", st)
		}
	}
}

func TestBuildStopAndAddStack(t *testing.T) {
	r := newRig(t)
	r.w.Stop("shop-db")
	r.w.AddStack("blog")
	r.w.Stop("blog-app")
	s := built(t, r.deps())
	if h := stackOf(t, s, "shop").Health; h != HealthDegraded {
		t.Fatalf("shop with an exited db: %s", h)
	}
	if h := stackOf(t, s, "blog").Health; h != HealthDown {
		t.Fatalf("blog with nothing running: %s", h)
	}
}

func TestHealth(t *testing.T) {
	c := func(state, health string) Container { return Container{State: state, Health: health} }
	for _, tc := range []struct {
		name string
		st   Stack
		want string
	}{
		{"empty", Stack{}, HealthEmpty},
		{"all running", Stack{Containers: []Container{c("running", "healthy"), c("running", "")}}, HealthOK},
		{"none running", Stack{Containers: []Container{c("exited", ""), c("created", "")}}, HealthDown},
		{"one exited", Stack{Containers: []Container{c("running", ""), c("exited", "")}}, HealthDegraded},
		{"unhealthy", Stack{Containers: []Container{c("running", "unhealthy")}}, HealthDegraded},
		{"target down", Stack{Containers: []Container{c("running", "")}, Targets: []MetricTarget{{Health: "down"}}}, HealthDegraded},
		{"target up", Stack{Containers: []Container{c("running", "")}, Targets: []MetricTarget{{Health: "up"}}}, HealthOK},
	} {
		if got := health(&tc.st); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Review Focus 5: a target joins exactly one container, by name or alias on
// any network; an ambiguous host is reported, never guessed.
func TestJoinTargets(t *testing.T) {
	r := newRig(t)
	s := built(t, r.deps())
	shop := stackOf(t, s, "shop")
	// shop-api answers to "shop-api" as its name and as an alias on two
	// networks: still one container.
	if len(shop.Targets) != 1 || shop.Targets[0].Container != "shop-api" || shop.Targets[0].Instance != "shop-api:9090" || shop.Targets[0].Health != "up" {
		t.Fatalf("shop targets %+v", shop.Targets)
	}
	wiki := stackOf(t, s, "wiki")
	if len(wiki.Targets) != 1 || wiki.Targets[0].Container != "wiki-app" || wiki.Targets[0].Health != "down" {
		t.Fatalf("wiki targets (by alias) %+v", wiki.Targets)
	}
	if len(s.HostTargets) != 1 || s.HostTargets[0].Instance != "host.docker.internal:9100" || s.HostTargets[0].Container != "" {
		t.Fatalf("host targets %+v", s.HostTargets)
	}
	if len(s.Unmatched.Targets) != 0 {
		t.Fatalf("unmatched %+v", s.Unmatched.Targets)
	}

	d := r.deps()
	d.Docker = aliasDocker{DockerSource: r.dc, container: "shop-web", alias: "shop-api"}
	s = built(t, d)
	if got := stackOf(t, s, "shop").Targets; len(got) != 0 {
		t.Fatalf("ambiguous target still joined: %+v", got)
	}
	u := s.Unmatched.Targets
	if len(u) != 1 || u[0].Target.Instance != "shop-api:9090" || u[0].Reason != ReasonAmbiguous ||
		!slices.Equal(u[0].Candidates, []string{"shop-api", "shop-web"}) {
		t.Fatalf("unmatched %+v", u)
	}
}

func TestJoinTargetsNoContainer(t *testing.T) {
	s := build(inputs{
		containers: []docker.Container{{Name: "a", Project: "p"}},
		targets: []prom.Target{
			{Job: "x", ScrapeURL: "gone:9100", Health: "up"},
			{Job: "y", ScrapeURL: "", Health: "up"},
			{Job: "z", ScrapeURL: "A:1", Health: "up"}, // host names compare without case
		},
	}, time.Unix(0, 0))
	if len(s.Unmatched.Targets) != 2 || s.Unmatched.Targets[0].Reason != ReasonNoContainer || s.Unmatched.Targets[1].Reason != ReasonNoHost {
		t.Fatalf("unmatched %+v", s.Unmatched.Targets)
	}
	if ts := stackOf(t, s, "p").Targets; len(ts) != 1 || ts[0].Container != "a" {
		t.Fatalf("targets %+v", ts)
	}
}

func TestJoinRoutesManifestWins(t *testing.T) {
	r := newRig(t)
	s := built(t, r.deps())
	shop := stackOf(t, s, "shop")
	byKey := map[string]Route{}
	for _, rt := range shop.Routes {
		k := rt.FQDN + rt.Path
		if _, dup := byKey[k]; dup {
			t.Fatalf("duplicate route %s in %+v", k, shop.Routes)
		}
		byKey[k] = rt
	}
	if rt := byKey["shop.example.com/"]; rt.Source != RouteManifest || rt.Upstream != "shop-app:8080" || rt.Container != "shop-web" || !rt.Verified {
		t.Fatalf("shop route %+v", rt)
	}
	// The manifest's api route replaces the Caddyfile's unverified one.
	if rt := byKey["api.example.com/"]; rt.Source != RouteManifest || rt.Upstream != "api:9000" || rt.Container != "shop-api" {
		t.Fatalf("api route %+v", rt)
	}
	if rt := byKey["shop.example.com/ws"]; rt.Source != RouteCaddyfile || rt.Container != "shop-web" {
		t.Fatalf("ws route %+v", rt)
	}
	wiki := stackOf(t, s, "wiki")
	exp := map[string]string{}
	for _, rt := range wiki.Routes {
		exp[rt.FQDN] = rt.Exposure
		if rt.Container != "wiki-app" {
			t.Fatalf("wiki route upstream not joined %+v", rt)
		}
	}
	if exp["wiki.example.com"] != "lan_only" || exp["admin.example.com"] != "basic_auth" || exp["ext.example.com"] != "basic_auth_external" {
		t.Fatalf("wiki exposures %v", exp)
	}
	// Static route of an unknown stack and a route to an unmanaged container.
	un := map[string]string{}
	for _, u := range s.Unmatched.Routes {
		un[u.Route.FQDN] = u.Reason
	}
	if un["www.example.com"] != ReasonNoStack || un["grafana.internal.example.com"] != ReasonUnmanaged || len(un) != 2 {
		t.Fatalf("unmatched routes %v", un)
	}

	// Without manifests the Caddyfile's unverified route stays unverified.
	d := r.deps()
	d.Manifests = nil
	s = built(t, d)
	for _, rt := range stackOf(t, s, "shop").Routes {
		if rt.FQDN == "api.example.com" && (rt.Verified || rt.Source != RouteCaddyfile) {
			t.Fatalf("unverified route upgraded %+v", rt)
		}
	}
}

func TestJoinRoutesRules(t *testing.T) {
	cs := []docker.Container{
		{Name: "app", Project: "p", Networks: []docker.NetAttach{{Name: "n", Aliases: []string{"app", "shared"}}}},
		{Name: "other", Project: "q", Networks: []docker.NetAttach{{Name: "n", Aliases: []string{"shared"}}}},
	}
	s := build(inputs{
		containers: cs,
		manifests: map[string]manifest.Manifest{
			"p": {Stack: "p", Routes: []manifest.Route{{FQDN: "a.example.com", Upstream: "app:80", Exposure: "public"}}},
			// A later manifest claiming the same route loses to the first by name.
			"q": {Stack: "q", Routes: []manifest.Route{{FQDN: "a.example.com", Path: "/", Upstream: "other:80", Exposure: "public"}}},
		},
		routes: []caddyfile.Route{
			{Stack: "p", FQDN: "A.Example.com", Path: "/", Upstream: "app:81", Exposure: caddyfile.Public, Verified: true},
			{Stack: "p", FQDN: "b.example.com", Upstream: "app:82", Exposure: caddyfile.ExposureUnknown, Verified: false},
			{Stack: "p", FQDN: "c.example.com", Upstream: "shared:80", Exposure: caddyfile.Public, Verified: true},
			{Stack: "zzz", FQDN: "d.example.com", Upstream: "other:80", Exposure: caddyfile.Public, Verified: true},
		},
	}, time.Unix(0, 0))
	p := stackOf(t, s, "p")
	got := map[string]Route{}
	for _, r := range p.Routes {
		got[r.FQDN] = r
	}
	if len(p.Routes) != 3 || got["a.example.com"].Source != RouteManifest || got["a.example.com"].Upstream != "app:80" {
		t.Fatalf("routes %+v", p.Routes)
	}
	if b := got["b.example.com"]; b.Exposure != "unknown" || b.Verified {
		t.Fatalf("unknown exposure or unverified state changed %+v", b)
	}
	if c := got["c.example.com"]; c.Container != "" {
		t.Fatalf("ambiguous upstream guessed %+v", c)
	}
	// An undeclared stack falls back to the matched container's stack.
	if q := stackOf(t, s, "q"); len(q.Routes) != 1 || q.Routes[0].FQDN != "d.example.com" || q.Routes[0].Stack != "q" {
		t.Fatalf("q routes %+v", q.Routes)
	}
	if u := s.Unmatched.Routes; len(u) != 1 || u[0].Route.FQDN != "c.example.com" || u[0].Reason != ReasonAmbiguous ||
		!slices.Equal(u[0].Candidates, []string{"app", "other"}) {
		t.Fatalf("unmatched %+v", u)
	}
}

func TestJoinDatasets(t *testing.T) {
	r := newRig(t)
	mountsOf := func(s Snapshot, stack string) map[string]MountRef {
		out := map[string]MountRef{}
		for _, m := range stackOf(t, s, stack).Mounts {
			out[m.Source] = m
		}
		return out
	}
	s := built(t, r.deps())
	shop := mountsOf(s, "shop")
	// Exact: the manifest volume path equals the mount source.
	if m := shop["/srv/fast/appdata/shop/data"]; m.Volume != "data" || m.Dataset != "fast/appdata/shop/data" || m.Inferred || m.UsedBytes == nil {
		t.Fatalf("exact %+v", m)
	}
	vols := stackOf(t, s, "shop").Volumes
	if len(vols) != 2 || vols[0].Name != "config" || vols[0].UsedBytes == nil || vols[1].QuotaBytes != 10<<30 {
		t.Fatalf("volumes %+v", vols)
	}
	// Inferred: no manifest volume; the appdata path names the dataset.
	wiki := mountsOf(s, "wiki")
	if m := wiki["/srv/fast/appdata/wiki/data"]; m.Dataset != "fast/appdata/wiki/data" || !m.Inferred || m.UsedBytes == nil {
		t.Fatalf("inferred %+v", m)
	}
	if m := wiki["/srv/bulk/media"]; m.Dataset != "" || m.UsedBytes != nil {
		t.Fatalf("non-appdata mount matched %+v", m)
	}

	// Without manifests, shop's data mount is inferred. The stale
	// oldpool/appdata/shop/data series is absent from the instant query, so
	// the match stays unique.
	d := r.deps()
	d.Manifests = nil
	if m := mountsOf(built(t, d), "shop")["/srv/fast/appdata/shop/data"]; m.Dataset != "fast/appdata/shop/data" || !m.Inferred {
		t.Fatalf("inferred with a stale series %+v", m)
	}

	// A configured prefix is read from the prefixed series.
	pp := &prefixProm{PromSource: r.pc, prefix: "acme_"}
	d = r.deps()
	d.Prom, d.ZFSPrefix = pp, "acme_"
	if m := mountsOf(built(t, d), "wiki")["/srv/fast/appdata/wiki/data"]; m.Dataset != "fast/appdata/wiki/data" || m.UsedBytes == nil {
		t.Fatalf("prefixed %+v", m)
	}
	if !slices.Equal(pp.queries, []string{"acme_zfs_dataset_used_bytes"}) {
		t.Fatalf("queries %q", pp.queries)
	}
}

func TestJoinDatasetsRules(t *testing.T) {
	sample := func(ds string, v float64) prom.Sample {
		return prom.Sample{Metric: map[string]string{"dataset": ds}, Value: v}
	}
	cs := []docker.Container{{Name: "c", Project: "p", Mounts: []docker.Mount{
		{Source: "/srv/fast/appdata/p/a"}, {Source: "/srv/fast/appdata/p/b"}, {Source: "/srv/fast/appdata/p/c"},
		{Source: "/srv/fast/appdata/p/d/deeper"},
	}}}
	s := build(inputs{containers: cs, datasets: []prom.Sample{
		sample("fast/appdata/p/a", math.NaN()),
		sample("fast/appdata/p/b", math.Inf(1)),
		// Two pools both holding p/c, as a range query would show after a
		// migration: ambiguous, so not inferred.
		sample("fast/appdata/p/c", 1), sample("oldpool/appdata/p/c", 2),
		sample("fast/appdata/p/d", 3),
		sample("fast/xappdata/p/a", 4), // no "/" boundary: not a match
	}}, time.Unix(0, 0))
	for _, m := range stackOf(t, s, "p").Mounts {
		if m.Dataset != "" || m.UsedBytes != nil {
			t.Fatalf("matched %+v", m)
		}
	}
	if _, err := json.Marshal(s); err != nil {
		t.Fatalf("snapshot with NaN/Inf inputs does not marshal: %v", err)
	}
}

func TestJoinAlerts(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	d.AM = extraAlerts{AlertSource: r.ac, extra: []alertmanager.Alert{
		{Fingerprint: "f5", Name: "TargetDown", Labels: map[string]string{"alertname": "TargetDown", "job": "shop", "instance": "shop-api:9090"}},
		{Fingerprint: "f6", Name: "Orphan", Labels: map[string]string{"alertname": "Orphan", "compose_project": "gone", "name": "nope"}},
	}}
	s := built(t, d)
	placed := map[string][2]string{}
	for _, st := range s.Stacks {
		for _, a := range st.Alerts {
			if a.Stack != st.Name {
				t.Fatalf("alert %s in %s says %s", a.Name, st.Name, a.Stack)
			}
			placed[a.Name] = [2]string{st.Name, a.MatchedBy}
		}
	}
	want := map[string][2]string{
		"HighErrorRate":       {"shop", MatchProject},
		"ContainerRestarting": {"shop", MatchContainer},
		"TargetDown":          {"shop", MatchJob},
		"ProbeFailed":         {"wiki", MatchInstance},
	}
	if !reflect.DeepEqual(placed, want) {
		t.Fatalf("placed %v, want %v", placed, want)
	}
	var host []string
	for _, a := range s.HostAlerts {
		host = append(host, a.Name)
	}
	if !slices.Equal(host, []string{"DiskSpaceLow", "Orphan"}) {
		t.Fatalf("host alerts %v", host)
	}
	if a := s.HostAlerts[0]; a.State != "suppressed" || len(a.SilencedBy) != 1 {
		t.Fatalf("silenced state lost %+v", a)
	}
}

func TestJoinAlertsAmbiguousJob(t *testing.T) {
	cs := []docker.Container{{Name: "a", Project: "p"}, {Name: "b", Project: "q"}}
	s := build(inputs{
		containers: cs,
		targets:    []prom.Target{{Job: "j", ScrapeURL: "a:1"}, {Job: "j", ScrapeURL: "b:1"}},
		alerts: []alertmanager.Alert{
			{Fingerprint: "1", Name: "Both", Labels: map[string]string{"job": "j"}},
			{Fingerprint: "2", Name: "One", Labels: map[string]string{"job": "j", "instance": "b:1"}},
		},
	}, time.Unix(0, 0))
	if len(s.HostAlerts) != 1 || s.HostAlerts[0].Name != "Both" {
		t.Fatalf("host %+v", s.HostAlerts)
	}
	if as := stackOf(t, s, "q").Alerts; len(as) != 1 || as[0].Name != "One" {
		t.Fatalf("q %+v", as)
	}
}

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"https://Wiki.example.com/": "wiki.example.com", "http://a:9/x?y": "a", "a:9": "a", "a": "a",
		"[2001:db8::1]:9": "2001:db8::1", "": "", "a b": "", "host.docker.internal:9100": "host.docker.internal",
	} {
		if got := hostOf(in); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", in, got, want)
		}
	}
}
