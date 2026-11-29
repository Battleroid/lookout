package inventory

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"strings"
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
	if shop.Source != SourceBoth || shop.Health != HealthOK || len(shop.Containers) != 4 ||
		!slices.Equal(shop.Services, []string{"api", "db", "migrate", "web"}) || shop.Description != "Synthetic shop stack" {
		t.Fatalf("shop %+v", shop)
	}
	nets := map[string]NetworkRef{}
	for _, n := range shop.Networks {
		nets[n.Name] = n
	}
	if !nets["proxy"].Shared || nets["shop_default"].Shared || !slices.Equal(nets["shop_default"].Containers, []string{"shop-api", "shop-db", "shop-migrate", "shop-web"}) {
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
	exited := func(code int) Container { return Container{State: "exited", ExitCode: code} }
	for _, tc := range []struct {
		name string
		st   Stack
		want string
	}{
		{"empty", Stack{}, HealthEmpty},
		{"all running", Stack{Containers: []Container{c("running", "healthy"), c("running", "")}}, HealthOK},
		{"none running", Stack{Containers: []Container{c("exited", ""), c("created", "")}}, HealthDown},
		{"one exited non-zero", Stack{Containers: []Container{c("running", ""), exited(1)}}, HealthDegraded},
		{"one exited 0", Stack{Containers: []Container{c("running", ""), exited(0)}}, HealthOK},
		{"unhealthy", Stack{Containers: []Container{c("running", "unhealthy")}}, HealthDegraded},
		{"target down", Stack{Containers: []Container{c("running", "")}, Targets: []MetricTarget{{Health: "down"}}}, HealthDegraded},
		{"target up", Stack{Containers: []Container{c("running", "")}, Targets: []MetricTarget{{Health: "up"}}}, HealthOK},
		{"restarting", Stack{Containers: []Container{c("running", ""), c("restarting", "")}}, HealthDegraded},
		{"dead", Stack{Containers: []Container{c("running", ""), c("dead", "")}}, HealthDegraded},
		{"paused", Stack{Containers: []Container{c("running", ""), c("paused", "")}}, HealthDegraded},
		{"only paused", Stack{Containers: []Container{c("paused", "")}}, HealthDown},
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
	if len(shop.Targets) != 1 || shop.Targets[0].Container != "shop-api" || shop.Targets[0].Instance != "shop-api:9090" ||
		shop.Targets[0].Health != "up" || !shop.Targets[0].Declared {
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
	// The shop manifest declares shop-api:9090, which places the target
	// even when the host is ambiguous, but names no container.
	s = built(t, d)
	if got := stackOf(t, s, "shop").Targets; len(got) != 1 || !got[0].Declared || got[0].Container != "" {
		t.Fatalf("declared target %+v", got)
	}
	if u := s.Unmatched.Targets; len(u) != 1 || u[0].Reason != ReasonAmbiguous || !u[0].Target.Declared {
		t.Fatalf("declared ambiguous target not listed: %+v", u)
	}
	// Without the declaration, the ambiguous target is unmatched.
	d.Manifests = nil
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
	// The manifest's api route replaces the Caddyfile's unverified one, on
	// a different upstream: it wins but is not verified, and the
	// disagreement is reported.
	if rt := byKey["api.example.com/"]; rt.Source != RouteManifest || rt.Upstream != "api:9000" || rt.Container != "shop-api" || rt.Verified {
		t.Fatalf("api route %+v", rt)
	}
	if cs := s.Unmatched.RouteConflicts; len(cs) != 1 || cs[0].FQDN != "api.example.com" || cs[0].Kind != ConflictManifest ||
		!slices.Equal(cs[0].Fields, []string{"upstream", "verified"}) || !slices.Equal(cs[0].Upstreams, []string{"api:9000", "web:8080"}) {
		t.Fatalf("conflicts %+v", cs)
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
		targets: []prom.Target{
			{Job: "j", ScrapeURL: "a:1", Labels: map[string]string{"instance": "a:1"}},
			{Job: "j", ScrapeURL: "b:1", Labels: map[string]string{"instance": "b:1"}},
		},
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

func TestRouteAgreement(t *testing.T) {
	cs := []docker.Container{{Name: "app", Project: "p"}}
	ms := map[string]manifest.Manifest{"p": {Stack: "p", Routes: []manifest.Route{
		{FQDN: "same.example.com", Upstream: "app:80", Exposure: "public"},
		{FQDN: "exp.example.com", Upstream: "app:80", Exposure: "lan_only"},
		{FQDN: "unv.example.com", Upstream: "app:80", Exposure: "public"},
		{FQDN: "none.example.com", Upstream: "app:80", Exposure: "public"},
	}}}
	caddy := []caddyfile.Route{
		{Stack: "p", FQDN: "SAME.example.com", Path: "/", Upstream: "APP:80", Exposure: caddyfile.Public, Verified: true},
		{Stack: "p", FQDN: "exp.example.com", Upstream: "app:80", Exposure: caddyfile.Public, Verified: true},
		{Stack: "p", FQDN: "unv.example.com", Upstream: "app:80", Exposure: caddyfile.Public, Verified: false},
		{Stack: "p", FQDN: "dup.example.com", Upstream: "app:1", Exposure: caddyfile.Public, Verified: true},
		{Stack: "p", FQDN: "dup.example.com", Path: "/", Upstream: "app:2", Exposure: caddyfile.LANOnly, Verified: true},
	}
	verified := func(s Snapshot) map[string]bool {
		out := map[string]bool{}
		for _, r := range stackOf(t, s, "p").Routes {
			out[r.FQDN] = r.Verified
		}
		return out
	}

	s := build(inputs{containers: cs, manifests: ms, routes: caddy, caddyEnabled: true}, time.Unix(0, 0))
	if got, want := verified(s), map[string]bool{
		"same.example.com": true, "exp.example.com": false, "unv.example.com": false, "none.example.com": false, "dup.example.com": true,
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("verified %v, want %v", got, want)
	}
	for _, r := range stackOf(t, s, "p").Routes {
		if r.FQDN == "exp.example.com" && (r.Exposure != "lan_only" || r.Source != RouteManifest) {
			t.Fatalf("manifest exposure did not win %+v", r)
		}
		if r.FQDN == "dup.example.com" && r.Upstream != "app:1" {
			t.Fatalf("first Caddyfile route did not win %+v", r)
		}
	}
	got := map[string]RouteConflict{}
	for _, c := range s.Unmatched.RouteConflicts {
		got[c.FQDN] = c
	}
	want := map[string]RouteConflict{
		"dup.example.com":  {FQDN: "dup.example.com", Path: "/", Kind: ConflictDuplicate, Fields: []string{"upstream", "exposure"}, Upstreams: []string{"app:1", "app:2"}, Exposures: []string{"public", "lan_only"}},
		"exp.example.com":  {FQDN: "exp.example.com", Path: "/", Kind: ConflictManifest, Fields: []string{"exposure"}, Upstreams: []string{"app:80", "app:80"}, Exposures: []string{"lan_only", "public"}},
		"unv.example.com":  {FQDN: "unv.example.com", Path: "/", Kind: ConflictManifest, Fields: []string{"verified"}, Upstreams: []string{"app:80", "app:80"}, Exposures: []string{"public", "public"}},
		"none.example.com": {FQDN: "none.example.com", Path: "/", Kind: ConflictManifest, Fields: []string{"missing"}, Upstreams: []string{"app:80"}, Exposures: []string{"public"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("conflicts\n got %+v\nwant %+v", got, want)
	}

	// With the Caddyfile source off, manifest routes are verified as declared.
	s = build(inputs{containers: cs, manifests: ms}, time.Unix(0, 0))
	for _, r := range stackOf(t, s, "p").Routes {
		if !r.Verified {
			t.Fatalf("declared route unverified without a Caddyfile %+v", r)
		}
	}
	if len(s.Unmatched.RouteConflicts) != 0 {
		t.Fatalf("conflicts without a Caddyfile %+v", s.Unmatched.RouteConflicts)
	}
}

func TestJoinManifestMetrics(t *testing.T) {
	cs := []docker.Container{
		{Name: "exp", Project: "p", Networks: []docker.NetAttach{{Name: "n", Aliases: []string{"exp", "exporter"}}}},
		{Name: "twin1", Project: "p", Networks: []docker.NetAttach{{Name: "n", Aliases: []string{"twin"}}}},
		{Name: "twin2", Project: "p", Networks: []docker.NetAttach{{Name: "n", Aliases: []string{"twin"}}}},
	}
	ms := map[string]manifest.Manifest{
		"mon": {Stack: "mon", Metrics: []manifest.Metric{
			{Job: "x", Target: "exporter:9100"}, // an alias of the same container
			{Job: "y", Target: "twin:9200"},     // ambiguous host, declared exactly
			{Job: "byjob"},
		}},
	}
	s := build(inputs{containers: cs, manifests: ms, targets: []prom.Target{
		{Job: "x", ScrapeURL: "exp:9100", Health: "up"},
		{Job: "x2", ScrapeURL: "exp:9101", Health: "up"}, // other port: inferred join
		{Job: "y", ScrapeURL: "twin:9200", Health: "up"},
		{Job: "byjob", ScrapeURL: "elsewhere:1", Health: "up"},
	}}, time.Unix(0, 0))
	mon := map[string]MetricTarget{}
	for _, tg := range stackOf(t, s, "mon").Targets {
		mon[tg.Instance] = tg
	}
	if tg := mon["exp:9100"]; !tg.Declared || tg.Container != "exp" {
		t.Fatalf("declared by alias %+v", tg)
	}
	if tg := mon["twin:9200"]; !tg.Declared || tg.Container != "" {
		t.Fatalf("declared exact %+v", tg)
	}
	if tg := mon["elsewhere:1"]; !tg.Declared {
		t.Fatalf("declared by job %+v", tg)
	}
	if p := stackOf(t, s, "p").Targets; len(p) != 1 || p[0].Instance != "exp:9101" || p[0].Declared {
		t.Fatalf("inferred %+v", p)
	}
	// The declared target with an ambiguous host is still listed for
	// check-sources.
	if u := s.Unmatched.Targets; len(u) != 1 || u[0].Target.Instance != "twin:9200" || u[0].Reason != ReasonAmbiguous ||
		!u[0].Target.Declared || !slices.Equal(u[0].Candidates, []string{"twin1", "twin2"}) {
		t.Fatalf("unmatched %+v", u)
	}
}

func TestDataMounts(t *testing.T) {
	cs := []docker.Container{{Name: "c", Project: "p", Mounts: []docker.Mount{
		{Type: "bind", Source: "/srv/bulk/media/", Destination: "/media"},
		{Type: "bind", Source: "/srv/fast/appdata/p/data", Destination: "/data"},
	}}}
	ms := map[string]manifest.Manifest{"p": {Stack: "p",
		DataMounts: []manifest.DataMount{
			{Path: "/srv/bulk/media", ReadOnly: true, Note: "shared media"},
			{Path: "/srv/bulk/archive", Note: "unused"},
			{Path: "/srv/bulk/appdata/p/x"}, // looks like appdata: still never inferred
		},
		Volumes: []manifest.Volume{{Name: "data", Path: "/srv/fast/appdata/p//data", Dataset: "fast/appdata/p/data"}},
	}}
	s := build(inputs{containers: cs, manifests: ms, datasets: []prom.Sample{
		{Metric: map[string]string{"dataset": "bulk/media"}, Value: 1},
		{Metric: map[string]string{"dataset": "bulk/appdata/p/x"}, Value: 1},
		{Metric: map[string]string{"dataset": "fast/appdata/p/data"}, Value: 5},
	}}, time.Unix(0, 0))
	got := map[string]MountRef{}
	for _, m := range stackOf(t, s, "p").Mounts {
		got[m.Source] = m
	}
	if m := got["/srv/bulk/media/"]; !m.DataMount || !m.ReadOnly || m.Note != "shared media" || m.Container != "c" || m.Dataset != "" {
		t.Fatalf("used data mount %+v", m)
	}
	if m := got["/srv/bulk/archive"]; !m.DataMount || m.Container != "" || m.Note != "unused" {
		t.Fatalf("unused data mount %+v", m)
	}
	if m := got["/srv/bulk/appdata/p/x"]; !m.DataMount || m.Dataset != "" {
		t.Fatalf("data mount dataset inferred %+v", m)
	}
	// Paths are cleaned before comparing.
	if m := got["/srv/fast/appdata/p/data"]; m.Volume != "data" || m.Inferred || m.UsedBytes == nil || *m.UsedBytes != 5 {
		t.Fatalf("volume %+v", m)
	}
	if len(got) != 4 {
		t.Fatalf("mounts %+v", got)
	}
}

func TestJoinDatasetsSuffixBoundary(t *testing.T) {
	cs := []docker.Container{{Name: "c", Project: "p", Mounts: []docker.Mount{
		{Source: "/srv/fast/appdata/p/data"}, {Source: "/srv/fast/appdata/p/data2"},
	}}}
	s := build(inputs{containers: cs, datasets: []prom.Sample{
		{Metric: map[string]string{"dataset": "fast/appdata/p/data2"}, Value: 2},
	}}, time.Unix(0, 0))
	got := map[string]string{}
	for _, m := range stackOf(t, s, "p").Mounts {
		got[m.Source] = m.Dataset
	}
	if got["/srv/fast/appdata/p/data"] != "" || got["/srv/fast/appdata/p/data2"] != "fast/appdata/p/data2" {
		t.Fatalf("datasets %v", got)
	}
}

// Rule 3 never guesses: an alert instance that names none of the job's
// targets, or a probe target, falls through to rule 4.
func TestJoinAlertsBlackboxAndNode(t *testing.T) {
	r := newRig(t)
	s := built(t, r.deps())
	var probe Alert
	for _, a := range stackOf(t, s, "wiki").Alerts {
		if a.Name == "ProbeFailed" {
			probe = a
		}
	}
	if probe.MatchedBy != MatchInstance {
		t.Fatalf("ProbeFailed %+v", probe) // not in edge, where the exporter runs
	}
	edge := stackOf(t, s, "edge")
	if len(edge.Alerts) != 0 || len(edge.Targets) != 1 || edge.Targets[0].Job != "blackbox" {
		t.Fatalf("edge %+v", edge)
	}
	// The probe's instance label is for matching only, never serialized.
	if b, _ := json.Marshal(edge.Targets); strings.Contains(string(b), "wiki.example.com") || !strings.Contains(string(b), `"instance":"edge-proxy:9115"`) {
		t.Fatalf("blackbox target JSON %s", b)
	}

	cs := []docker.Container{{Name: "app", Project: "p"}}
	in := inputs{
		containers: cs,
		targets: []prom.Target{
			{Job: "node", ScrapeURL: "host.docker.internal:9100", Labels: map[string]string{"instance": "host.docker.internal:9100"}},
			{Job: "node", ScrapeURL: "app:9100", Labels: map[string]string{"instance": "app:9100"}},
		},
		alerts: []alertmanager.Alert{
			{Fingerprint: "1", Name: "HostDisk", Labels: map[string]string{"job": "node", "instance": "host.docker.internal:9100"}},
			{Fingerprint: "2", Name: "AppDisk", Labels: map[string]string{"job": "node", "instance": "app:9100"}},
			{Fingerprint: "3", Name: "AnyNode", Labels: map[string]string{"job": "node"}},
			{Fingerprint: "4", Name: "OtherInstance", Labels: map[string]string{"job": "node", "instance": "gone:9100"}},
		},
	}
	s = build(in, time.Unix(0, 0))
	var host []string
	for _, a := range s.HostAlerts {
		host = append(host, a.Name)
	}
	if !slices.Equal(host, []string{"AnyNode", "HostDisk", "OtherInstance"}) {
		t.Fatalf("host alerts %v", host)
	}
	if as := stackOf(t, s, "p").Alerts; len(as) != 1 || as[0].Name != "AppDisk" || as[0].MatchedBy != MatchJob {
		t.Fatalf("p alerts %+v", as)
	}
}

func TestAlertLabelsMasked(t *testing.T) {
	s := build(inputs{
		containers: []docker.Container{{Name: "c", Project: "shop"}},
		alerts: []alertmanager.Alert{{Fingerprint: "1", Name: "A", Labels: map[string]string{
			"container_label_com_docker_compose_project":      "shop",
			"container_label_org_opencontainers_image_title":  "web",
			"container_label_x_basicauth_users":               "u:$2y$05$fakehash",
			"container_label_org_opencontainers_image_source": "https://u:tok@git.example.com/r",
			"container_env_db_password":                       "hunter2",
			"severity":                                        "warning",
		}}},
	}, time.Unix(0, 0))
	as := stackOf(t, s, "shop").Alerts
	if len(as) != 1 || as[0].MatchedBy != MatchProject {
		t.Fatalf("alerts %+v", as)
	}
	want := map[string]string{
		"container_label_com_docker_compose_project":      "shop",
		"container_label_org_opencontainers_image_title":  "web",
		"container_label_x_basicauth_users":               docker.Hidden,
		"container_label_org_opencontainers_image_source": "https://git.example.com/r",
		"severity": "warning",
	}
	if !reflect.DeepEqual(as[0].Labels, want) {
		t.Fatalf("labels %v", as[0].Labels)
	}
	if b, _ := json.Marshal(as[0]); strings.Contains(string(b), "tok") || strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "fakehash") {
		t.Fatalf("alert JSON %s", b)
	}
}

func TestSnapshotHasNoNulls(t *testing.T) {
	for name, in := range map[string]inputs{
		"empty": {},
		"sparse": {
			containers: []docker.Container{{Name: "c", Project: "p"}, {Name: "u"}},
			manifests:  map[string]manifest.Manifest{"m": {Stack: "m"}},
			alerts:     []alertmanager.Alert{{Fingerprint: "1", Name: "A"}},
			targets:    []prom.Target{{Job: "j", ScrapeURL: "nowhere:1"}},
			routes:     []caddyfile.Route{{Stack: "zz", FQDN: "a.example.com", Upstream: "nope:1"}},
		},
	} {
		b, err := json.Marshal(build(in, time.Unix(0, 0)))
		if err != nil || strings.Contains(string(b), "null") {
			t.Errorf("%s: %v %s", name, err, b)
		}
	}
	// A copy keeps the empty lists.
	i := New(Deps{})
	i.refresh(context.Background())
	if b, _ := json.Marshal(i.Snapshot()); strings.Contains(string(b), "null") {
		t.Errorf("Snapshot(): %s", b)
	}
}
