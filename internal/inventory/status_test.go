package inventory

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/manifest"
)

// An invalid manifest leaves the source ok and is listed as a problem; an
// unreadable directory is down.
func TestManifestStatusAndProblems(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.manifestDir, "broken.json"), []byte(`{"version":1,"stack":"broken","pools":{"zzUniqueKey":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.mp.Reload(); err != nil {
		t.Fatal(err)
	}
	s := built(t, r.deps())
	if st := sourceOf(s, NameManifests); st.State != StateOK || st.Error != "" {
		t.Fatalf("manifests %+v", st)
	}
	want := []ManifestProblem{{File: "broken.json", Reason: "wrong type for field pools.<key>"}}
	if !reflect.DeepEqual(s.ManifestProblems, want) {
		t.Fatalf("problems %+v", s.ManifestProblems)
	}

	d := r.deps()
	d.Manifests = manifest.NewPoller(filepath.Join(t.TempDir(), "missing"), r.log)
	_ = d.Manifests.(*manifest.Poller).Reload()
	if st := sourceOf(built(t, d), NameManifests); st.State != StateDown || st.Error != manifest.ReasonUnreadable {
		t.Fatalf("missing manifest dir: %+v", st)
	}
}

// A missing Caddyfile is down; a truncated one over a good copy is ok and
// flagged. The stats reach the snapshot.
func TestCaddyfileStatusAndStats(t *testing.T) {
	r := newRig(t)
	s := built(t, r.deps())
	_, st, _ := r.cp.Snapshot()
	if src := sourceOf(s, NameCaddyfile); src.State != StateOK {
		t.Fatalf("caddyfile %+v", src)
	}
	want := CaddyfileStats{Routes: st.Routes, Skipped: st.Skipped, Unverified: st.Unverified}
	if st.Routes == 0 || s.Caddyfile != want {
		t.Fatalf("stats %+v, poller %+v", s.Caddyfile, st)
	}

	d := r.deps()
	missing := caddyfile.NewPoller(filepath.Join(t.TempDir(), "Caddyfile"), nil, r.log)
	_ = missing.Reload()
	d.Caddy = missing
	if src := sourceOf(built(t, d), NameCaddyfile); src.State != StateDown || src.Error != "cannot open file" {
		t.Fatalf("missing caddyfile: %+v", src)
	}

	path := filepath.Join(t.TempDir(), "Caddyfile")
	good := "\t# a: h.example.com -> a:1\n\t@m {\n\t\thost h.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n"
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	p := caddyfile.NewPoller(path, nil, r.log)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(good+"(x) {\n\trespond <<EOT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = p.Reload()
	d.Caddy = p
	s = built(t, d)
	if src := sourceOf(s, NameCaddyfile); src.State != StateOK || !s.Caddyfile.Truncated || s.Caddyfile.Routes != 1 {
		t.Fatalf("truncated over good copy: %+v %+v", src, s.Caddyfile)
	}
}

// With a parent deadline shorter than a source's own, the source still times
// out first, so the build is published with that source down.
func TestBuildOnceClampsToParentDeadline(t *testing.T) {
	r := newRig(t)
	block := &atomic.Bool{}
	block.Store(true)
	d := r.deps()
	d.Docker = blockingDocker{DockerSource: r.dc, block: block} // DockerTimeout stays at the 30s default
	i := New(d)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	i.BuildOnce(ctx)
	s := i.Snapshot()
	if s.BuiltAt.IsZero() {
		t.Fatal("nothing published before the parent deadline")
	}
	if st := sourceOf(s, NameDocker); st.State != StateDown || st.Error != reasonTimeout {
		t.Fatalf("docker %+v", st)
	}
	if st := sourceOf(s, NamePrometheus); st.State != StateOK {
		t.Fatalf("prometheus %+v", st)
	}
}

// Review M4: a probed URL in an alert's instance label loses userinfo, query
// and fragment before it is published; placement still sees the raw value.
func TestAlertInstanceScrubbed(t *testing.T) {
	s := build(inputs{
		containers: []docker.Container{{Name: "c", Project: "shop"}},
		routes:     []caddyfile.Route{{Stack: "shop", FQDN: "host.example.com", Upstream: "c:1"}},
		alerts: []alertmanager.Alert{
			{Fingerprint: "1", Name: "ProbeFailed", Labels: map[string]string{"instance": "https://u:p@host.example.com/x?token=1#frag"}},
			{Fingerprint: "2", Name: "NodeDown", Labels: map[string]string{"instance": "u:p@node.example.com:9100?token=1"}},
			{Fingerprint: "3", Name: "Bad", Labels: map[string]string{"instance": "https://u:p@host.example.com/%zz?token=1"}},
		},
	}, time.Unix(0, 0))
	var all []Alert
	for _, st := range s.Stacks {
		all = append(all, st.Alerts...)
	}
	all = append(all, s.HostAlerts...)
	got := map[string]string{}
	for _, a := range all {
		got[a.Name] = a.Labels["instance"]
		if a.Name == "ProbeFailed" && a.Stack != "shop" {
			t.Errorf("probe alert placed in %q, want shop", a.Stack)
		}
	}
	want := map[string]string{"ProbeFailed": "https://host.example.com/x", "NodeDown": "node.example.com:9100", "Bad": "[url]"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("instances %v", got)
	}
	for _, v := range got {
		if strings.Contains(v, "token") || strings.Contains(v, "u:p") {
			t.Errorf("instance leaks: %q", v)
		}
	}
}

// scrubInstance never lets a password through, whatever the value's shape.
func TestScrubInstanceNoPassword(t *testing.T) {
	for in, want := range map[string]string{
		"u:pass@host/a://b":        "host/a://b",
		"u:pass@host:9100":         "host:9100",
		"https://u:pass@h/x?t=1#f": "https://h/x",
		"mailto:pass@h":            "h",
		"HTTPS://u:pass@h/":        "https://h/",
		"x:opaque://u:pass@h":      "[url]",
		"https:///u:pass@h":        "[url]",
		"https://u:123/pass@h":     "[url]",
	} {
		got := scrubInstance(in)
		if got != want || strings.Contains(got, "pass") {
			t.Errorf("scrubInstance(%q) = %q, want %q", in, got, want)
		}
	}
}
