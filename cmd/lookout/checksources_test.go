package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/fakes"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
)

func TestCheckSources(t *testing.T) {
	w := fakes.New()
	d, p, _, a := w.Handlers()
	ds, ps, as := httptest.NewServer(d), httptest.NewServer(p), httptest.NewServer(a)
	t.Cleanup(func() { ds.CloseClientConnections(); ds.Close(); ps.Close(); as.Close() })
	md := t.TempDir()
	if err := w.WriteManifestDir(md); err != nil {
		t.Fatal(err)
	}
	cf := filepath.Join(t.TempDir(), "Caddyfile")
	if err := fakes.WriteCaddyfile(cf); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"LOOKOUT_BASE_URL": "https://l.example", "LOOKOUT_SECRET_KEY": strings.Repeat("k", 32),
		"LOOKOUT_DOCKER_HOST": "tcp://" + strings.TrimPrefix(ds.URL, "http://"), "LOOKOUT_PROMETHEUS_URL": ps.URL,
		"LOOKOUT_ALERTMANAGER_URL": as.URL, "LOOKOUT_MANIFEST_DIR": md, "LOOKOUT_CADDYFILE": cf,
	}
	runCS := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(context.Background(), append([]string{"check-sources"}, args...), strings.NewReader(""), &out, &errb, envMap(env))
		return code, out.String(), errb.String()
	}

	cp := caddyfile.NewPoller(cf, nil, nil)
	if err := cp.Reload(); err != nil {
		t.Fatal(err)
	}
	_, st, _ := cp.Snapshot()
	if st.Routes == 0 {
		t.Fatal("fake Caddyfile has no routes")
	}
	caddyOK := fmt.Sprintf("caddyfile ok (%d routes, %d skipped, %d unverified)\n", st.Routes, st.Skipped, st.Unverified)

	code, out, errs := runCS()
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	for _, want := range []string{"docker ok (6 containers)\n", "prometheus ok\n", "alertmanager ok\n", "manifests ok (1 loaded, 0 problems)\n", caddyOK, "loki disabled\n", "unmatched:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = runCS("--dump")
	if code != 0 || !strings.Contains(out, `"stacks"`) {
		t.Fatalf("dump: exit %d\n%s", code, out)
	}
	for _, secret := range []string{"hunter2", "fakehash", "not-a-real-token"} {
		if strings.Contains(out, secret) {
			t.Errorf("dump leaks %q", secret)
		}
	}

	// An invalid manifest is a listed problem on a working source.
	if err := os.WriteFile(filepath.Join(md, "broken.json"), []byte(`{"version":1,"stack":"broken","pools":{"zzUniqueKey":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCS()
	if code != 0 || !strings.Contains(out, "manifests ok (1 loaded, 1 problem)\n  broken.json: wrong type for field pools.<key>\n") {
		t.Fatalf("invalid manifest: exit %d\n%s", code, out)
	}
	if strings.Contains(out, "zzUniqueKey") {
		t.Errorf("problem line echoes a key:\n%s", out)
	}

	// A missing Caddyfile is down.
	env["LOOKOUT_CADDYFILE"] = filepath.Join(t.TempDir(), "missing")
	code, out, _ = runCS()
	if code != 1 || !strings.Contains(out, "caddyfile down: cannot open file\n") {
		t.Fatalf("missing caddyfile: exit %d\n%s", code, out)
	}
	env["LOOKOUT_CADDYFILE"] = cf

	// Under the default timeout a down source still gets its line.
	closed := httptest.NewServer(nil)
	env["LOOKOUT_PROMETHEUS_URL"] = closed.URL
	closed.Close()
	code, out, _ = runCS()
	if code != 1 || !strings.Contains(out, "prometheus down: ") || !strings.Contains(out, "docker ok") {
		t.Fatalf("closed prometheus: exit %d\n%s", code, out)
	}
	if strings.Contains(out, "127.0.0.1") {
		t.Errorf("down line leaks an address:\n%s", out)
	}
	if code, _, _ := runCS("--timeout", "6m"); code != 2 {
		t.Errorf("--timeout 6m: exit %d, want 2", code)
	}
	if code, _, _ := runCS("--bogus"); code != 2 {
		t.Errorf("bad flag: exit %d, want 2", code)
	}
}

func TestCheckSourcesInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	env := map[string]string{"LOOKOUT_BASE_URL": "https://l.example", "LOOKOUT_SECRET_KEY": strings.Repeat("k", 32), "LOOKOUT_DOCKER_HOST": "tcp://127.0.0.1:1"}
	code := run(ctx, []string{"check-sources"}, strings.NewReader(""), &out, &errb, envMap(env))
	if code != 1 || !strings.Contains(errb.String(), "interrupted") || strings.Contains(errb.String(), "timed out") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

// A source slower than --timeout still times out on its own deadline, before
// the overall one, so every line prints.
func TestCheckSourcesHungSourceUnderTimeout(t *testing.T) {
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(func() { hung.CloseClientConnections(); hung.Close() })
	_, p, _, _ := fakes.New().Handlers()
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	env := map[string]string{
		"LOOKOUT_BASE_URL": "https://l.example", "LOOKOUT_SECRET_KEY": strings.Repeat("k", 32),
		"LOOKOUT_DOCKER_HOST": "tcp://" + strings.TrimPrefix(hung.URL, "http://"), "LOOKOUT_PROMETHEUS_URL": ps.URL,
	}
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"check-sources", "--timeout", "2s"}, strings.NewReader(""), &out, &errb, envMap(env))
	if code != 1 || !strings.Contains(out.String(), "docker down: timeout\n") || !strings.Contains(out.String(), "prometheus ok\n") {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
}

// More than 20 problems are capped, with a count of the rest.
func TestCheckSourcesCapsProblems(t *testing.T) {
	md := t.TempDir()
	for n := range 22 {
		if err := os.WriteFile(filepath.Join(md, fmt.Sprintf("p%02d.json", n)), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{
		"LOOKOUT_BASE_URL": "https://l.example", "LOOKOUT_SECRET_KEY": strings.Repeat("k", 32),
		"LOOKOUT_DOCKER_HOST": "tcp://127.0.0.1:1", "LOOKOUT_MANIFEST_DIR": md,
	}
	var out, errb bytes.Buffer
	_ = run(context.Background(), []string{"check-sources"}, strings.NewReader(""), &out, &errb, envMap(env))
	o := out.String()
	if !strings.Contains(o, "manifests ok (0 loaded, 22 problems)\n") || strings.Count(o, ": invalid JSON\n") != 20 ||
		!strings.Contains(o, "  p19.json: invalid JSON\n  ... and 2 more\n") {
		t.Fatalf("%s%s", o, errb.String())
	}
}
