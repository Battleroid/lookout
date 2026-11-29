package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/fakes"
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

	code, out, errs := runCS()
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	for _, want := range []string{"docker ok (6 containers)", "prometheus ok", "alertmanager ok", "manifests ok", "caddyfile ok", "loki disabled", "unmatched:"} {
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

	closed := httptest.NewServer(nil)
	env["LOOKOUT_PROMETHEUS_URL"] = closed.URL
	closed.Close()
	code, out, _ = runCS("--timeout", "20s")
	if code != 1 || !strings.Contains(out, "prometheus down: ") {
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
