package metrics_test

import (
	"crypto/rand"
	"encoding/hex"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/metrics"
	"github.com/Battleroid/lookout/internal/testutil"
)

func randomName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "zq" + hex.EncodeToString(b)
}

// TestMetricsLeafPackage: metrics imports nothing of Lookout's, since the
// packages that report into it must not be able to cycle through it.
func TestMetricsLeafPackage(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v %v", files, err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if strings.Contains(im.Path.Value, "Battleroid/lookout") {
				t.Errorf("%s imports %s", f, im.Path.Value)
			}
		}
	}
}

func scrape(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestMetricsToken(t *testing.T) {
	m := metrics.New(metrics.BuildInfo{Version: "1", Commit: "abc"}, []string{"docker"}, []string{"restarted"})
	if code, body := scrape(t, m.Handler(""), ""); code != 200 || !strings.Contains(body, "lookout_build_info") {
		t.Fatalf("no token: %d", code)
	}
	h := m.Handler("s3cret-token")
	if code, body := scrape(t, h, "Bearer s3cret-token"); code != 200 || !strings.Contains(body, "lookout_build_info") {
		t.Fatalf("right token: %d", code)
	}
	for _, auth := range []string{"", "Bearer wrong", "Basic s3cret-token", "s3cret-token", "Bearer s3cret-token ", "Bearer  s3cret-token", "bearer s3cret-token", "Bearer s3cret-toke"} {
		if code, body := scrape(t, h, auth); code != http.StatusUnauthorized || body != "" {
			t.Errorf("Authorization %q: %d %q", auth, code, body)
		}
	}
}

// The token never reaches the log, whatever a client sends.
func TestMetricsTokenNotLogged(t *testing.T) {
	const tok = "tok-4f9c2a7e1b"
	logs := &testutil.LogBuffer{}
	s := testutil.NewServer(t, testutil.Env("METRICS_TOKEN", tok), testutil.LogTo(logs))
	for _, auth := range []string{"", "Bearer " + tok, "Bearer " + tok + "x", "Basic " + tok} {
		req, _ := http.NewRequest(http.MethodGet, s.Internal.URL+"/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	if strings.Contains(logs.String(), tok) {
		t.Fatal("the metrics token is in the log")
	}
}

func baseEnv(k string) string {
	return map[string]string{"LOOKOUT_SECRET_KEY": strings.Repeat("k", 32), "LOOKOUT_BASE_URL": "https://l.example"}[k]
}

func TestMetricsTokenFile(t *testing.T) {
	dir := t.TempDir()
	write := func(content string) string {
		p := filepath.Join(dir, "tok")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	load := func(file string) (config.Config, error) {
		return config.Load(func(k string) string {
			if k == "LOOKOUT_METRICS_TOKEN_FILE" {
				return file
			}
			return baseEnv(k)
		})
	}
	cfg, err := load(write("  file-token \n"))
	if err != nil || cfg.MetricsToken != "file-token" {
		t.Fatalf("trimmed file: %q %v", cfg.MetricsToken, err)
	}
	h := metrics.New(metrics.BuildInfo{}, nil, nil).Handler(cfg.MetricsToken)
	if code, _ := scrape(t, h, "Bearer file-token"); code != 200 {
		t.Errorf("trimmed token refused: %d", code)
	}
	for _, auth := range []string{"Bearer  file-token ", "Bearer file-token\n"} {
		if code, _ := scrape(t, h, auth); code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: %d", auth, code)
		}
	}
	_, err = load(write(" \n"))
	if err == nil || !strings.Contains(err.Error(), "LOOKOUT_METRICS_TOKEN_FILE") {
		t.Fatalf("empty file: %v", err)
	}
	if cfg, err := config.Load(baseEnv); err != nil || cfg.MetricsToken != "" {
		t.Fatalf("unset: %q %v", cfg.MetricsToken, err)
	}
	if _, err := config.Load(func(k string) string {
		return map[string]string{"LOOKOUT_METRICS_TOKEN": "a", "LOOKOUT_METRICS_TOKEN_FILE": write("b")}[k] + baseEnv(k)
	}); err == nil {
		t.Fatal("both set: no error")
	}
}

func TestHealthzStillOpen(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("METRICS_TOKEN", "tok"))
	for path, want := range map[string]int{"/healthz": 200, "/metrics": 401} {
		res, err := http.Get(s.Internal.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}

// /metrics belongs to the internal listener alone: on the app router every
// spelling answers exactly what an unknown path does.
func TestMetricsNeverOnPublicListener(t *testing.T) {
	for _, tok := range []string{"", "tok"} {
		s := testutil.NewServer(t, testutil.Env("METRICS_TOKEN", tok))
		u := s.CreateUser(t, "ann", "reader")
		for name, c := range map[string]*http.Client{"signed out": s.Client(), "signed in": s.SignIn(t, u.ID)} {
			want, _ := s.Get(t, c, "/no-such-path")
			for _, path := range []string{"/metrics", "/metrics/", "/Metrics", "/metrics?x", "/metrics/x", "/api/metrics"} {
				res, body := s.Get(t, c, path)
				if res.StatusCode != want.StatusCode {
					t.Errorf("%s %s: status %d, /no-such-path %d", name, path, res.StatusCode, want.StatusCode)
				}
				if strings.Contains(body, "lookout_") || strings.Contains(body, "# HELP") {
					t.Errorf("%s %s serves metrics", name, path)
				}
			}
		}
	}
}

// scrapeApp reads the app's metrics from its internal listener.
func scrapeApp(t *testing.T, s *testutil.Server) string {
	t.Helper()
	res, err := http.Get(s.Internal.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var sb strings.Builder
	buf := make([]byte, 32<<10)
	for {
		n, err := res.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if res.StatusCode != 200 {
		t.Fatalf("scrape: %d", res.StatusCode)
	}
	return sb.String()
}

// untilBuilt waits for the first build's gauges to be set.
func untilBuilt(t *testing.T, s *testutil.Server) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		body := scrapeApp(t, s)
		if regexp.MustCompile(`(?m)^lookout_inventory_stacks [1-9]`).MatchString(body) {
			return body
		}
		if time.Now().After(deadline) {
			t.Fatalf("no build was observed:\n%s", body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRouteLabelFixed(t *testing.T) {
	opt, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	name := randomName(t)
	s.Get(t, c, "/stacks/"+name)
	s.Get(t, c, "/no-such-"+name)
	s.Get(t, c, "/static/"+name+".css")
	body := scrapeApp(t, s)
	for _, want := range []string{
		`method="GET",route="GET /stacks/{name}"} 1`,
		`lookout_http_requests_total{class="4xx",method="GET",route="other"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s\n%s", want, grepLines(body, "lookout_http_requests_total"))
		}
	}
	if strings.Contains(body, name) {
		t.Errorf("the request path is in a label")
	}
}

var labelRE = regexp.MustCompile(`(\w+)="((?:[^"\\]|\\.)*)"`)

// TestLabelSets: after a build and page loads, every label value of every
// lookout_* series belongs to its declared set.
func TestLabelSets(t *testing.T) {
	opt, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	untilBuilt(t, s)
	for _, p := range []string{"/", "/stacks/shop", "/stacks/nope", "/changes", "/nope"} {
		s.Get(t, c, p)
	}
	s.Post(t, s.Client(), "/login", nil)
	body := scrapeApp(t, s)

	routes := []string{"other"}
	for _, r := range s.App.Routes() {
		routes = append(routes, r.Pattern)
	}
	var kinds []string
	for _, k := range history.Kinds() {
		kinds = append(kinds, string(k))
	}
	sets := map[string][]string{
		"route":  routes,
		"method": {"GET", "POST", "PUT", "PATCH", "DELETE", "other"},
		"class":  {"1xx", "2xx", "3xx", "4xx", "5xx"},
		"result": {"ok", "error"},
		"source": inventory.SourceNames(),
		"kind":   append(kinds, "other"),
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "lookout_") {
			continue
		}
		name, rest, _ := strings.Cut(line, "{")
		if !strings.Contains(line, "{") {
			continue
		}
		labels, _, _ := strings.Cut(rest, "} ")
		for _, m := range labelRE.FindAllStringSubmatch(labels, -1) {
			k, v := m[1], m[2]
			switch k {
			case "le", "version", "commit":
				continue
			}
			set, ok := sets[k]
			if !ok {
				t.Errorf("%s: undeclared label %q", name, k)
			} else if !slices.Contains(set, v) {
				t.Errorf("%s: %s=%q is outside its set", name, k, v)
			}
			seen[k] = true
		}
	}
	for k := range sets {
		if !seen[k] {
			t.Errorf("no series carried label %q", k)
		}
	}
	for _, want := range []string{"lookout_build_info{", "lookout_inventory_builds_total{result=\"ok\"}", "lookout_inventory_build_duration_seconds_count", "lookout_inventory_containers ", `lookout_source_up{source="docker"} 1`, "lookout_logs_tails_active 0", "lookout_history_apply_errors_total 0", "go_goroutines", "process_"} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape lacks %q", want)
		}
	}
	// Disabled sources (no Loki here) are absent; none is exported as down.
	if strings.Contains(body, `source="caddyfile"} 0`) {
		t.Error("caddyfile reported down")
	}
}

func TestMetricsNoSecrets(t *testing.T) {
	opt, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	untilBuilt(t, s)
	s.Get(t, c, "/stacks/shop")
	body := scrapeApp(t, s)
	for _, secret := range []string{"hunter2", "not-a-real-token", "postgres://", "DB_PASSWORD", testutil.SecretKey} {
		if strings.Contains(body, secret) {
			t.Errorf("scrape contains %q", secret)
		}
	}
}

func TestHooks(t *testing.T) {
	var nilM *metrics.Metrics
	nilM.ObserveHTTP("r", "GET", 200, 0) // must not panic
	nilM.ObserveBuild(0, true)
	nilM.SetInventory(1, 1)
	nilM.SetSources(map[string]bool{"docker": true})
	nilM.HistoryEvents("x", 1)
	nilM.HistorySuppressed(1)
	nilM.HistoryApplyError()
	nilM.TailOpened()
	nilM.TailClosed()
	nilM.LogsBusy()

	m := metrics.New(metrics.BuildInfo{Version: "v", Commit: "c"}, []string{"docker"}, []string{"restarted"})
	m.ObserveHTTP("GET /x", "BREW", 799, time.Millisecond)
	m.ObserveHTTP("GET /x", "GET", 503, time.Millisecond)
	m.ObserveBuild(time.Second, false)
	m.SetSources(map[string]bool{"docker": false, "bogus": true})
	m.HistoryEvents("restarted", 2)
	m.HistoryEvents("made-up", 1)
	m.HistorySuppressed(3)
	m.HistoryApplyError()
	m.TailOpened()
	m.TailOpened()
	m.TailClosed()
	m.LogsBusy()
	_, body := scrape(t, m.Handler(""), "")
	for _, want := range []string{
		`lookout_http_requests_total{class="other",method="other",route="GET /x"} 1`,
		`lookout_http_requests_total{class="5xx",method="GET",route="GET /x"} 1`,
		`lookout_inventory_builds_total{result="error"} 1`,
		`lookout_source_up{source="docker"} 0`,
		`lookout_history_events_total{kind="restarted"} 2`,
		`lookout_history_events_total{kind="other"} 1`,
		`lookout_history_suppressed_total 3`,
		`lookout_history_apply_errors_total 1`,
		`lookout_logs_tails_active 1`,
		`lookout_logs_busy_total 1`,
		`lookout_build_info{commit="c",version="v"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "bogus") {
		t.Error("an unknown source was exported")
	}
}

func grepLines(body, prefix string) string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
