package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	id64  = strings.Repeat("ab", 32)
	net64 = strings.Repeat("cd", 32)
)

type countingTransport struct {
	n    atomic.Int64
	next http.RoundTripper
}

func (t *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.n.Add(1)
	return t.next.RoundTrip(r)
}

func counted(t *testing.T, host string) (*Client, *countingTransport) {
	t.Helper()
	c, err := New(host, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct := &countingTransport{next: c.hc.Transport}
	c.hc.Transport = ct
	return c, ct
}

func TestForbiddenPaths(t *testing.T) {
	c, ct := counted(t, "tcp://127.0.0.1:1")
	v := "/v1.47"
	cases := []struct {
		name, method, path string
		q                  url.Values
	}{
		{"archive", "GET", v + "/containers/" + id64 + "/archive", nil},
		{"export", "GET", v + "/containers/" + id64 + "/export", nil},
		{"logs", "GET", v + "/containers/" + id64 + "/logs", nil},
		{"attach ws", "GET", v + "/containers/" + id64 + "/attach/ws", nil},
		{"exec", "GET", v + "/containers/" + id64 + "/exec", nil},
		{"image get", "GET", v + "/images/" + id64 + "/get", nil},
		{"traversal", "GET", v + "/containers/x/../../images/y/get", nil},
		{"traversal hex", "GET", v + "/containers/" + id64 + "/../" + id64 + "/json", nil},
		{"non-hex id", "GET", v + "/containers/not-hex/json", nil},
		{"short id", "GET", v + "/containers/abcd/json", nil},
		{"upper id", "GET", v + "/containers/" + strings.ToUpper(id64) + "/json", nil},
		{"encoded slash", "GET", v + "/containers/" + id64 + "%2fjson", nil},
		{"double slash", "GET", v + "//containers/json", nil},
		{"trailing slash", "GET", v + "/containers/json/", nil},
		{"extra segment", "GET", v + "/containers/" + id64 + "/json/x", nil},
		{"no version", "GET", "/containers/json", nil},
		{"other version", "GET", "/v1.41/containers/json", nil},
		{"unversioned prefix trick", "GET", "/v1.47x/containers/json", nil},
		{"post allowed path", "POST", v + "/containers/json", nil},
		{"delete allowed path", "DELETE", v + "/networks/" + net64, nil},
		{"head allowed path", "HEAD", v + "/version", nil},
		{"stream query", "GET", v + "/containers/json", url.Values{"stream": {"1"}}},
		{"query on version", "GET", v + "/version", url.Values{"all": {"1"}}},
		{"bad all value", "GET", v + "/containers/json", url.Values{"all": {"x"}}},
		{"multi value", "GET", v + "/events", url.Values{"since": {"1", "2"}}},
		{"query in path", "GET", v + "/containers/json?all=1&stream=1", nil},
		{"fragment in path", "GET", v + "/version#x", nil},
		{"unlisted", "GET", v + "/volumes", nil},
		{"system df", "GET", v + "/system/df", nil},
		{"uppercase version", "GET", "/V1.47/version", nil},
		{"semicolon", "GET", v + "/version;x", nil},
		{"encoded dots", "GET", v + "/containers/%2e%2e/json", nil},
		{"fullwidth slash", "GET", v + "/containers\uff0fjson", nil},
		{"absolute url", "GET", "http://evil/v1.47/version", nil},
		{"space", "GET", v + "/version ", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.do(context.Background(), tc.method, tc.path, tc.q)
			if !errors.Is(err, ErrForbiddenPath) {
				t.Fatalf("err = %v, want ErrForbiddenPath", err)
			}
		})
	}
	if _, err := c.Inspect(context.Background(), "not-hex"); !errors.Is(err, ErrForbiddenPath) {
		t.Fatalf("Inspect(non-hex) err = %v", err)
	}
	if _, err := c.Network(context.Background(), id64+"/../x"); !errors.Is(err, ErrForbiddenPath) {
		t.Fatalf("Network(traversal) err = %v", err)
	}
	if n := ct.n.Load(); n != 0 {
		t.Fatalf("transport saw %d requests for forbidden calls, want 0", n)
	}
}

func TestAllowedPathsReachTransport(t *testing.T) {
	c, ct := counted(t, "tcp://127.0.0.1:1")
	v := "/v1.47"
	for _, p := range []string{"/version", "/info", "/containers/json", "/containers/" + id64 + "/json", "/networks", "/networks/" + net64, "/images/json", "/events"} {
		if err := check("GET", v+p, nil); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
	if err := check("GET", v+"/containers/json", url.Values{"all": {"1"}}); err != nil {
		t.Error(err)
	}
	if err := check("GET", v+"/events", url.Values{"filters": {`{"type":["container"]}`}, "since": {"100"}}); err != nil {
		t.Error(err)
	}
	// Port 1 refuses the connection, but the request must reach the transport.
	_, _ = c.do(context.Background(), "GET", v+"/version", nil)
	if ct.n.Load() != 1 {
		t.Fatal("allowed request did not reach the transport")
	}
}

func TestNoUpgradeHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, _ := New("tcp://"+strings.TrimPrefix(srv.URL, "http://"), nil)
	if _, err := c.Version(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Get("Upgrade") != "" || strings.Contains(strings.ToLower(got.Get("Connection")), "upgrade") {
		t.Fatalf("upgrade headers sent: %v", got)
	}
}

const inspectJSON = `{
 "Id": "` + "abababababababababababababababababababababababababababababababab" + `",
 "Name": "/shop-api",
 "Image": "sha256:1111",
 "Created": "2026-01-02T03:04:05Z",
 "RestartCount": 2,
 "State": {"Status": "running", "StartedAt": "2026-01-02T03:04:06Z", "Health": {"Status": "healthy"}},
 "Config": {
  "Image": "registry.example.com/u:tok@sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "Env": ["DB_PASSWORD=hunter2", "URL=postgres://u:hunter2@db", "PLAIN=1"],
  "Cmd": ["redis-server", "--requirepass", "hunter2"],
  "Entrypoint": ["/entry.sh"],
  "Healthcheck": {"Test": ["CMD-SHELL", "curl -u u:hunter2 http://localhost"]},
  "Labels": {
   "com.docker.compose.project": "shop",
   "com.docker.compose.service": "api",
   "com.docker.compose.depends_on": "db:service_healthy:false,cache:service_started:true",
   "org.opencontainers.image.version": "1.2.3",
   "x.basicauth.users": "u:$2y$hash",
   "traefik.note": "hunter2"
  }
 },
 "HostConfig": {"Memory": 536870912, "NanoCpus": 1500000000},
 "NetworkSettings": {
  "Ports": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "80"}], "9000/tcp": null},
  "Networks": {"shop_default": {"NetworkID": "` + "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" + `", "IPAddress": "192.0.2.10", "Aliases": ["api", "shop-api"]}}
 },
 "Mounts": [{"Type": "volume", "Source": "/data/shop", "Destination": "/data", "RW": true}]
}`

func TestRedactInspect(t *testing.T) {
	var raw rawInspect
	if err := json.Unmarshal([]byte(inspectJSON), &raw); err != nil {
		t.Fatal(err)
	}
	c := redactInspect(raw)
	b, _ := json.Marshal(c)
	out := string(b)
	for _, secret := range []string{"hunter2", "$2y$hash", "requirepass", "curl"} {
		if strings.Contains(out, secret) {
			t.Errorf("redacted output contains %q: %s", secret, out)
		}
	}
	if strings.Join(c.EnvKeys, ",") != "DB_PASSWORD,PLAIN,URL" {
		t.Errorf("EnvKeys = %v", c.EnvKeys)
	}
	if c.Labels["com.docker.compose.project"] != "shop" || c.Labels["org.opencontainers.image.version"] != "1.2.3" {
		t.Errorf("kept labels lost: %v", c.Labels)
	}
	if c.Labels["x.basicauth.users"] != Hidden || c.Labels["traefik.note"] != Hidden {
		t.Errorf("other labels not hidden: %v", c.Labels)
	}
	if c.Cmd != Hidden || c.Entrypoint != Hidden || c.Healthcheck != Hidden {
		t.Errorf("cmd/entrypoint/healthcheck = %q %q %q", c.Cmd, c.Entrypoint, c.Healthcheck)
	}
	if !strings.HasPrefix(c.Image, "registry.example.com/u:tok@sha256:0000") {
		t.Errorf("Image = %q", c.Image)
	}
	if c.Name != "shop-api" || c.State != "running" || c.Health != "healthy" || c.RestartCount != 2 {
		t.Errorf("basics: %+v", c)
	}
	if c.Project != "shop" || c.Service != "api" || c.MemLimit != 536870912 || c.NanoCPUs != 1500000000 {
		t.Errorf("compose/limits: %+v", c)
	}
	if len(c.Ports) != 2 || c.Ports[0] != (Port{Private: 8080, Public: 80, Type: "tcp", IP: "0.0.0.0"}) {
		t.Errorf("Ports = %+v", c.Ports)
	}
	if len(c.Networks) != 1 || c.Networks[0].IP != "192.0.2.10" || len(c.Networks[0].Aliases) != 2 {
		t.Errorf("Networks = %+v", c.Networks)
	}
	if len(c.Mounts) != 1 || !c.Mounts[0].RW {
		t.Errorf("Mounts = %+v", c.Mounts)
	}
}

func TestCleanImage(t *testing.T) {
	for in, want := range map[string]string{
		"nginx:1.27":                    "nginx:1.27",
		"registry.example.com:5000/a:1": "registry.example.com:5000/a:1",
		"u:pw@registry.example.com/a:1": "u:pw@registry.example.com/a:1", // not a URL form: untouched
		"https://u:pw@example.com/a:1":  "https://example.com/a:1",
		"example.com/a:t@sha256:ff":     "example.com/a:t@sha256:ff",
		"postgres:16@sha256:ff":         "postgres:16@sha256:ff",
		"redis@sha256:ff":               "redis@sha256:ff",
		"localhost:5000/a@sha256:ff":    "localhost:5000/a@sha256:ff",
		"sha256:abcd":                   "sha256:abcd",
	} {
		if got := cleanImage(in); got != want {
			t.Errorf("cleanImage(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUserinfoWithAtInPassword(t *testing.T) {
	for _, in := range []string{"https://u:p@ss@h.example.com/x", "https://u:p@ss@h.example.com"} {
		got := cleanImage(in)
		if strings.Contains(got, "p@ss") || strings.Contains(got, "ss@") || !strings.Contains(got, "://h.example.com") {
			t.Errorf("cleanImage(%q) = %q", in, got)
		}
	}
	if got := cleanImage("https://h.example.com/a@b"); got != "https://h.example.com/a@b" {
		t.Errorf("path @ altered: %q", got)
	}
}

func TestKeptLabelValuesStripUserinfo(t *testing.T) {
	got := filterLabels(map[string]string{
		"org.opencontainers.image.source": "https://u:hunter2@example.com/r.git",
		"x.other":                         "https://u:hunter2@example.com",
	})
	if got["org.opencontainers.image.source"] != "https://example.com/r.git" || got["x.other"] != Hidden {
		t.Fatalf("labels = %v", got)
	}
}

func TestCleanLabelValue(t *testing.T) {
	for _, tc := range []struct{ k, v, want string }{
		{"com.docker.compose.project", "shop", "shop"},
		{"org.opencontainers.image.source", "https://u:tok@git.example.com/r", "https://git.example.com/r"},
		{"x.basicauth.users", "u:$2y$05$fakehash", Hidden},
		{"com.docker.composeX", "v", Hidden},
	} {
		if got := CleanLabelValue(tc.k, tc.v); got != tc.want {
			t.Errorf("CleanLabelValue(%q, %q) = %q, want %q", tc.k, tc.v, got, tc.want)
		}
	}
	p := KeptLabelPrefixes()
	p[0] = "x."
	if KeptLabelPrefixes()[0] != "com.docker.compose." {
		t.Fatal("KeptLabelPrefixes exposes the package's slice")
	}
}

func TestDependsOnParse(t *testing.T) {
	got := parseDependsOn("db:service_healthy:false,cache:service_started:true")
	if strings.Join(got, ",") != "db,cache" {
		t.Fatalf("got %v", got)
	}
	if got := parseDependsOn(""); len(got) != 0 {
		t.Fatalf("empty = %v", got)
	}
	if got := parseDependsOn(" web:service_started:true , "); strings.Join(got, ",") != "web" {
		t.Fatalf("spaced = %v", got)
	}
}

func fakeDocker() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1.47/version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Version":"27.3.1","ApiVersion":"1.47","MinAPIVersion":"1.24","Os":"linux","Arch":"amd64"}`))
	})
	mux.HandleFunc("/v1.47/containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all") != "1" {
			http.Error(w, "need all=1", 400)
			return
		}
		_, _ = w.Write([]byte(`[{"Id":"` + id64 + `","Names":["/shop-api"],"Image":"nginx:1","ImageID":"sha256:1","Command":"secret --pw hunter2","State":"running","Status":"Up","Labels":{"com.docker.compose.project":"shop","x.secret":"hunter2"}}]`))
	})
	mux.HandleFunc("/v1.47/containers/"+id64+"/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(inspectJSON))
	})
	mux.HandleFunc("/v1.47/networks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"` + net64 + `","Name":"shop_default","Driver":"bridge","Scope":"local"}]`))
	})
	mux.HandleFunc("/v1.47/networks/"+net64, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + net64 + `","Name":"shop_default","Driver":"bridge","Containers":{"` + id64 + `":{"Name":"shop-api","IPv4Address":"192.0.2.10/24"}}}`))
	})
	mux.HandleFunc("/v1.47/images/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"sha256:1","RepoTags":["https://u:pw@example.com/a:1"],"Created":1700000000,"Size":5}]`))
	})
	return mux
}

func exercise(t *testing.T, c *Client) {
	t.Helper()
	ctx := context.Background()
	v, err := c.Version(ctx)
	if err != nil || v.APIVersion != "1.47" {
		t.Fatalf("Version = %+v, %v", v, err)
	}
	cs, err := c.Containers(ctx)
	if err != nil || len(cs) != 1 || cs[0].Names[0] != "shop-api" || cs[0].Project != "shop" || cs[0].Labels["x.secret"] != Hidden {
		t.Fatalf("Containers = %+v, %v", cs, err)
	}
	if b, _ := json.Marshal(cs); strings.Contains(string(b), "hunter2") {
		t.Fatalf("summary leaked: %s", b)
	}
	ct, err := c.Inspect(ctx, id64)
	if err != nil || ct.Name != "shop-api" || ct.Cmd != Hidden {
		t.Fatalf("Inspect = %+v, %v", ct, err)
	}
	ns, err := c.Networks(ctx)
	if err != nil || len(ns) != 1 {
		t.Fatalf("Networks = %+v, %v", ns, err)
	}
	n, err := c.Network(ctx, net64)
	if err != nil || len(n.Containers) != 1 || n.Containers[0].IPv4 != "192.0.2.10" {
		t.Fatalf("Network = %+v, %v", n, err)
	}
	ims, err := c.Images(ctx)
	if err != nil || len(ims) != 1 || ims[0].RepoTags[0] != "https://example.com/a:1" {
		t.Fatalf("Images = %+v, %v", ims, err)
	}
}

func TestUnixAndTCP(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		srv := httptest.NewServer(fakeDocker())
		defer srv.Close()
		c, err := New("tcp://"+strings.TrimPrefix(srv.URL, "http://"), nil)
		if err != nil {
			t.Fatal(err)
		}
		exercise(t, c)
	})
	t.Run("unix", func(t *testing.T) {
		sock := filepath.Join(t.TempDir(), "d.sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Skip("unix sockets unavailable:", err)
		}
		srv := &http.Server{Handler: fakeDocker()}
		go func() { _ = srv.Serve(l) }()
		defer func() { _ = srv.Close() }()
		c, err := New("unix://"+sock, nil)
		if err != nil {
			t.Fatal(err)
		}
		exercise(t, c)
	})
}

func TestNewRejectsBadHosts(t *testing.T) {
	for _, h := range []string{"unix://u@/x", "unix:///x?a=1", "unix:///x#f", "tcp://u:p@h:1", "tcp://h:1/path", "tcp://h:1?x=1", "tcp://hostonly", "", "http://x:1", "unix://relative", "unix://host/x", "tcp://", "ssh://x"} {
		if _, err := New(h, nil); err == nil {
			t.Errorf("New(%q) accepted", h)
		}
	}
}

func TestBodyCapStatusRedirectAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1.47/version":
			_, _ = w.Write([]byte(strings.Repeat("x", maxBody+10)))
		case "/v1.47/info":
			http.Redirect(w, r, "/v1.47/version", http.StatusFound)
		case "/v1.47/networks":
			_, _ = w.Write([]byte(`{"secret":"hunter2" nope`))
		case "/v1.47/containers/" + strings.Repeat("a", 64) + "/json":
			http.Error(w, "hunter2", http.StatusNotFound)
		default:
			http.Error(w, "hunter2", 500)
		}
	}))
	defer srv.Close()
	c, _ := New("tcp://"+strings.TrimPrefix(srv.URL, "http://"), nil)
	ctx := context.Background()
	if _, err := c.Version(ctx); !errors.Is(err, ErrTooLarge) {
		t.Errorf("big body: %v", err)
	}
	if _, err := c.do(ctx, "GET", "/v1.47/info", nil); !errors.Is(err, ErrStatus) {
		t.Errorf("redirect: %v", err)
	}
	_, err := c.Networks(ctx)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("decode error: %v", err)
	}
	if _, err := c.Images(ctx); !errors.Is(err, ErrStatus) || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("status error: %v", err)
	}
	if _, err := c.Inspect(ctx, strings.Repeat("a", 64)); !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrStatus) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("not found: %v", err)
	}
}

type reqSpy struct{ n int }

func (s *reqSpy) RoundTrip(*http.Request) (*http.Response, error) {
	s.n++
	return nil, errors.New("reached")
}

func TestGuardTransport(t *testing.T) {
	v := "http://docker/v1.47"
	mk := func(method, u string, hdr map[string]string) *http.Request {
		r, err := http.NewRequest(method, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, val := range hdr {
			r.Header.Set(k, val)
		}
		return r
	}
	bad := map[string]*http.Request{
		"post":       mk("POST", v+"/version", nil),
		"other host": mk("GET", "http://evil/v1.47/version", nil),
		"https":      mk("GET", "https://docker/v1.47/version", nil),
		"logs":       mk("GET", v+"/containers/"+id64+"/logs", nil),
		"raw query":  mk("GET", v+"/containers/json?all=1&stream=1", nil),
		"semi query": mk("GET", v+"/containers/json?all=1;stream=1", nil),
		"enc path":   mk("GET", v+"/containers/"+id64+"%2fjson", nil),
		"userinfo":   mk("GET", "http://u:p@docker/v1.47/version", nil),
		"host hdr":   func() *http.Request { r := mk("GET", v+"/version", nil); r.Host = "evil"; return r }(),
		"upgrade":    mk("GET", v+"/version", map[string]string{"Upgrade": "websocket"}),
		"conn":       mk("GET", v+"/version", map[string]string{"Connection": "keep-alive, Upgrade"}),
	}
	spy := &reqSpy{}
	g := &guard{host: "docker", next: spy}
	for name, r := range bad {
		if err := roundTrip(g, r); !errors.Is(err, ErrForbiddenPath) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if spy.n != 0 {
		t.Fatalf("guard let %d requests through", spy.n)
	}
	if err := roundTrip(g, mk("GET", v+"/containers/json?all=1", nil)); err == nil || spy.n != 1 {
		t.Fatal("valid request not passed through")
	}
}

// rawServer answers every connection with fixed bytes, then (optionally) holds it open.
func rawServer(t *testing.T, resp string, hold bool) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte(resp))
				if hold {
					time.Sleep(2 * time.Second)
				}
				_ = conn.Close()
			}()
		}
	}()
	return "tcp://" + l.Addr().String()
}

func TestTransportErrorsAreFixedReasons(t *testing.T) {
	ctx := context.Background()
	c, _ := New(rawServer(t, "HTTP/1.1 200 OK\r\nX hunter2\r\n\r\n", false), nil)
	_, err := c.Version(ctx)
	if !errors.Is(err, ErrBadResponse) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("malformed header: %v", err)
	}
	c, _ = New("unix://"+filepath.Join(t.TempDir(), "missing.sock"), nil)
	_, err = c.Version(ctx)
	if !errors.Is(err, ErrConnect) || strings.Contains(err.Error(), "missing.sock") {
		t.Errorf("dial: %v", err)
	}
	c, _ = New(rawServer(t, "HTTP/1.1 200 OK\r\n", true), nil)
	c.hc.Timeout = 150 * time.Millisecond
	_, err = c.Version(ctx)
	if !errors.Is(err, ErrTimeout) {
		t.Errorf("timeout: %v", err)
	}
}

func TestRefuses101AndLargeContentLength(t *testing.T) {
	c, _ := New(rawServer(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", true), nil)
	if _, err := c.Version(context.Background()); err == nil {
		t.Error("101 accepted")
	}
	c, _ = New(rawServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 20000000\r\n\r\n", true), nil)
	if _, err := c.Version(context.Background()); !errors.Is(err, ErrTooLarge) {
		t.Errorf("content-length precheck: %v", err)
	}
}

func roundTrip(rt http.RoundTripper, r *http.Request) error {
	resp, err := rt.RoundTrip(r)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestRedactKeepsExitCode(t *testing.T) {
	var raw rawInspect
	if err := json.Unmarshal([]byte(`{"Id":"x","Name":"/shop-migrate","State":{"Status":"exited","ExitCode":3}}`), &raw); err != nil {
		t.Fatal(err)
	}
	if c := redactInspect(raw); c.ExitCode != 3 || c.State != "exited" {
		t.Fatalf("exit code lost: %+v", c)
	}
}

func TestRedactKeepsOOMKilled(t *testing.T) {
	var raw rawInspect
	if err := json.Unmarshal([]byte(`{"Id":"x","Name":"/shop-api","State":{"Status":"exited","ExitCode":137,"OOMKilled":true}}`), &raw); err != nil {
		t.Fatal(err)
	}
	if c := redactInspect(raw); !c.OOMKilled || c.ExitCode != 137 {
		t.Fatalf("oom flag lost: %+v", c)
	}
	if c := redactInspect(rawInspect{}); c.OOMKilled {
		t.Fatalf("oom flag set from nothing: %+v", c)
	}
}

func TestNetworkSubnets(t *testing.T) {
	var raw rawNetwork
	doc := `{"Id":"n","Name":"proxy","IPAM":{"Driver":"default","Config":[{"Subnet":"172.20.0.0/16","Gateway":"172.20.0.1"},{"Subnet":"x"},{}]}}`
	if err := json.Unmarshal([]byte(doc), &raw); err != nil {
		t.Fatal(err)
	}
	if got := redactNetwork(raw).Subnets; len(got) != 1 || got[0] != "172.20.0.0/16" {
		t.Fatalf("Subnets = %v", got)
	}
}
