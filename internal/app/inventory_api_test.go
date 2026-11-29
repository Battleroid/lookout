package app_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/testutil"
)

func apiServer(t *testing.T) (*testutil.Server, func(path string) (int, string)) {
	t.Helper()
	opt, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	get := func(path string) (int, string) {
		res, body := s.Get(t, c, path)
		return res.StatusCode, body
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, body := get("/api/sources")
		var v struct{ Loading bool }
		_ = json.Unmarshal([]byte(body), &v)
		if !v.Loading {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inventory never built")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s, get
}

func TestStacksAPI(t *testing.T) {
	s, get := apiServer(t)
	code, body := get("/api/stacks")
	if code != 200 {
		t.Fatalf("stacks: %d %s", code, body)
	}
	var list struct {
		Loading bool
		Stacks  []struct {
			Name       string
			Health     string
			Running    int
			Containers int
			Exposures  []string
			Routes     int
		}
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if list.Loading || len(list.Stacks) != 3 {
		t.Fatalf("stacks = %+v", list)
	}
	for _, st := range list.Stacks {
		if st.Name == "shop" && (st.Containers != 4 || st.Running != 3 || len(st.Exposures) == 0 || st.Routes == 0) {
			t.Errorf("shop summary = %+v", st)
		}
	}
	if code, body := get("/api/stacks/shop"); code != 200 || !strings.Contains(body, `"name":"shop"`) {
		t.Errorf("shop: %d %s", code, body)
	}
	for _, p := range []string{"/api/stacks/nope", "/api/stacks/Shop", "/api/stacks/-x", "/api/stacks/_unmanaged", "/api/stacks/" + strings.Repeat("a", 256)} {
		if code, _ := get(p); code != 404 {
			t.Errorf("%s: %d, want 404", p, code)
		}
	}
	res, _ := s.Get(t, s.Client(), "/api/stacks")
	if res.StatusCode != 401 {
		t.Errorf("anonymous: %d, want 401", res.StatusCode)
	}
	res, _ = s.Get(t, s.SignIn(t, s.CreateUser(t, "bob", "reader").ID), "/api/stacks")
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("cache-control = %q", res.Header.Get("Cache-Control"))
	}
}

func TestSourcesAPI(t *testing.T) {
	_, get := apiServer(t)
	code, body := get("/api/sources")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var v struct {
		Sources          []struct{ Name, State string }
		Unmatched        map[string]int
		ManifestProblems []struct{ File, Reason string } `json:"manifest_problems"`
		Caddyfile        struct{ Routes int }
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, s := range v.Sources {
		states[s.Name] = s.State
	}
	if states["docker"] != "ok" || states["prometheus"] != "ok" || states["manifests"] != "ok" || states["caddyfile"] != "ok" || len(v.Unmatched) != 3 {
		t.Errorf("sources = %v, unmatched = %v", states, v.Unmatched)
	}
	if v.ManifestProblems == nil || len(v.ManifestProblems) != 0 || v.Caddyfile.Routes == 0 {
		t.Errorf("problems = %v, caddyfile = %+v\n%s", v.ManifestProblems, v.Caddyfile, body)
	}
}

func TestStacksAPILoading(t *testing.T) {
	// No source answers: the app still serves, with empty lists, not null.
	s := testutil.NewServer(t, testutil.Env("DOCKER_HOST", "tcp://127.0.0.1:1"))
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	_, body := s.Get(t, c, "/api/stacks")
	if strings.Contains(body, "null") || !strings.Contains(body, `"stacks":[]`) {
		t.Errorf("body = %s", body)
	}
}

func TestStacksAPINoSecrets(t *testing.T) {
	_, get := apiServer(t)
	// Positive control: the planted container is really there.
	if code, body := get("/api/stacks/shop"); code != 200 || !strings.Contains(body, "DB_PASSWORD") || !strings.Contains(body, "shop-api") {
		t.Fatalf("shop lacks the planted container; the test proves nothing: %d %s", code, body)
	}
	for _, p := range []string{"/api/stacks/shop", "/api/stacks", "/api/sources", "/"} {
		_, body := get(p)
		for _, secret := range []string{"hunter2", "fakehash", "not-a-real-token"} {
			if strings.Contains(body, secret) {
				t.Errorf("%s leaks %q", p, secret)
			}
		}
	}
}

func TestHomeNoticeListsDownSources(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("DOCKER_HOST", "tcp://127.0.0.1:1"))
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, body := s.Get(t, c, "/")
		if strings.Contains(body, "Some sources are down.") {
			if !strings.Contains(body, "docker: ") {
				t.Errorf("notice lacks the docker reason")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no notice")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A default test server must reach nothing real: only an unreachable Docker
// host is configured.
func TestNewServerSourcesAreHermetic(t *testing.T) {
	s := testutil.NewServer(t)
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, body := s.Get(t, c, "/api/sources")
		var v struct {
			Loading bool
			Sources []struct{ Name, State string }
		}
		_ = json.Unmarshal([]byte(body), &v)
		if !v.Loading {
			for _, st := range v.Sources {
				want := "disabled"
				if st.Name == "docker" {
					want = "down"
				}
				if st.State != want {
					t.Errorf("source %s is %s, want %s", st.Name, st.State, want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("inventory never built")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestStacksAPIMFAPending(t *testing.T) {
	s := testutil.NewServer(t, testutil.Env("REQUIRE_MFA", "all"))
	c := s.SignIn(t, s.CreateUser(t, "ann", "reader").ID)
	res, body := s.Get(t, c, "/api/stacks")
	if res.StatusCode != 403 || !strings.Contains(body, "mfa_required") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}
