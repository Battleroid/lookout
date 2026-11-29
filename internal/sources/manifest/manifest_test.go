package manifest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const validShop = `{
  "version": 1,
  "stack": "shop",
  "description": "storefront",
  "readme_url": "https://example.com/shop/README.md",
  "routes": [{"fqdn": "shop.example.com", "path": "/", "upstream": "shop:8080", "exposure": "public", "static": false}],
  "volumes": [{"name": "data", "class": "fast", "dataset": "pool/appdata/shop/data", "path": "/pool/appdata/shop/data", "quota_bytes": 0, "snapshot": true}],
  "data_mounts": [{"path": "/srv/media", "read_only": true, "note": "media"}],
  "metrics": [{"job": "shop", "target": "shop:9090"}],
  "pools": {"fast": "pool"}
}`

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadValid(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "shop.json", validShop)
	write(t, dir, "wiki.json", `{"version":1,"stack":"wiki"}`)
	write(t, dir, "notes.txt", "ignored")
	ms, probs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(probs) != 0 {
		t.Fatalf("problems: %+v", probs)
	}
	if len(ms) != 2 {
		t.Fatalf("got %d manifests", len(ms))
	}
	s := ms["shop"]
	if s.Routes[0].FQDN != "shop.example.com" || s.Routes[0].Exposure != "public" ||
		s.Volumes[0].Dataset != "pool/appdata/shop/data" || !s.Volumes[0].Snapshot ||
		!s.DataMounts[0].ReadOnly || s.Metrics[0].Target != "shop:9090" || s.Pools["fast"] != "pool" {
		t.Fatalf("bad decode: %+v", s)
	}
}

func TestLoadSkipsInvalidKeepsRest(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "good.json", `{"version":1,"stack":"good"}`)
	write(t, dir, "badver.json", `{"version":2,"stack":"badver"}`)
	write(t, dir, "badexp.json", `{"version":1,"stack":"badexp","routes":[{"fqdn":"a.example.com","upstream":"a:80","exposure":"open"}]}`)
	write(t, dir, "mismatch.json", `{"version":1,"stack":"other"}`)
	write(t, dir, "unk.json", `{"version":1,"stack":"unk","extra":1}`)
	write(t, dir, "big.json", `{"version":1,"stack":"big","description":"`+strings.Repeat("a", maxFileBytes)+`"}`)
	write(t, dir, "trail.json", `{"version":1,"stack":"trail"} {}`)
	write(t, dir, "broken.json", `{"version":`)
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	ms, probs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms["good"].Stack != "good" {
		t.Fatalf("manifests: %v", ms)
	}
	got := map[string]string{}
	for _, p := range probs {
		got[p.File] = p.Reason
	}
	for _, f := range []string{"badver.json", "badexp.json", "mismatch.json", "unk.json", "big.json", "trail.json", "broken.json", "link.json"} {
		if got[f] == "" {
			t.Errorf("no problem for %s (got %v)", f, got)
		}
	}
	if len(probs) != 8 {
		t.Errorf("want 8 problems, got %d: %v", len(probs), got)
	}
}

func TestLoadMissingDir(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("want error")
	}
}

func TestSecretKeysRejectedWithoutEcho(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a","pools":{"fast":"p","Api_Key":"hunter2"}}`)
	write(t, dir, "b.json", `{"version":1,"stack":"b","routes":[{"fqdn":"b.example.com","upstream":"b:1","exposure":"public","password":"hunter2"}]}`)
	ms, probs, _ := Load(dir)
	if len(ms) != 0 || len(probs) != 2 {
		t.Fatalf("ms=%v probs=%v", ms, probs)
	}
	for _, p := range probs {
		if strings.Contains(p.Reason, "hunter2") {
			t.Errorf("reason echoes value: %q", p.Reason)
		}
		if !strings.Contains(p.Reason, "secret") {
			t.Errorf("reason should say secret: %q", p.Reason)
		}
	}
	if !strings.Contains(probs[0].Reason, "secret-like key at pools.<key>") || !strings.Contains(probs[1].Reason, "secret-like key at routes[0].<key>") {
		t.Errorf("reasons should name field paths: %v", probs)
	}
}

func TestReasonsNeverEchoContent(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "x.json", `{"version":1,"stack":"x","zzUniqueField":"zzUniqueValue"}`)
	write(t, dir, "y.json", `{"version":1,"stack":"y","description":5}`)
	write(t, dir, "z.json", `{"version":1,"stack":"z","readme_url":"http://zzUniqueHost.example.com/"}`)
	_, probs, _ := Load(dir)
	if len(probs) != 3 {
		t.Fatalf("probs=%v", probs)
	}
	for _, p := range probs {
		if strings.Contains(p.Reason, "zzUnique") {
			t.Errorf("echo: %q", p.Reason)
		}
	}
}

// cases is the shared sample set: each mutation of a valid stack is either
// accepted or refused by validation, matching what schema.json documents.
var cases = []struct {
	name  string
	json  string
	valid bool
}{
	{"minimal", `{"version":1,"stack":"a"}`, true},
	{"full", validShop, true},
	{"version 0", `{"version":0,"stack":"a"}`, false},
	{"version missing", `{"stack":"a"}`, false},
	{"stack uppercase", `{"version":1,"stack":"A"}`, false},
	{"stack leading dash", `{"version":1,"stack":"-a"}`, false},
	{"stack dotted", `{"version":1,"stack":"a.b_c-d"}`, true},
	{"stack too long", `{"version":1,"stack":"` + strings.Repeat("a", 64) + `"}`, false},
	{"readme http", `{"version":1,"stack":"a","readme_url":"http://example.com/r"}`, false},
	{"readme https", `{"version":1,"stack":"a","readme_url":"https://example.com/r"}`, true},
	{"exposure lan_only", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"lan_only"}]}`, true},
	{"exposure basic_auth", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"basic_auth"}]}`, true},
	{"exposure basic_auth_external", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"basic_auth_external"}]}`, true},
	{"exposure bad", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"world"}]}`, false},
	{"exposure missing", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1"}]}`, false},
	{"fqdn bad", `{"version":1,"stack":"a","routes":[{"fqdn":"not a host","upstream":"a:1","exposure":"public"}]}`, false},
	{"fqdn underscore", `{"version":1,"stack":"a","routes":[{"fqdn":"a_b.example.com","upstream":"a:1","exposure":"public"}]}`, false},
	{"path no slash", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","path":"x","upstream":"a:1","exposure":"public"}]}`, false},
	{"path slash", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","path":"/x","upstream":"a:1","exposure":"public"}]}`, true},
	{"upstream no port", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a","exposure":"public"}]}`, false},
	{"upstream bad port", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:99999","exposure":"public"}]}`, false},
	{"upstream ipv6", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"[2001:db8::1]:80","exposure":"public"}]}`, true},
	{"upstream missing", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","exposure":"public"}]}`, false},
	{"static no upstream", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","exposure":"public","static":true}]}`, true},
	{"static not bool", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","exposure":"public","static":"yes"}]}`, false},
	{"volume dotdot path", `{"version":1,"stack":"a","volumes":[{"name":"d","path":"/x/../etc"}]}`, false},
	{"volume dotdot dataset", `{"version":1,"stack":"a","volumes":[{"name":"d","dataset":"p/../q"}]}`, false},
	{"volume negative quota", `{"version":1,"stack":"a","volumes":[{"name":"d","quota_bytes":-1}]}`, false},
	{"volume quota", `{"version":1,"stack":"a","volumes":[{"name":"d","quota_bytes":1048576}]}`, true},
	{"volume no name", `{"version":1,"stack":"a","volumes":[{"path":"/x"}]}`, false},
	{"mount dotdot", `{"version":1,"stack":"a","data_mounts":[{"path":"/x/.."}]}`, false},
	{"metrics bad target", `{"version":1,"stack":"a","metrics":[{"job":"a","target":"nope"}]}`, false},
	{"pools non-string", `{"version":1,"stack":"a","pools":{"fast":1}}`, false},
	{"secret key", `{"version":1,"stack":"a","pools":{"api_key":"x"}}`, false},
	{"secret key camel", `{"version":1,"stack":"a","pools":{"privateKey":"x"}}`, false},
	{"case-variant stack key", `{"version":1,"Stack":"a"}`, false},
	{"case-variant version key", `{"VERSION":1,"stack":"a"}`, false},
	{"case-variant nested key", `{"version":1,"stack":"a","routes":[{"FQDN":"a.example.com","upstream":"a:1","exposure":"public"}]}`, false},
	{"exposure uppercase", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"PUBLIC"}]}`, false},
	{"unicode fqdn", `{"version":1,"stack":"a","routes":[{"fqdn":"sh\u00f6p.example.com","upstream":"a:1","exposure":"public"}]}`, false},
	{"quota overflow", `{"version":1,"stack":"a","volumes":[{"name":"d","quota_bytes":99999999999999999999}]}`, false},
	{"upstream signed port", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:+80","exposure":"public"}]}`, false},
	{"upstream long port", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:000080","exposure":"public"}]}`, false},
	{"upstream port zero", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:0","exposure":"public"}]}`, false},
	{"upstream non-ascii host", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"h\u00f6st:80","exposure":"public"}]}`, false},
	{"upstream control host", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"h\u0001:80","exposure":"public"}]}`, false},
	{"duplicate route", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"public"},{"fqdn":"A.example.com","path":"/","upstream":"a:2","exposure":"public"}]}`, false},
	{"same fqdn different path", `{"version":1,"stack":"a","routes":[{"fqdn":"a.example.com","upstream":"a:1","exposure":"public"},{"fqdn":"a.example.com","path":"/x","upstream":"a:2","exposure":"public"}]}`, true},
	{"unknown field", `{"version":1,"stack":"a","nope":1}`, false},
}

func TestValidationTable(t *testing.T) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			var head struct{ Stack string }
			_ = json.Unmarshal([]byte(c.json), &head)
			write(t, dir, head.Stack+".json", c.json)
			ms, probs, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			ok := len(ms) == 1 && len(probs) == 0
			if ok != c.valid {
				t.Fatalf("valid=%v want %v; probs=%v", ok, c.valid, probs)
			}
		})
	}
}

// TestSchemaAgreesWithValidation asserts that schema.json documents the rules
// Go enforces: same fields, enums, patterns and strictness.
func TestSchemaAgreesWithValidation(t *testing.T) {
	raw, err := os.ReadFile("schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if s["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v", s["$schema"])
	}
	defs, _ := s["$defs"].(map[string]any)

	checkObj := func(label string, obj map[string]any, typ reflect.Type) map[string]any {
		t.Helper()
		if obj["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties must be false", label)
		}
		props, _ := obj["properties"].(map[string]any)
		want := map[string]bool{}
		for i := 0; i < typ.NumField(); i++ {
			want[strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]] = true
		}
		for k := range want {
			if props[k] == nil {
				t.Errorf("%s: schema lacks property %q", label, k)
			}
		}
		for k := range props {
			if !want[k] {
				t.Errorf("%s: schema has extra property %q", label, k)
			}
		}
		return props
	}
	top := checkObj("manifest", s, reflect.TypeOf(Manifest{}))
	checkObj("route", defs["route"].(map[string]any), reflect.TypeOf(Route{}))
	checkObj("volume", defs["volume"].(map[string]any), reflect.TypeOf(Volume{}))
	checkObj("data_mount", defs["data_mount"].(map[string]any), reflect.TypeOf(DataMount{}))
	checkObj("metric", defs["metric"].(map[string]any), reflect.TypeOf(Metric{}))

	if top["version"].(map[string]any)["const"] != float64(1) {
		t.Error("version const must be 1")
	}
	if got := top["stack"].(map[string]any)["pattern"]; got != stackRe.String() {
		t.Errorf("stack pattern %v != %v", got, stackRe.String())
	}
	if got := top["readme_url"].(map[string]any)["pattern"]; got != "^https://" {
		t.Errorf("readme_url pattern %v", got)
	}
	route := defs["route"].(map[string]any)["properties"].(map[string]any)
	var enum []string
	for _, e := range route["exposure"].(map[string]any)["enum"].([]any) {
		enum = append(enum, e.(string))
	}
	if !reflect.DeepEqual(enum, exposures) {
		t.Errorf("exposure enum %v != %v", enum, exposures)
	}
	if got := route["path"].(map[string]any)["pattern"]; got != "^/" {
		t.Errorf("route path pattern %v", got)
	}
	vol := defs["volume"].(map[string]any)["properties"].(map[string]any)
	if vol["quota_bytes"].(map[string]any)["minimum"] != float64(0) {
		t.Error("quota_bytes minimum must be 0")
	}
	for _, f := range []string{"dataset", "path"} {
		if vol[f].(map[string]any)["not"].(map[string]any)["pattern"] != `\.\.` {
			t.Errorf("volume %s must forbid ..", f)
		}
	}

	// The schema's case-expanded secret pattern must match exactly what the
	// Go (?i) regexp matches.
	pn := s["propertyNames"].(map[string]any)["not"].(map[string]any)["pattern"].(string)
	schemaRe := regexp.MustCompile(pn)
	for _, k := range []string{"password", "PassWd", "passwd", "secret", "Token", "api_key", "apikey", "API_KEY",
		"private_key", "privateKey", "credentials", "version", "stack", "pass", "pools", "keyring", "tok"} {
		if schemaRe.MatchString(k) != secretKeyRe.MatchString(k) {
			t.Errorf("secret pattern disagrees on %q", k)
		}
	}
	pools := top["pools"].(map[string]any)
	if pools["propertyNames"].(map[string]any)["not"].(map[string]any)["pattern"] != pn {
		t.Error("pools propertyNames must use the secret pattern")
	}
}

func TestNoKeyEchoInReasons(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a","pools":{"hunter2_password":"x"}}`)
	write(t, dir, "b.json", `{"version":1,"stack":"b","hunter2_token":{"x":1}}`)
	write(t, dir, "c.json", `{"version":1,"stack":"c","routes":[{"hunter2_secret":1}]}`)
	write(t, dir, "d.json", `{"version":1,"stack":"d","hunter2":1}`)
	_, probs, _ := Load(dir)
	if len(probs) != 4 {
		t.Fatalf("probs=%v", probs)
	}
	for _, p := range probs {
		if strings.Contains(p.Reason, "hunter2") {
			t.Errorf("echo: %q", p.Reason)
		}
	}
}

func TestNonRegularEntries(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, dir, "ok.json", `{"version":1,"stack":"ok"}`)
	done := make(chan struct{})
	var ms map[string]Manifest
	var probs []Problem
	go func() { ms, probs, _ = Load(dir); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Load hung on a FIFO")
	}
	if len(ms) != 1 || len(probs) != 2 {
		t.Fatalf("ms=%v probs=%v", ms, probs)
	}
}

func TestHardLinkRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a"}`)
	if err := os.Link(filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")); err != nil {
		t.Fatal(err)
	}
	ms, probs, _ := Load(dir)
	if len(ms) != 0 || len(probs) != 2 {
		t.Fatalf("ms=%v probs=%v", ms, probs)
	}
}

func TestFileCountCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < maxFiles+5; i++ {
		name := fmt.Sprintf("s%04d", i)
		write(t, dir, name+".json", `{"version":1,"stack":"`+name+`"}`)
	}
	ms, probs, _ := Load(dir)
	if len(ms) != maxFiles || len(probs) != 1 {
		t.Fatalf("ms=%d probs=%v", len(ms), probs)
	}
}

func TestCrossStackDuplicateRoute(t *testing.T) {
	dir := t.TempDir()
	r := `"routes":[{"fqdn":"x.example.com","upstream":"x:1","exposure":"public"}]`
	write(t, dir, "a.json", `{"version":1,"stack":"a",`+r+`}`)
	write(t, dir, "b.json", `{"version":1,"stack":"b",`+r+`}`)
	ms, probs, _ := Load(dir)
	if len(ms) != 2 || len(probs) != 1 || probs[0].File != "b.json" || !strings.Contains(probs[0].Reason, "a.json") {
		t.Fatalf("ms=%v probs=%v", ms, probs)
	}
}

func TestValidHostPortSchemaParity(t *testing.T) {
	raw, _ := os.ReadFile("schema.json")
	var s struct {
		Defs map[string]struct {
			Pattern string `json:"pattern"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(s.Defs["hostport"].Pattern)
	for _, v := range []string{"a:80", "a-b.c:1", "[2001:db8::1]:80", "a", "a:", ":80", "a:+80", "a:x", "h\u00f6st:80",
		"a b:80", "a/b:80", "a:1:2", "a\\b:80", "a\x01:80", "[a]b:80"} {
		if re.MatchString(v) != validHostPort(v) {
			t.Errorf("schema and Go disagree on %q", v)
		}
	}
}

func TestPollerConcurrent(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a","pools":{"k":"v"}}`)
	p := NewPoller(dir, nil)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = p.Reload()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ms, _, _ := p.Snapshot()
				for _, m := range ms {
					m.Pools["k"] = "x"
				}
			}
		}()
	}
	wg.Wait()
}

// A type error inside pools names the map key in Go's error; the reason must
// not echo it.
func TestTypeErrorHidesFreeKeys(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"version":1,"stack":"a","pools":{"zzUniqueKey":1}}`)
	write(t, dir, "b.json", `{"version":1,"stack":"b","routes":[{"fqdn":"b.example.com","exposure":"public","static":"yes"}]}`)
	_, probs, _ := Load(dir)
	if len(probs) != 2 {
		t.Fatalf("probs=%v", probs)
	}
	if probs[0].Reason != "wrong type for field pools.<key>" {
		t.Errorf("pools reason = %q", probs[0].Reason)
	}
	if probs[1].Reason != "wrong type for field routes.0.static" {
		t.Errorf("routes reason = %q", probs[1].Reason)
	}
}

// File names come from the directory listing; control bytes never pass on.
func TestProblemFileNameIsPrintable(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "bad\x1b[31m\n.json", `{`)
	_, probs, _ := Load(dir)
	if len(probs) != 1 || probs[0].File != "bad?[31m?.json" {
		t.Fatalf("probs=%q", probs)
	}
}
