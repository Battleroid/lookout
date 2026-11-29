package caddyfile

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

const fixture = "../../fakes/testdata/Caddyfile"

func parseFixture(t *testing.T, suffixes []string) ([]Route, Stats) {
	t.Helper()
	f, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return Parse(f, suffixes)
}

func byKey(rs []Route) map[string]Route {
	m := map[string]Route{}
	for _, r := range rs {
		m[r.FQDN+r.Path] = r
	}
	return m
}

func TestParseGolden(t *testing.T) {
	rs, st := parseFixture(t, []string{".lan.example.com"})
	if st.Routes != 9 || st.Skipped != 1 || st.Unverified != 1 || st.Zones != 3 {
		t.Fatalf("stats = %+v", st)
	}
	m := byKey(rs)
	want := []Route{
		{Stack: "shop", FQDN: "shop.example.com", Upstream: "shop-app:8080", Exposure: Public, Verified: true},
		{Stack: "shop", FQDN: "shop.example.com", Path: "/ws", Upstream: "shop-app:8081", Exposure: Public, Verified: true},
		{Stack: "wiki", FQDN: "wiki.example.com", Upstream: "wiki-app:3000", Exposure: LANOnly, Verified: true},
		{Stack: "wiki", FQDN: "admin.example.com", Upstream: "wiki-admin:3001", Exposure: BasicAuth, Verified: true},
		{Stack: "wiki", FQDN: "ext.example.com", Upstream: "wiki-admin:3002", Exposure: BasicAuthExternal, Verified: true},
		{Stack: "site", FQDN: "www.example.com", Static: "site", Exposure: Public, Verified: true},
		{Stack: "shop", FQDN: "api.example.com", Upstream: "web:8080", Exposure: Public, Verified: false},
		{Stack: "wiki", FQDN: "docs.lan.example.com", Upstream: "wiki-app:3004", Exposure: LANOnly, Verified: true},
		{Stack: "metrics", FQDN: "grafana.internal.example.com", Upstream: "metrics-ui:3000", Exposure: LANOnly, Verified: true},
	}
	for _, w := range want {
		w.Source = "caddyfile"
		got, ok := m[w.FQDN+w.Path]
		if !ok || got != w {
			t.Errorf("route %s%s:\n got %+v\nwant %+v", w.FQDN, w.Path, got, w)
		}
	}
	if _, ok := m["wiki2.example.com"]; ok {
		t.Error("mangled route was kept")
	}
	// Document order is preserved.
	if rs[0].FQDN != "shop.example.com" || rs[len(rs)-1].FQDN != "grafana.internal.example.com" {
		t.Errorf("order: %+v", rs)
	}
}

func TestParseNoSuffixMakesDocsPublic(t *testing.T) {
	rs, _ := parseFixture(t, nil)
	if got := byKey(rs)["docs.lan.example.com"].Exposure; got != Public {
		t.Fatalf("exposure = %q", got)
	}
}

func TestParseDoesNotLeakIgnoredContent(t *testing.T) {
	rs, st := parseFixture(t, nil)
	b, _ := json.Marshal(struct {
		R []Route
		S Stats
	}{rs, st})
	out := string(b) + fmt.Sprintf("%+v %+v", rs, st)
	for _, bad := range []string{"admin@example.com", "DNS_TOKEN", "REDACTED", "unbalanced"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
}

func TestParseRedirectZoneHasNoRoutes(t *testing.T) {
	in := "# ---- example.net (redirect -> example.com)\n\t# shop: shop.example.net -> shop-app:8080\n\thandle @x {\n\t\treverse_proxy shop-app:8080\n\t}\n"
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 0 || st.Zones != 1 {
		t.Fatalf("rs=%+v st=%+v", rs, st)
	}
}

func TestParseVerification(t *testing.T) {
	cases := []struct {
		name, handle string
		comment      string
		ok           bool
	}{
		{"match", "reverse_proxy a:1", "a: h.example.com -> a:1", true},
		{"single line route", "route { reverse_proxy a:1 }", "a: h.example.com -> a:1", true},
		{"other upstream", "reverse_proxy b:2", "a: h.example.com -> a:1", false},
		{"two upstreams", "reverse_proxy a:1\n\t\treverse_proxy b:2", "a: h.example.com -> a:1", false},
		{"no proxy", "respond \"reverse_proxy a:1\" 200", "a: h.example.com -> a:1", false},
		{"static ok", "root * /srv\n\t\tfile_server", "a: h.example.com -> static site", true},
		{"static but proxied", "reverse_proxy a:1", "a: h.example.com -> static site", false},
	}
	for _, c := range cases {
		in := "\t# " + c.comment + "\n\t@m {\n\t\thost h.example.com\n\t}\n\thandle @m {\n\t\t" + c.handle + "\n\t}\n"
		rs, _ := Parse(strings.NewReader(in), nil)
		if len(rs) != 1 || rs[0].Verified != c.ok {
			t.Errorf("%s: %+v", c.name, rs)
		}
	}
}

func TestParseRouteWithoutHandleIsUnverified(t *testing.T) {
	rs, st := Parse(strings.NewReader("\t# a: h.example.com -> a:1\n"), nil)
	if len(rs) != 1 || rs[0].Verified || st.Unverified != 1 {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseQuotedAndHeredocBraces(t *testing.T) {
	in := "(x) {\n\trespond \"}}}\" 200\n\trespond <<EOT\n\t\t}}}\n\t\t# shop: ghost.example.com -> g:1\n\t\tEOT 200\n}\n" +
		"\t# a: h.example.com -> a:1\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n"
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 1 || !rs[0].Verified || st.Skipped != 0 {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseLimits(t *testing.T) {
	long := "\t# a: h.example.com -> a:1 " + strings.Repeat("x", 9000) + "\n"
	rs, st := Parse(strings.NewReader(long+"\t# b: i.example.com -> b:1\n"), nil)
	if st.Skipped != 1 || len(rs) != 1 || rs[0].Stack != "b" {
		t.Fatalf("%+v %+v", rs, st)
	}
	deep := strings.Repeat("a {\n", 200) + "\t# b: i.example.com -> b:1\n"
	rs, st = Parse(strings.NewReader(deep), nil)
	if len(rs) != 1 || st.Skipped == 0 {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseMangledVariants(t *testing.T) {
	for _, l := range []string{
		"\t# a: h.example.com -> a:1 [basic auth: maybe]",
		"\t# a: h.example.com -> a",
		"\t# A: h.example.com -> a:1",
		"\t# a: h.example.com/ -> a:1 extra",
		"\t# a: -> a:1",
	} {
		rs, st := Parse(strings.NewReader(l+"\n"), nil)
		if len(rs) != 0 || st.Skipped != 1 {
			t.Errorf("%q: %+v %+v", l, rs, st)
		}
	}
}
