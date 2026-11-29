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
		"\t# a: h.example.com -> a:1\n\t@m {\n\t\thost h.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n"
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

func route(name, host, path, comment, handle string) string {
	m := "\t@" + name + " {\n\t\thost " + host + "\n"
	if path != "" {
		m += "\t\tpath " + path + " " + path + "/*\n"
	}
	return "\t# " + comment + "\n" + m + "\t}\n\thandle @" + name + " {\n\t\t" + handle + "\n\t}\n"
}

func TestParseMangledZoneHeaderIsUnknownNotLAN(t *testing.T) {
	in := "# ---- internal.example.com (sub-zone of example.com; LAN only)\n" +
		route("a", "a.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1") +
		"# ---- other.example.com (default\n" +
		route("b", "b.example.com", "", "b: b.example.com -> b:1", "reverse_proxy b:1") +
		route("c", "c.example.com", "", "c: c.example.com -> c:1 [basic auth: true]", "reverse_proxy c:1") +
		"# ---- ok.example.com (default)\n" +
		route("d", "d.example.com", "", "d: d.example.com -> d:1", "reverse_proxy d:1")
	rs, st := Parse(strings.NewReader(in), nil)
	m := byKey(rs)
	if m["a.example.com"].Exposure != LANOnly {
		t.Errorf("a: %+v", m["a.example.com"])
	}
	if b := m["b.example.com"]; b.Exposure != ExposureUnknown || b.Verified {
		t.Errorf("b: %+v", b)
	}
	if c := m["c.example.com"]; c.Exposure != BasicAuth || c.Verified {
		t.Errorf("c: %+v", c)
	}
	if d := m["d.example.com"]; d.Exposure != Public || !d.Verified {
		t.Errorf("d: %+v", d)
	}
	if st.Skipped != 1 {
		t.Errorf("%+v", st)
	}
}

func TestParseLANOnlyCaseInsensitive(t *testing.T) {
	in := "# ---- x.example.com (sub-zone of example.com; Lan Only)\n" +
		route("a", "a.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1")
	rs, _ := Parse(strings.NewReader(in), nil)
	if rs[0].Exposure != LANOnly {
		t.Fatalf("%+v", rs[0])
	}
}

func TestParseSuffixBoundaryAndCase(t *testing.T) {
	in := route("a", "notexample.com", "", "a: notexample.com -> a:1", "reverse_proxy a:1") +
		route("b", "B.Example.COM", "", "b: B.Example.COM -> b:1", "reverse_proxy b:1") +
		route("c", "example.com", "", "c: example.com -> c:1", "reverse_proxy c:1")
	rs, _ := Parse(strings.NewReader(in), []string{".EXAMPLE.com"})
	m := byKey(rs)
	if m["notexample.com"].Exposure != Public {
		t.Errorf("notexample.com: %+v", m["notexample.com"])
	}
	if m["B.Example.COM"].Exposure != LANOnly || m["example.com"].Exposure != LANOnly {
		t.Errorf("%+v", rs)
	}
}

func TestParseStalePendingDoesNotPairWithUnrelatedHandle(t *testing.T) {
	in := "\t# a: a.example.com -> a:1\n" +
		"\thandle {\n\t\treverse_proxy a:1\n\t}\n" +
		"\thandle @other {\n\t\treverse_proxy a:1\n\t}\n"
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 1 || rs[0].Verified || st.Unverified != 1 {
		t.Fatalf("%+v %+v", rs, st)
	}
	// And across a zone header.
	in = "\t# a: a.example.com -> a:1\n# ---- z.example.com (default)\n" +
		"\t@m {\n\t\thost a.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n"
	rs, _ = Parse(strings.NewReader(in), nil)
	if rs[0].Verified {
		t.Fatalf("%+v", rs)
	}
}

func TestParseMatcherMustAgreeWithComment(t *testing.T) {
	cases := []struct {
		name, in string
		ok       bool
	}{
		{"host mismatch", route("m", "other.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1"), false},
		{"host case", route("m", "A.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1"), true},
		{"path present", route("m", "a.example.com", "/ws", "a: a.example.com/ws -> a:1", "reverse_proxy a:1"), true},
		{"path missing", route("m", "a.example.com", "", "a: a.example.com/ws -> a:1", "reverse_proxy a:1"), false},
		{"path other", route("m", "a.example.com", "/x", "a: a.example.com/ws -> a:1", "reverse_proxy a:1"), false},
		{"no matcher", "\t# a: a.example.com -> a:1\n\thandle @m {\n\t\treverse_proxy a:1\n\t}\n", false},
	}
	for _, c := range cases {
		rs, _ := Parse(strings.NewReader(c.in), nil)
		if len(rs) != 1 || rs[0].Verified != c.ok {
			t.Errorf("%s: %+v", c.name, rs)
		}
	}
}

func TestParseUnclosedHandleSwallowsAreCounted(t *testing.T) {
	in := "\t# a: a.example.com -> a:1\n\t@m {\n\t\thost a.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n" +
		"\t# b: b.example.com -> b:1\n\t# c: c.example.com -> c:1 [lan-only]\n"
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 1 || rs[0].Verified || st.Skipped != 2 || !st.Truncated {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseZoneHeaderClosesOpenHandle(t *testing.T) {
	in := "\t# a: a.example.com -> a:1\n\t@m {\n\t\thost a.example.com\n\t}\n\thandle @m {\n\t\treverse_proxy a:1\n" +
		"# ---- z.example.com (default)\n" +
		route("n", "b.example.com", "", "b: b.example.com -> b:1", "reverse_proxy b:1")
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 2 || rs[0].Verified || !rs[1].Verified || st.Truncated {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseUnclosedHeredocIsTruncated(t *testing.T) {
	in := route("m", "a.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1") +
		"(x) {\n\trespond <<EOT\n\t# b: b.example.com -> b:1\n\t# c: c.example.com -> c:1 [bad]\n\tplain\n"
	rs, st := Parse(strings.NewReader(in), nil)
	if len(rs) != 1 || !st.Truncated || st.Skipped != 2 {
		t.Fatalf("%+v %+v", rs, st)
	}
}

func TestParseMultipleUpstreamsAndHandleComment(t *testing.T) {
	in := route("m", "a.example.com", "", "a: a.example.com -> a:1", "reverse_proxy a:1 b:2")
	rs, _ := Parse(strings.NewReader(in), nil)
	if rs[0].Verified {
		t.Errorf("multi upstream verified: %+v", rs[0])
	}
	in = "\t# a: a.example.com -> a:1\n\t@m {\n\t\thost a.example.com\n\t}\n\thandle @m { # generated\n\t\treverse_proxy a:1\n\t}\n"
	rs, _ = Parse(strings.NewReader(in), nil)
	if !rs[0].Verified {
		t.Errorf("trailing comment on handle: %+v", rs[0])
	}
}
