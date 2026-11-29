package loki

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

func serve(t *testing.T, status int, body string, seen *http.Request) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = *r
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, httpx.New(time.Second, 1<<20))
}

// matcher is one parsed label matcher.
type matcher struct{ name, op, value string }

// refParse is a reference LogQL selector parser: `{` matcher (`,` matcher)* `}`
// where a value is a double-quoted string with backslash escapes. It fails on
// anything it cannot consume entirely, so injected text cannot hide.
func refParse(t *testing.T, sel string) []matcher {
	t.Helper()
	m := regexp.MustCompile(`^(\w+)(=~|=)("(?:[^"\\]|\\.)*")`)
	if !strings.HasPrefix(sel, "{") || !strings.HasSuffix(sel, "}") {
		t.Fatalf("not a selector: %s", sel)
	}
	rest := sel[1 : len(sel)-1]
	var out []matcher
	for {
		g := m.FindStringSubmatch(rest)
		if g == nil {
			t.Fatalf("unparseable at %q in %s", rest, sel)
		}
		v, err := strconv.Unquote(g[3])
		if err != nil {
			t.Fatalf("bad string %s: %v", g[3], err)
		}
		out = append(out, matcher{g[1], g[2], v})
		rest = rest[len(g[0]):]
		if rest == "" {
			return out
		}
		if !strings.HasPrefix(rest, ",") {
			t.Fatalf("junk after matcher: %q in %s", rest, sel)
		}
		rest = rest[1:]
	}
}

func TestSelectorInjection(t *testing.T) {
	proj := `a"}|~".*`
	sel, err := Selector(proj, []string{"x|y"})
	if err != nil {
		t.Fatal(err)
	}
	got := refParse(t, sel)
	if len(got) != 2 {
		t.Fatalf("want 2 matchers, got %+v", got)
	}
	if got[0] != (matcher{"compose_project", "=", proj}) {
		t.Fatalf("%+v", got[0])
	}
	// `x|y` is one literal name: the regex must match it only as a whole.
	if got[1].name != "container" || got[1].op != "=~" || got[1].value != `x\|y` {
		t.Fatalf("%+v", got[1])
	}
	re := regexp.MustCompile("^(?:" + got[1].value + ")$")
	if !re.MatchString("x|y") || re.MatchString("x") || re.MatchString("y") {
		t.Fatal("container alternation is not literal")
	}
}

func mustSel(t *testing.T, p string, c []string) string {
	t.Helper()
	s, err := Selector(p, c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSelectorShapes(t *testing.T) {
	if s := mustSel(t, "shop", nil); s != `{compose_project="shop"}` {
		t.Fatal(s)
	}
	if s := mustSel(t, "shop", []string{"", ""}); s != `{compose_project="shop"}` {
		t.Fatalf("empty names must be dropped: %s", s)
	}
	got := refParse(t, mustSel(t, "shop", []string{"shop-api", "", "shop.db", "a\nb"}))
	re := regexp.MustCompile("^(?:" + got[1].value + ")$")
	for _, n := range []string{"shop-api", "shop.db", "a\nb"} {
		if !re.MatchString(n) {
			t.Fatalf("should match %q", n)
		}
	}
	if re.MatchString("shopXdb") || re.MatchString("") {
		t.Fatal("dot must be literal and empty must not match")
	}
	// Hostile container names stay inside the value too.
	got = refParse(t, mustSel(t, "p", []string{`"}|{x="y`, `\`}))
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestSelectorEmptyProject(t *testing.T) {
	if s, err := Selector("", []string{"a"}); err == nil || s != "" {
		t.Fatalf("%q %v", s, err)
	}
}

func TestQueryRangeStreams(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"resultType":"streams","result":[
	  {"stream":{"compose_project":"shop","container":"shop-api"},"values":[["1700000000123456789","GET /health 200"],["1700000000000000000","boot"]]}],
	  "stats":{}},"warnings":["w1"]}`, &req)
	ss, err := c.QueryRange(context.Background(), `{compose_project="shop"} |= "a&b"`, time.Unix(1700000000, 0), time.Unix(1700003600, 0), 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss.Streams) != 1 || len(ss.Warnings) != 1 || ss.Streams[0].Labels["container"] != "shop-api" || len(ss.Streams[0].Entries) != 2 ||
		ss.Streams[0].Entries[0].Line != "GET /health 200" || ss.Streams[0].Entries[0].Time.UnixNano() != 1700000000123456789 {
		t.Fatalf("%+v", ss)
	}
	q := req.URL.Query()
	if q.Get("query") != `{compose_project="shop"} |= "a&b"` || q.Get("limit") != "50" ||
		q.Get("start") != "1700000000000000000" || req.URL.Path != "/loki/api/v1/query_range" {
		t.Fatalf("%v", req.URL)
	}
}

func TestLabelValues(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":["shop","wiki"]}`, &req)
	vs, err := c.LabelValues(context.Background(), "compose_project", time.Unix(1, 0), time.Unix(2, 0))
	if err != nil || len(vs) != 2 || vs[0] != "shop" {
		t.Fatalf("%v %v", vs, err)
	}
	if req.URL.Path != "/loki/api/v1/label/compose_project/values" || req.URL.Query().Get("end") != "2000000000" {
		t.Fatalf("%v", req.URL)
	}
}

func TestLabelValuesRejectsBadName(t *testing.T) {
	c := serve(t, 200, `{"status":"success","data":[]}`, nil)
	for _, n := range []string{"", "a/b", "a b", "1a", "a?x=1", "../x"} {
		if _, err := c.LabelValues(context.Background(), n, time.Now(), time.Now()); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestStatusErrorHasNoErrorText(t *testing.T) {
	c := serve(t, 200, `{"status":"error","errorType":"bad_data","error":"parse error near \"hunter2\""}`, nil)
	_, err := c.QueryRange(context.Background(), "x", time.Now(), time.Now(), 1)
	if err == nil || strings.Contains(err.Error(), "hunter2") ||
		!strings.Contains(err.Error(), "loki") || !strings.Contains(err.Error(), "bad_data") {
		t.Fatalf("%v", err)
	}
	c = serve(t, 400, `parse error near "hunter2"`, nil)
	_, err = c.LabelValues(context.Background(), "x", time.Now(), time.Now())
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "loki") {
		t.Fatalf("%v", err)
	}
}

func TestQueryRangeWrongResultType(t *testing.T) {
	c := serve(t, 200, `{"status":"success","data":{"resultType":"matrix","result":[]}}`, nil)
	_, err := c.QueryRange(context.Background(), "rate({a=\"b\"}[1m])", time.Now(), time.Now(), 10)
	if err == nil || err.Error() != "loki: unexpected result type" {
		t.Fatalf("%v", err)
	}
}

func TestQueryMatrix(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","warnings":["w1"],"data":{"resultType":"matrix","result":[
	  {"metric":{},"values":[[1700000000,"2"],[1700000060.5,"NaN"]]}]}}`, &req)
	m, err := c.QueryMatrix(context.Background(), `sum(count_over_time({a="b"}[1m]))`, time.Unix(1700000000, 0), time.Unix(1700000060, 0), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Series) != 1 || len(m.Warnings) != 1 || len(m.Series[0].Points) != 2 ||
		m.Series[0].Points[0].V != 2 || m.Series[0].Points[0].T.Unix() != 1700000000 ||
		m.Series[0].Points[1].T.UnixMilli() != 1700000060500 || m.Series[0].Points[1].V == m.Series[0].Points[1].V {
		t.Fatalf("%+v", m)
	}
	if q := req.URL.Query(); q.Get("step") != "60" || q.Get("direction") != "" || req.URL.Path != "/loki/api/v1/query_range" {
		t.Fatalf("%v", req.URL)
	}
}

func TestQueryMatrixRejectsStreams(t *testing.T) {
	c := serve(t, 200, `{"status":"success","data":{"resultType":"streams","result":[]}}`, nil)
	if _, err := c.QueryMatrix(context.Background(), "x", time.Now(), time.Now(), time.Minute); err == nil || err.Error() != "loki: unexpected result type" {
		t.Fatalf("%v", err)
	}
	c = serve(t, 200, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[["x","1"]]}]}}`, nil)
	if _, err := c.QueryMatrix(context.Background(), "x", time.Now(), time.Now(), time.Minute); err == nil {
		t.Fatal("malformed sample accepted")
	}
}

func TestQueryRangeForwardDirection(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"resultType":"streams","result":[]}}`, &req)
	if _, err := c.QueryRangeForward(context.Background(), "{a=\"b\"}", time.Unix(1, 0), time.Unix(2, 0), 5); err != nil {
		t.Fatal(err)
	}
	if req.URL.Query().Get("direction") != "forward" {
		t.Fatalf("%v", req.URL)
	}
}

func TestErrorSelector(t *testing.T) {
	s, err := ErrorSelector(`a"b\`)
	if err != nil {
		t.Fatal(err)
	}
	ms := refParse(t, s)
	if len(ms) != 2 || ms[0].value != `a"b\` || ms[1] != (matcher{"level", "=", "error"}) {
		t.Fatalf("%s %+v", s, ms)
	}
	if _, err := ErrorSelector(""); err == nil {
		t.Fatal("empty project accepted")
	}
}
