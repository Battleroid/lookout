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
	got := refParse(t, Selector(proj, []string{"x|y"}))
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

func TestSelectorShapes(t *testing.T) {
	if s := Selector("shop", nil); s != `{compose_project="shop"}` {
		t.Fatal(s)
	}
	got := refParse(t, Selector("shop", []string{"shop-api", "shop.db", "a\nb"}))
	re := regexp.MustCompile("^(?:" + got[1].value + ")$")
	for _, n := range []string{"shop-api", "shop.db", "a\nb"} {
		if !re.MatchString(n) {
			t.Fatalf("should match %q", n)
		}
	}
	if re.MatchString("shopXdb") {
		t.Fatal("dot must be literal")
	}
	// Hostile container names stay inside the value too.
	got = refParse(t, Selector("p", []string{`"}|{x="y`, `\`}))
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestQueryRangeStreams(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"resultType":"streams","result":[
	  {"stream":{"compose_project":"shop","container":"shop-api"},"values":[["1700000000123456789","GET /health 200"],["1700000000000000000","boot"]]}],
	  "stats":{}}}`, &req)
	ss, err := c.QueryRange(context.Background(), `{compose_project="shop"} |= "a&b"`, time.Unix(1700000000, 0), time.Unix(1700003600, 0), 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 1 || ss[0].Labels["container"] != "shop-api" || len(ss[0].Entries) != 2 ||
		ss[0].Entries[0].Line != "GET /health 200" || ss[0].Entries[0].Time.UnixNano() != 1700000000123456789 {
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
	vs, err := c.LabelValues(context.Background(), "compose_project/../x", time.Unix(1, 0), time.Unix(2, 0))
	if err != nil || len(vs) != 2 || vs[0] != "shop" {
		t.Fatalf("%v %v", vs, err)
	}
	if req.URL.EscapedPath() != "/loki/api/v1/label/compose_project%2F..%2Fx/values" {
		t.Fatalf("path not escaped: %s", req.URL.EscapedPath())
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
