package prom

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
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

func TestQueryVector(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"resultType":"vector","result":[
	  {"metric":{"__name__":"up","job":"shop-api","instance":"shop-api:9100"},"value":[1700000000.5,"1"]},
	  {"metric":{"job":"wiki"},"value":[1700000000.5,"NaN"]},
	  {"metric":{"job":"a"},"value":[1700000000.5,"+Inf"]},
	  {"metric":{"job":"b"},"value":[1700000000.5,"-Inf"]},
	  {"metric":{"job":"nh"},"histogram":[1700000000.5,{"count":"1","sum":"1","buckets":[]}]}]},"warnings":["w1"]}`, &req)
	v, err := c.Query(context.Background(), `up{job="a&b"}`, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Samples) != 4 || len(v.Warnings) != 1 || !math.IsInf(v.Samples[2].Value, 1) || !math.IsInf(v.Samples[3].Value, -1) || v.Samples[0].Metric["job"] != "shop-api" || v.Samples[0].Value != 1 || v.Samples[0].Time.UnixMilli() != 1700000000500 {
		t.Fatalf("%+v", v)
	}
	if v.Samples[1].Value == v.Samples[1].Value { // NaN != NaN
		t.Fatalf("want NaN, got %v", v.Samples[1].Value)
	}
	if got := req.URL.Query().Get("query"); got != `up{job="a&b"}` {
		t.Fatalf("query param not round-tripped: %q", got)
	}
	if req.URL.Path != "/api/v1/query" || req.URL.Query().Get("time") != "1700000000.000" {
		t.Fatalf("%v", req.URL)
	}
}

func TestQueryRangeMatrix(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"resultType":"matrix","result":[
	  {"metric":{"job":"shop-api"},"values":[[1700000000,"1"],[1700000060,"2.5"]]},
	  {"metric":{"job":"nh"},"histograms":[[1700000000,{"count":"1"}]]}]},"warnings":["w2"]}`, &req)
	m, err := c.QueryRange(context.Background(), "up", time.Unix(1700000000, 0), time.Unix(1700000060, 0), 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Series) != 1 || len(m.Warnings) != 1 || len(m.Series[0].Points) != 2 || m.Series[0].Points[1].Value != 2.5 || m.Series[0].Points[1].Time.Unix() != 1700000060 {
		t.Fatalf("%+v", m)
	}
	if q := req.URL.Query(); q.Get("step") != "90" || q.Get("start") != "1700000000.000" {
		t.Fatalf("%v", req.URL)
	}
}

func TestTargets(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"activeTargets":[
	  {"discoveredLabels":{"__address__":"203.0.113.5:9100"},"labels":{"instance":"shop-api:9100","job":"node"},
	   "scrapePool":"node","scrapeUrl":"http://user:pw@203.0.113.5:9100/metrics?token=abc","lastError":"","health":"up"},
	  {"labels":{"instance":"x"},"scrapePool":"pool-only","scrapeUrl":"https://wiki.example.com/m","lastError":"Get \"http://u:pw@h.example.com:9/m?token=abc\": dial tcp 203.0.113.9:9: connection refused","health":"down"},
	  {"labels":{},"scrapePool":"bad","scrapeUrl":"http://[::bad","health":"unknown"}],"droppedTargets":[]}}`, &req)
	ts, err := c.Targets(context.Background())
	if req.URL.Query().Get("state") != "active" {
		t.Fatalf("%v", req.URL)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 3 {
		t.Fatalf("%+v", ts)
	}
	if ts[0].Job != "node" || ts[0].ScrapeURL != "203.0.113.5:9100" || ts[0].Health != "up" || ts[0].Labels["instance"] != "shop-api:9100" {
		t.Fatalf("%+v", ts[0])
	}
	if ts[1].Job != "pool-only" || ts[1].ScrapeURL != "wiki.example.com" || ts[1].LastError != `Get "h.example.com:9": dial tcp 203.0.113.9:9: connection refused` {
		t.Fatalf("%+v", ts[1])
	}
	if ts[2].ScrapeURL != "" {
		t.Fatalf("unparseable URL must yield empty: %+v", ts[2])
	}
	for _, x := range ts {
		if strings.ContainsAny(x.ScrapeURL, "@?/") || strings.Contains(x.ScrapeURL, "pw") || strings.Contains(x.ScrapeURL, "abc") {
			t.Fatalf("leaked: %q", x.ScrapeURL)
		}
	}
}

func TestRulesDecode(t *testing.T) {
	var req http.Request
	c := serve(t, 200, `{"status":"success","data":{"groups":[
	  {"name":"shop","file":"/etc/rules.yml","rules":[
	    {"type":"alerting","name":"ShopApiDown","query":"up{compose_project=\"shop\"} == 0","labels":{"severity":"page"},"state":"firing","health":"ok","alerts":[]},
	    {"type":"recording","name":"shop:up:count","query":"count(up)","health":"ok"}]},
	  {"name":"host","rules":[
	    {"type":"alerting","name":"HostDiskFull","query":"node_filesystem_avail_bytes < 1","state":"inactive","health":"err"}]}]}}`, &req)
	rs, err := c.Rules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodGet || req.URL.Path != "/api/v1/rules" {
		t.Fatalf("%s %v", req.Method, req.URL)
	}
	if len(rs) != 3 {
		t.Fatalf("groups not flattened: %+v", rs)
	}
	a := rs[0]
	if a.Group != "shop" || a.Name != "ShopApiDown" || a.Type != "alerting" || a.State != "firing" || a.Health != "ok" ||
		!strings.Contains(a.Expr, `compose_project="shop"`) || a.Labels["severity"] != "page" {
		t.Fatalf("%+v", a)
	}
	if rs[1].Type != "recording" || rs[1].Name != "shop:up:count" || rs[1].Expr != "count(up)" || rs[1].State != "" {
		t.Fatalf("recording rule: %+v", rs[1])
	}
	if rs[2].Group != "host" || rs[2].Health != "err" {
		t.Fatalf("%+v", rs[2])
	}
	for _, body := range []string{`{"status":"error","error":"boom hunter2"}`, `{"status":"success","data":"x"}`, `not json`} {
		_, err := serve(t, 200, body, nil).Rules(context.Background())
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("bad envelope %q: %v", body, err)
		}
	}
}

func TestStatusErrorHasNoErrorText(t *testing.T) {
	body := `{"status":"error","errorType":"bad_data","error":"parse error: unexpected \"hunter2\" in query"}`
	for _, status := range []int{200, 400} {
		c := serve(t, status, body, nil)
		_, err := c.Query(context.Background(), "up", time.Now())
		if err == nil {
			t.Fatalf("status %d: want error", status)
		}
		if strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "prometheus") {
			t.Fatalf("status %d: %v", status, err)
		}
		if status == 200 && !strings.Contains(err.Error(), "bad_data") {
			t.Fatalf("want errorType: %v", err)
		}
	}
}

func TestBadErrorTypeIsSanitized(t *testing.T) {
	c := serve(t, 200, `{"status":"error","errorType":"x\" up{pw=hunter2}","error":"e"}`, nil)
	_, err := c.Query(context.Background(), "up", time.Now())
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("%v", err)
	}
}

func TestWrongResultType(t *testing.T) {
	c := serve(t, 200, `{"status":"success","data":{"resultType":"scalar","result":[1700000000,"2"]}}`, nil)
	_, err := c.Query(context.Background(), "1", time.Now())
	if err == nil || err.Error() != "prometheus: unexpected result type" {
		t.Fatalf("%v", err)
	}
	if _, err := c.QueryRange(context.Background(), "1", time.Now(), time.Now(), time.Minute); err == nil {
		t.Fatal("want error")
	}
}

func TestSanitizeError(t *testing.T) {
	for in, want := range map[string]string{
		`Get "http://host:9100/metrics?token=abc": EOF`:                     `Get "host:9100": EOF`,
		`scrape failed: http://u:pw@h:9/m?x=1: connection refused`:          `scrape failed: h:9: connection refused`,
		`proxy auth bob:s3cret@gateway failed`:                              `proxy auth gateway failed`,
		`see https://a.example.com/x?k=v and http://b.example.com:8/y?k=v.`: `see a.example.com and b.example.com:8.`,
		`Get "http://h:9/m?token=a"b rest": EOF`:                            `Get "h:9 rest": EOF`,
		`"https://u:pw@h:9/m?k=v"z"`:                                        `"h:9"`,
		`plain error`:                                                       `plain error`,
		`host:9090/metrics?token=x`:                                         `host:9090/metrics`,
		`u:pw@h:9/x?t=1`:                                                    `h:9/x`,
		`?token=a"b rest`:                                                   ` rest`,
		`dial [::1]:9100/m?k=v: refused`:                                    `dial [::1]:9100/m refused`,
	} {
		if got := sanitizeError(in); got != want {
			t.Errorf("sanitizeError(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{`host:9090/metrics?token=x`, `u:pw@h:9/x?t=1`, `?token=a"b rest`, `[::1]:9100/m?k=v`, `http://u:pw@h:9/x?t=1&token="a"b c`, `Get "http://h:9/m?token=a"b rest": EOF`, `"https://u:pw@h:9/m?k=v"z"`} {
		got := sanitizeError(in)
		for _, leak := range []string{"token", "pw", "t=1", "k=v", "b rest", "z"} {
			if strings.Contains(got, leak) {
				t.Errorf("sanitizeError(%q) = %q leaks %q", in, got, leak)
			}
		}
	}
	if got := sanitizeError(`[::1]:9100/m?k=v`); got != `[::1]:9100/m` {
		t.Errorf("ipv6: %q", got)
	}
	long := sanitizeError(strings.Repeat("é", 500))
	if len([]rune(long)) != 200 {
		t.Fatalf("len %d", len([]rune(long)))
	}
	for _, leak := range []string{"token=abc", "pw", "s3cret"} {
		if strings.Contains(sanitizeError(`http://u:pw@h:9/m?token=abc bob:s3cret@x`), leak) {
			t.Fatalf("leaked %s", leak)
		}
	}
}
