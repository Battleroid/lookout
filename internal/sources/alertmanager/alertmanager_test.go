package alertmanager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

func serve(t *testing.T, path, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL, httpx.New(time.Second, 2<<20))
}

func TestAlerts(t *testing.T) {
	c := serve(t, "/api/v2/alerts", `[{"annotations":{"summary":"shop-api is down","runbook":"https://example.com/rb"},
	  "endsAt":"2023-11-14T22:23:20.000Z","fingerprint":"3f2a9c1b7d4e8a60","receivers":[{"name":"ops"}],
	  "startsAt":"2023-11-14T22:13:20.000Z","status":{"inhibitedBy":[],"silencedBy":["s-1"],"state":"suppressed"},
	  "updatedAt":"2023-11-14T22:13:25.000Z","generatorURL":"http://prom.example.com/graph",
	  "labels":{"alertname":"InstanceDown","severity":"critical","job":"shop-api"}}]`)
	as, err := c.Alerts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 {
		t.Fatalf("%+v", as)
	}
	a := as[0]
	if a.Fingerprint != "3f2a9c1b7d4e8a60" || a.Name != "InstanceDown" || a.Severity != "critical" || a.State != "suppressed" ||
		a.Annotations["summary"] != "shop-api is down" || a.Labels["job"] != "shop-api" ||
		len(a.SilencedBy) != 1 || a.SilencedBy[0] != "s-1" || a.StartsAt.Unix() != 1700000000 {
		t.Fatalf("%+v", a)
	}
}

func TestSilences(t *testing.T) {
	c := serve(t, "/api/v2/silences", `[{"id":"s-1","status":{"state":"active"},
	  "matchers":[{"name":"alertname","value":"InstanceDown","isRegex":false,"isEqual":true},{"name":"job","value":"wiki.*","isRegex":true,"isEqual":true}],
	  "startsAt":"2023-11-14T22:00:00.000Z","endsAt":"2023-11-15T22:00:00.000Z","createdBy":"ops","comment":"maintenance","updatedAt":"2023-11-14T22:00:00.000Z"}]`)
	ss, err := c.Silences(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 1 || ss[0].ID != "s-1" || ss[0].State != "active" || len(ss[0].Matchers) != 2 ||
		!ss[0].Matchers[1].IsRegex || ss[0].EndsAt.Sub(ss[0].StartsAt) != 24*time.Hour || ss[0].Comment != "maintenance" {
		t.Fatalf("%+v", ss)
	}
}

func TestErrorNamesSourceNoBody(t *testing.T) {
	c := serve(t, "/nope", "")
	_, err := c.Alerts(context.Background())
	if err == nil || err.Error() == "" {
		t.Fatal("want error")
	}
	if got := err.Error(); !strings.HasPrefix(got, "alertmanager:") {
		t.Fatalf("%v", err)
	}
}

func TestAlertStates(t *testing.T) {
	c := serve(t, "/api/v2/alerts", `[
	 {"fingerprint":"a1","startsAt":"2023-11-14T22:13:20.000Z","labels":{"alertname":"HighLoad"},"annotations":{},"status":{"state":"active","silencedBy":[],"inhibitedBy":[]}},
	 {"fingerprint":"a2","startsAt":"2023-11-14T22:13:20.000Z","labels":{"alertname":"DiskFull","severity":"warning"},"annotations":{},"status":{"state":"suppressed","silencedBy":["s-1"],"inhibitedBy":[]}},
	 {"fingerprint":"a3","startsAt":"2023-11-14T22:13:20.000Z","labels":{"alertname":"SlowQuery"},"annotations":{},"status":{"state":"suppressed","silencedBy":[],"inhibitedBy":["a1"]}},
	 {"fingerprint":"a4","startsAt":"2023-11-14T22:13:20.000Z","labels":{"alertname":"New"},"annotations":{},"status":{"state":"unprocessed","silencedBy":[],"inhibitedBy":[]}}]`)
	as, err := c.Alerts(context.Background())
	if err != nil || len(as) != 4 {
		t.Fatalf("%v %v", as, err)
	}
	if as[0].State != "active" || as[0].Severity != "" || len(as[0].SilencedBy) != 0 ||
		as[1].State != "suppressed" || len(as[1].SilencedBy) != 1 || len(as[1].InhibitedBy) != 0 ||
		as[2].State != "suppressed" || len(as[2].SilencedBy) != 0 || len(as[2].InhibitedBy) != 1 || as[2].InhibitedBy[0] != "a1" ||
		as[3].State != "unprocessed" {
		t.Fatalf("%+v", as)
	}
}

func TestMatcherIsEqualDefaultsTrue(t *testing.T) {
	var ms []Matcher
	in := `[{"name":"a","value":"1"},{"name":"b","value":"2","isEqual":false},{"name":"c","value":"3","isRegex":true,"isEqual":true}]`
	if err := json.Unmarshal([]byte(in), &ms); err != nil {
		t.Fatal(err)
	}
	if !ms[0].IsEqual || ms[1].IsEqual || !ms[2].IsEqual || !ms[2].IsRegex {
		t.Errorf("matchers = %+v", ms)
	}
}
