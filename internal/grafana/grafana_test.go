package grafana_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/grafana"
)

var (
	t0 = time.UnixMilli(1_700_000_000_000)
	t1 = t0.Add(time.Hour)
)

func mustNew(t *testing.T, base string) *grafana.Links {
	t.Helper()
	l, err := grafana.New(base)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestExploreURL(t *testing.T) {
	l := mustNew(t, "https://grafana.example.com")
	expr := `{container="a&b"} |= "x}\"y&z=1"`
	for _, tc := range []struct {
		name, ds string
		fn       func(string, time.Time, time.Time) string
	}{
		{"loki", "loki", l.ExploreLoki},
		{"prometheus", "prometheus", l.ExplorePrometheus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.fn(expr, t0, t1))
			if err != nil {
				t.Fatal(err)
			}
			if u.Host != "grafana.example.com" || u.Path != "/explore" {
				t.Fatalf("url = %v", u)
			}
			q := u.Query()
			if q.Get("schemaVersion") != "1" || q.Get("orgId") != "1" {
				t.Fatalf("query = %v", q)
			}
			var got struct {
				A struct {
					Datasource string `json:"datasource"`
					Queries    []struct {
						RefID      string `json:"refId"`
						Expr       string `json:"expr"`
						Datasource struct{ Type, UID string }
					} `json:"queries"`
					Range struct{ From, To string } `json:"range"`
				} `json:"a"`
			}
			if err := json.Unmarshal([]byte(q.Get("panes")), &got); err != nil {
				t.Fatal(err)
			}
			a := got.A
			if a.Datasource != tc.ds || len(a.Queries) != 1 || a.Queries[0].RefID != "A" ||
				a.Queries[0].Expr != expr || a.Queries[0].Datasource.Type != tc.ds || a.Queries[0].Datasource.UID != tc.ds {
				t.Fatalf("panes = %+v", a)
			}
			if a.Range.From != "1700000000000" || a.Range.To != "1700003600000" {
				t.Fatalf("range = %+v", a.Range)
			}
		})
	}
}

func TestDashboard(t *testing.T) {
	l := mustNew(t, "https://grafana.example.com/grafana/")
	if got := l.Dashboard("nope", nil, t0, t1); got != "" {
		t.Fatalf("unknown uid = %q", got)
	}
	got := l.Dashboard(grafana.DashCadvisor, url.Values{"var-container": {"a b&c=d"}}, t0, t1)
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/grafana/d/cadvisor" {
		t.Fatalf("path = %q", u.Path)
	}
	if u.Query().Get("var-container") != "a b&c=d" || u.Query().Get("from") != "1700000000000" || u.Query().Get("to") != "1700003600000" {
		t.Fatalf("query = %v", u.Query())
	}
	if strings.Contains(got, "a b&c=d") {
		t.Fatalf("var not encoded: %s", got)
	}
	for _, uid := range []string{grafana.DashNode, grafana.DashSmart, grafana.DashBlackbox} {
		if l.Dashboard(uid, nil, t0, t1) == "" {
			t.Fatalf("%s is empty", uid)
		}
	}
}

func TestNilLinks(t *testing.T) {
	l, err := grafana.New("")
	if err != nil || l != nil {
		t.Fatalf("New(\"\") = %v, %v", l, err)
	}
	if l.ExploreLoki("x", t0, t1) != "" || l.ExplorePrometheus("x", t0, t1) != "" || l.Dashboard(grafana.DashNode, nil, t0, t1) != "" {
		t.Fatal("nil Links returned a URL")
	}
}

func TestBaseURL(t *testing.T) {
	l := mustNew(t, "http://g.example.com:3000/grafana//")
	if got := l.ExploreLoki("x", t0, t1); !strings.HasPrefix(got, "http://g.example.com:3000/grafana/explore?") {
		t.Fatalf("got %s", got)
	}
	for _, bad := range []string{
		"ftp://g.example.com", "g.example.com", "javascript:alert(1)", "https://", "/grafana",
		"https://u:p@g.example.com", "https://u@g.example.com", "https://g.example.com?a=1",
		"https://g.example.com?", "https://g.example.com#x", "https://g.example.com/x#",
	} {
		if _, err := grafana.New(bad); err == nil {
			t.Errorf("New(%q) accepted", bad)
		}
	}
}

func TestBase(t *testing.T) {
	var nilLinks *grafana.Links
	if nilLinks.Base() != "" {
		t.Errorf("nil Base = %q", nilLinks.Base())
	}
	l, err := grafana.New("https://grafana.example.com/g/")
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Base(); got != "https://grafana.example.com/g" {
		t.Errorf("Base = %q", got)
	}
}
