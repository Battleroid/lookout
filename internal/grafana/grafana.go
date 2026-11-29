// Package grafana builds links out to Grafana 13: Explore panes and
// dashboards. It is a pure URL builder; Lookout never calls Grafana.
package grafana

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Dashboard UIDs Lookout links to.
const (
	DashCadvisor = "cadvisor"
	DashNode     = "node-exporter-full"
	DashSmart    = "smartctl"
	DashBlackbox = "blackbox"
)

// Datasource UIDs, which are also their types.
const (
	dsLoki       = "loki"
	dsPrometheus = "prometheus"
)

var knownDashboards = map[string]bool{DashCadvisor: true, DashNode: true, DashSmart: true, DashBlackbox: true}

// Links builds Grafana URLs. A nil *Links is valid and returns "" from every
// method, so callers need no "is Grafana configured" check.
type Links struct{ base *url.URL }

// New parses the Grafana base URL. An empty base gives a nil *Links. Anything
// that is not an http or https URL with a host, or that carries userinfo, a
// query or a fragment, is an error. A path prefix such as /grafana is kept.
func New(base string) (*Links, error) {
	if base == "" {
		return nil, nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, errors.New("grafana: base URL does not parse")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("grafana: base URL must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("grafana: base URL needs a host")
	}
	if u.User != nil {
		return nil, errors.New("grafana: base URL must not carry credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(base, "?#") {
		return nil, errors.New("grafana: base URL must not carry a query or fragment")
	}
	c := *u
	c.Path = strings.TrimRight(u.Path, "/")
	c.RawPath = strings.TrimRight(u.RawPath, "/")
	return &Links{base: &c}, nil
}

// Base is the Grafana base URL, without a trailing slash, or "" when Grafana
// is not configured.
func (l *Links) Base() string {
	if l == nil {
		return ""
	}
	return l.base.String()
}

type pane struct {
	Datasource string      `json:"datasource"`
	Queries    []paneQuery `json:"queries"`
	Range      paneRange   `json:"range"`
}

type paneQuery struct {
	RefID      string `json:"refId"`
	Expr       string `json:"expr"`
	Datasource dsRef  `json:"datasource"`
}

type dsRef struct {
	Type string `json:"type"`
	UID  string `json:"uid"`
}

type paneRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ExploreLoki links to Explore with a LogQL query.
func (l *Links) ExploreLoki(expr string, from, to time.Time) string {
	return l.explore(dsLoki, expr, from, to)
}

// ExplorePrometheus links to Explore with a PromQL query.
func (l *Links) ExplorePrometheus(expr string, from, to time.Time) string {
	return l.explore(dsPrometheus, expr, from, to)
}

func (l *Links) explore(ds, expr string, from, to time.Time) string {
	if l == nil {
		return ""
	}
	panes, err := json.Marshal(map[string]pane{"a": {
		Datasource: ds,
		Queries:    []paneQuery{{RefID: "A", Expr: expr, Datasource: dsRef{Type: ds, UID: ds}}},
		Range:      paneRange{From: ms(from), To: ms(to)},
	}})
	if err != nil {
		return ""
	}
	q := url.Values{"schemaVersion": {"1"}, "orgId": {"1"}, "panes": {string(panes)}}
	return l.build("/explore", q)
}

// Dashboard links to a known dashboard, passing vars (keys like
// "var-container") and the time range. An unknown uid gives "".
func (l *Links) Dashboard(uid string, vars url.Values, from, to time.Time) string {
	if l == nil || !knownDashboards[uid] {
		return ""
	}
	q := url.Values{}
	for k, vs := range vars {
		q[k] = vs
	}
	q.Set("from", ms(from))
	q.Set("to", ms(to))
	return l.build("/d/"+url.PathEscape(uid), q)
}

func (l *Links) build(path string, q url.Values) string {
	u := *l.base
	u.Path += path
	u.RawPath = ""
	u.RawQuery = q.Encode()
	return u.String()
}

func ms(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }
