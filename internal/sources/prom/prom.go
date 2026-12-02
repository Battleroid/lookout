// Package prom is a read-only Prometheus HTTP API client.
package prom

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

const source = "prometheus"

// Client queries one Prometheus server.
type Client struct {
	base string
	hc   *httpx.Client
}

// New returns a Client for base (a validated URL with no trailing slash).
func New(base string, hc *httpx.Client) *Client { return &Client{base: base, hc: hc} }

// Sample is one instant-vector element. Value may be NaN, +Inf or -Inf;
// callers must sanitize non-finite values before encoding them as JSON.
type Sample struct {
	Metric map[string]string
	Time   time.Time
	Value  float64
}

// Vector is the result of an instant query. Native-histogram samples are
// skipped. Warnings are server-generated, not secret, and may be shown.
type Vector struct {
	Samples  []Sample
	Warnings []string
}

// Point is one timestamped value of a series (see Sample for non-finite values).
type Point struct {
	Time  time.Time
	Value float64
}

// Series is one range-query series.
type Series struct {
	Metric map[string]string
	Points []Point
}

// Matrix is the result of a range query. Native-histogram series are skipped.
// Warnings are server-generated, not secret, and may be shown.
type Matrix struct {
	Series   []Series
	Warnings []string
}

// Target is one active scrape target.
type Target struct {
	Job    string
	Health string
	// ScrapeURL is the target's host:port only; userinfo, scheme, path and
	// query (which may carry params) are dropped.
	ScrapeURL string
	Labels    map[string]string
	// LastError is the scrape error with every URL reduced to host:port,
	// userinfo removed and capped at 200 runes.
	LastError string
}

func unix(t time.Time) string {
	return strconv.FormatFloat(float64(t.UnixNano())/1e9, 'f', 3, 64)
}

type rawPoint [2]any // [unix seconds float, "value"]

func (p rawPoint) decode() (Point, error) {
	ts, ok1 := p[0].(float64)
	s, ok2 := p[1].(string)
	if !ok1 || !ok2 {
		return Point{}, fmt.Errorf("%s: malformed sample", source)
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return Point{}, fmt.Errorf("%s: malformed sample value", source)
	}
	return Point{Time: time.UnixMilli(int64(ts * 1000)).UTC(), Value: v}, nil
}

type queryData struct {
	ResultType string          `json:"resultType"`
	Result     json.RawMessage `json:"result"`
}

// decodeResult checks the result type and decodes the result into v.
func decodeResult(d queryData, want string, v any) error {
	if d.ResultType != want {
		return fmt.Errorf("%s: unexpected result type", source)
	}
	if err := json.Unmarshal(d.Result, v); err != nil {
		return fmt.Errorf("%s: malformed result", source)
	}
	return nil
}

// Query runs an instant query at the given time.
func (c *Client) Query(ctx context.Context, q string, at time.Time) (Vector, error) {
	d, warn, err := httpx.GetEnvelope[queryData](ctx, c.hc, source,
		c.base+"/api/v1/query?"+url.Values{"query": {q}, "time": {unix(at)}}.Encode())
	if err != nil {
		return Vector{}, err
	}
	var res []struct {
		Metric map[string]string `json:"metric"`
		Value  *rawPoint         `json:"value"` // nil for native histograms
	}
	if err := decodeResult(d, "vector", &res); err != nil {
		return Vector{}, err
	}
	out := Vector{Samples: make([]Sample, 0, len(res)), Warnings: warn}
	for _, r := range res {
		if r.Value == nil {
			continue
		}
		p, err := r.Value.decode()
		if err != nil {
			return Vector{}, err
		}
		out.Samples = append(out.Samples, Sample{Metric: r.Metric, Time: p.Time, Value: p.Value})
	}
	return out, nil
}

// QueryRange runs a range query.
func (c *Client) QueryRange(ctx context.Context, q string, start, end time.Time, step time.Duration) (Matrix, error) {
	d, warn, err := httpx.GetEnvelope[queryData](ctx, c.hc, source, c.base+"/api/v1/query_range?"+url.Values{
		"query": {q}, "start": {unix(start)}, "end": {unix(end)},
		"step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)},
	}.Encode())
	if err != nil {
		return Matrix{}, err
	}
	var res []struct {
		Metric map[string]string `json:"metric"`
		Values []rawPoint        `json:"values"` // empty for native histograms
	}
	if err := decodeResult(d, "matrix", &res); err != nil {
		return Matrix{}, err
	}
	out := Matrix{Series: make([]Series, 0, len(res)), Warnings: warn}
	for _, r := range res {
		if len(r.Values) == 0 {
			continue
		}
		s := Series{Metric: r.Metric, Points: make([]Point, 0, len(r.Values))}
		for _, rp := range r.Values {
			p, err := rp.decode()
			if err != nil {
				return Matrix{}, err
			}
			s.Points = append(s.Points, p)
		}
		out.Series = append(out.Series, s)
	}
	return out, nil
}

// Targets lists the active scrape targets.
func (c *Client) Targets(ctx context.Context) ([]Target, error) {
	// Warnings are not surfaced for targets.
	data, _, err := httpx.GetEnvelope[struct {
		ActiveTargets []struct {
			Labels     map[string]string `json:"labels"`
			ScrapePool string            `json:"scrapePool"`
			ScrapeURL  string            `json:"scrapeUrl"`
			LastError  string            `json:"lastError"`
			Health     string            `json:"health"`
		} `json:"activeTargets"`
	}](ctx, c.hc, source, c.base+"/api/v1/targets?"+url.Values{"state": {"active"}}.Encode())
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(data.ActiveTargets))
	for _, t := range data.ActiveTargets {
		job := t.Labels["job"]
		if job == "" {
			job = t.ScrapePool
		}
		out = append(out, Target{
			Job: job, Health: t.Health, ScrapeURL: hostPort(t.ScrapeURL),
			Labels: t.Labels, LastError: sanitizeError(t.LastError),
		})
	}
	return out, nil
}

// Rule is one alerting or recording rule. Labels are operator config from the
// rule file and are returned as they are.
type Rule struct {
	Group, Name, Type string // Type: "alerting" | "recording"
	Expr              string
	Labels            map[string]string
	State             string // alerting rules: "inactive" | "pending" | "firing"
	Health            string // "ok" | "err" | "unknown"
}

// Rules lists every rule group's rules, flattened, recording rules included.
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	// Warnings are not surfaced for rules.
	data, _, err := httpx.GetEnvelope[struct {
		Groups []struct {
			Name  string `json:"name"`
			Rules []struct {
				Type   string            `json:"type"`
				Name   string            `json:"name"`
				Query  string            `json:"query"`
				Labels map[string]string `json:"labels"`
				State  string            `json:"state"`
				Health string            `json:"health"`
			} `json:"rules"`
		} `json:"groups"`
	}](ctx, c.hc, source, c.base+"/api/v1/rules")
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, g := range data.Groups {
		for _, r := range g.Rules {
			out = append(out, Rule{
				Group: g.Name, Name: r.Name, Type: r.Type, Expr: r.Query,
				Labels: r.Labels, State: r.State, Health: r.Health,
			})
		}
	}
	return out, nil
}

// hostPort returns only the host[:port] of a scrape URL, or "" if unparseable.
func hostPort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

var (
	urlRE      = regexp.MustCompile(`("?)https?://\S+`)
	hostRE     = regexp.MustCompile(`^[A-Za-z0-9._~%:\[\]-]+$`)
	queryRE    = regexp.MustCompile(`\?\S*`)
	userinfoRE = regexp.MustCompile(`[^\s/@]+@`)
)

const maxErrorRunes = 200

// sanitizeError reduces every URL in a scrape error to host:port (scrape
// errors embed the full URL with its query and credentials), removes any
// remaining ?query and userinfo@ and caps the result.
func sanitizeError(s string) string {
	// The match runs to the next whitespace, so quotes inside a query value
	// cannot end it early; everything but host:port is dropped.
	s = urlRE.ReplaceAllStringFunc(s, func(m string) string {
		quoted := strings.HasPrefix(m, `"`)
		m = strings.TrimPrefix(m, `"`)
		trimmed := strings.TrimRight(m, ".,:;)]")
		tail := m[len(trimmed):]
		if quoted && strings.HasSuffix(trimmed, `"`) {
			trimmed = strings.TrimSuffix(trimmed, `"`)
			tail = `"` + tail
		}
		h := hostPort(trimmed)
		if !hostRE.MatchString(h) {
			h = "[url]"
		}
		if quoted {
			h = `"` + h
		}
		return h + tail
	})
	// Blanket rules for forms the URL rewrite misses (scheme-less targets,
	// quotes inside a query value): drop any ?query up to whitespace, then any
	// userinfo@ token.
	s = queryRE.ReplaceAllString(s, "")
	s = userinfoRE.ReplaceAllString(s, "")
	if r := []rune(s); len(r) > maxErrorRunes {
		s = string(r[:maxErrorRunes])
	}
	return s
}
