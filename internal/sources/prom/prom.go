// Package prom is a read-only Prometheus HTTP API client.
package prom

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

// Client queries one Prometheus server.
type Client struct {
	base string
	hc   *httpx.Client
}

// New returns a Client for base (a validated URL with no trailing slash).
func New(base string, hc *httpx.Client) *Client { return &Client{base: base, hc: hc} }

// Sample is one instant-vector element.
type Sample struct {
	Metric map[string]string
	Time   time.Time
	Value  float64
}

// Vector is the result of an instant query.
type Vector []Sample

// Point is one timestamped value of a series.
type Point struct {
	Time  time.Time
	Value float64
}

// Series is one range-query series.
type Series struct {
	Metric map[string]string
	Points []Point
}

// Matrix is the result of a range query.
type Matrix []Series

// Target is one active scrape target.
type Target struct {
	Job    string
	Health string
	// ScrapeURL is the target's host:port only; userinfo, scheme, path and
	// query (which may carry params) are dropped.
	ScrapeURL string
	Labels    map[string]string
	LastError string
}

type envelope[T any] struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Data      T      `json:"data"`
}

// get fetches path with params. A status "error" body yields an error naming
// the source and errorType only; the error text can echo the query.
func get[T any](ctx context.Context, c *Client, path string, params url.Values) (T, error) {
	var env envelope[T]
	if err := c.hc.GetJSON(ctx, c.base+path+"?"+params.Encode(), &env); err != nil {
		return env.Data, fmt.Errorf("prometheus: %w", err)
	}
	if env.Status != "success" {
		return env.Data, fmt.Errorf("prometheus: query failed: %s", safeToken(env.ErrorType))
	}
	return env.Data, nil
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,40}$`)

// safeToken returns s if it is a short identifier, else "unknown".
func safeToken(s string) string {
	if !tokenRE.MatchString(s) {
		return "unknown"
	}
	return s
}

func unix(t time.Time) string {
	return strconv.FormatFloat(float64(t.UnixNano())/1e9, 'f', 3, 64)
}

type rawPoint [2]any // [unix seconds float, "value"]

func (p rawPoint) decode() (Point, error) {
	ts, ok1 := p[0].(float64)
	s, ok2 := p[1].(string)
	if !ok1 || !ok2 {
		return Point{}, fmt.Errorf("prometheus: malformed sample")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return Point{}, fmt.Errorf("prometheus: malformed sample value")
	}
	return Point{Time: time.UnixMilli(int64(ts * 1000)).UTC(), Value: v}, nil
}

// Query runs an instant query at the given time.
func (c *Client) Query(ctx context.Context, q string, at time.Time) (Vector, error) {
	data, err := get[struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  rawPoint          `json:"value"`
		} `json:"result"`
	}](ctx, c, "/api/v1/query", url.Values{"query": {q}, "time": {unix(at)}})
	if err != nil {
		return nil, err
	}
	if data.ResultType != "vector" {
		return nil, fmt.Errorf("prometheus: unexpected result type")
	}
	out := make(Vector, 0, len(data.Result))
	for _, r := range data.Result {
		p, err := r.Value.decode()
		if err != nil {
			return nil, err
		}
		out = append(out, Sample{Metric: r.Metric, Time: p.Time, Value: p.Value})
	}
	return out, nil
}

// QueryRange runs a range query.
func (c *Client) QueryRange(ctx context.Context, q string, start, end time.Time, step time.Duration) (Matrix, error) {
	data, err := get[struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Values []rawPoint        `json:"values"`
		} `json:"result"`
	}](ctx, c, "/api/v1/query_range", url.Values{
		"query": {q}, "start": {unix(start)}, "end": {unix(end)},
		"step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)},
	})
	if err != nil {
		return nil, err
	}
	if data.ResultType != "matrix" {
		return nil, fmt.Errorf("prometheus: unexpected result type")
	}
	out := make(Matrix, 0, len(data.Result))
	for _, r := range data.Result {
		s := Series{Metric: r.Metric, Points: make([]Point, 0, len(r.Values))}
		for _, rp := range r.Values {
			p, err := rp.decode()
			if err != nil {
				return nil, err
			}
			s.Points = append(s.Points, p)
		}
		out = append(out, s)
	}
	return out, nil
}

// Targets lists the active scrape targets.
func (c *Client) Targets(ctx context.Context) ([]Target, error) {
	data, err := get[struct {
		ActiveTargets []struct {
			Labels     map[string]string `json:"labels"`
			ScrapePool string            `json:"scrapePool"`
			ScrapeURL  string            `json:"scrapeUrl"`
			LastError  string            `json:"lastError"`
			Health     string            `json:"health"`
		} `json:"activeTargets"`
	}](ctx, c, "/api/v1/targets", url.Values{"state": {"active"}})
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
			Labels: t.Labels, LastError: t.LastError,
		})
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
