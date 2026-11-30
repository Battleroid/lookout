// Package loki is a read-only Loki HTTP API client.
package loki

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

// Client queries one Loki server.
type Client struct {
	base string
	hc   *httpx.Client
}

// New returns a Client for base (a validated URL with no trailing slash).
func New(base string, hc *httpx.Client) *Client { return &Client{base: base, hc: hc} }

// Entry is one log line.
type Entry struct {
	Time time.Time
	Line string
}

// Stream is one labelled log stream.
type Stream struct {
	Labels  map[string]string
	Entries []Entry
}

// Selector builds {compose_project="…"[,container=~"a|b"]}. Every value is
// quoted with httpx.QuoteLabel; container names are regexp-escaped first so
// they match literally.
// An empty project is an error (it would select every stream); empty
// container names are dropped.
func Selector(project string, containers []string) (string, error) {
	if project == "" {
		return "", errors.New("loki: empty project")
	}
	s := "{compose_project=" + httpx.QuoteLabel(project)
	var names []string
	for _, n := range containers {
		if n != "" {
			names = append(names, regexp.QuoteMeta(n))
		}
	}
	if len(names) > 0 {
		s += ",container=~" + httpx.QuoteLabel(strings.Join(names, "|"))
	}
	return s + "}", nil
}

// ErrorSelector builds {compose_project="…",level="error"}: the error-level
// streams of one project. level is a stream label on the real host.
func ErrorSelector(project string) (string, error) {
	if project == "" {
		return "", errors.New("loki: empty project")
	}
	return "{compose_project=" + httpx.QuoteLabel(project) + `,level="error"}`, nil
}

var labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

// QueryRangeResult is the result of a LogQL range query.
type QueryRangeResult struct {
	Streams []Stream
	// Warnings are server-generated, not secret, and may be shown.
	Warnings []string
}

// QueryRange runs a LogQL range query, newest entries first: the limit keeps
// the newest entries.
func (c *Client) QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) (QueryRangeResult, error) {
	return c.queryRange(ctx, logql, start, end, limit, "backward")
}

// QueryRangeForward is QueryRange with the limit keeping the oldest entries,
// so a poller that resumes from the last entry it saw loses none.
func (c *Client) QueryRangeForward(ctx context.Context, logql string, start, end time.Time, limit int) (QueryRangeResult, error) {
	return c.queryRange(ctx, logql, start, end, limit, "forward")
}

func (c *Client) queryRange(ctx context.Context, logql string, start, end time.Time, limit int, direction string) (QueryRangeResult, error) {
	data, warn, err := httpx.GetEnvelope[struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	}](ctx, c.hc, "loki", c.base+"/loki/api/v1/query_range?"+url.Values{
		"query": {logql}, "start": {nanos(start)}, "end": {nanos(end)},
		"limit": {strconv.Itoa(limit)}, "direction": {direction},
	}.Encode())
	if err != nil {
		return QueryRangeResult{}, err
	}
	if data.ResultType != "streams" {
		return QueryRangeResult{}, errors.New("loki: unexpected result type")
	}
	var res []struct {
		Stream map[string]string `json:"stream"`
		Values [][2]string       `json:"values"`
	}
	if err := json.Unmarshal(data.Result, &res); err != nil {
		return QueryRangeResult{}, errors.New("loki: malformed result")
	}
	out := QueryRangeResult{Streams: make([]Stream, 0, len(res)), Warnings: warn}
	for _, r := range res {
		s := Stream{Labels: r.Stream, Entries: make([]Entry, 0, len(r.Values))}
		for _, v := range r.Values {
			ns, err := strconv.ParseInt(v[0], 10, 64)
			if err != nil {
				return QueryRangeResult{}, errors.New("loki: malformed entry timestamp")
			}
			s.Entries = append(s.Entries, Entry{Time: time.Unix(0, ns).UTC(), Line: v[1]})
		}
		out.Streams = append(out.Streams, s)
	}
	return out, nil
}

// LabelValues lists the values of label name within the window.
func (c *Client) LabelValues(ctx context.Context, name string, start, end time.Time) ([]string, error) {
	if !labelNameRE.MatchString(name) {
		return nil, errors.New("loki: invalid label name")
	}
	// Warnings are not surfaced for label values.
	v, _, err := httpx.GetEnvelope[[]string](ctx, c.hc, "loki",
		c.base+"/loki/api/v1/label/"+name+"/values?"+url.Values{"start": {nanos(start)}, "end": {nanos(end)}}.Encode())
	return v, err
}

// Point is one timestamped value of a metric series. V may be NaN or ±Inf.
type Point struct {
	T time.Time
	V float64
}

// MatrixSeries is one metric-query series.
type MatrixSeries struct {
	Labels map[string]string
	Points []Point
}

// Matrix is the result of a LogQL metric query.
type Matrix struct {
	Series []MatrixSeries
	// Warnings are server-generated, not secret, and may be shown.
	Warnings []string
}

// QueryMatrix runs a LogQL metric query over [start, end] at step. A
// non-matrix result is an error.
func (c *Client) QueryMatrix(ctx context.Context, logql string, start, end time.Time, step time.Duration) (Matrix, error) {
	data, warn, err := httpx.GetEnvelope[struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	}](ctx, c.hc, "loki", c.base+"/loki/api/v1/query_range?"+url.Values{
		"query": {logql}, "start": {nanos(start)}, "end": {nanos(end)},
		"step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)},
	}.Encode())
	if err != nil {
		return Matrix{}, err
	}
	if data.ResultType != "matrix" {
		return Matrix{}, errors.New("loki: unexpected result type")
	}
	var res []struct {
		Metric map[string]string `json:"metric"`
		Values [][2]any          `json:"values"` // [unix seconds float, "value"]
	}
	if err := json.Unmarshal(data.Result, &res); err != nil {
		return Matrix{}, errors.New("loki: malformed result")
	}
	out := Matrix{Series: make([]MatrixSeries, 0, len(res)), Warnings: warn}
	for _, r := range res {
		s := MatrixSeries{Labels: r.Metric, Points: make([]Point, 0, len(r.Values))}
		for _, v := range r.Values {
			ts, ok1 := v[0].(float64)
			str, ok2 := v[1].(string)
			if !ok1 || !ok2 {
				return Matrix{}, errors.New("loki: malformed sample")
			}
			f, err := strconv.ParseFloat(str, 64)
			if err != nil {
				return Matrix{}, errors.New("loki: malformed sample value")
			}
			s.Points = append(s.Points, Point{T: time.UnixMilli(int64(ts * 1000)).UTC(), V: f})
		}
		out.Series = append(out.Series, s)
	}
	return out, nil
}
