// Package loki is a read-only Loki HTTP API client.
package loki

import (
	"context"
	"fmt"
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
func Selector(project string, containers []string) string {
	s := "{compose_project=" + httpx.QuoteLabel(project)
	if len(containers) > 0 {
		names := make([]string, len(containers))
		for i, n := range containers {
			names[i] = regexp.QuoteMeta(n)
		}
		s += ",container=~" + httpx.QuoteLabel(strings.Join(names, "|"))
	}
	return s + "}"
}

type envelope[T any] struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Data      T      `json:"data"`
}

// get fetches path with params; see prom.get for the error policy.
func get[T any](ctx context.Context, c *Client, path string, params url.Values) (T, error) {
	var env envelope[T]
	if err := c.hc.GetJSON(ctx, c.base+path+"?"+params.Encode(), &env); err != nil {
		return env.Data, fmt.Errorf("loki: %w", err)
	}
	if env.Status != "success" {
		return env.Data, fmt.Errorf("loki: query failed: %s", safeToken(env.ErrorType))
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

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

// QueryRange runs a LogQL range query, newest entries first.
func (c *Client) QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) ([]Stream, error) {
	data, err := get[struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"result"`
	}](ctx, c, "/loki/api/v1/query_range", url.Values{
		"query": {logql}, "start": {nanos(start)}, "end": {nanos(end)},
		"limit": {strconv.Itoa(limit)}, "direction": {"backward"},
	})
	if err != nil {
		return nil, err
	}
	if data.ResultType != "streams" {
		return nil, fmt.Errorf("loki: unexpected result type")
	}
	out := make([]Stream, 0, len(data.Result))
	for _, r := range data.Result {
		s := Stream{Labels: r.Stream, Entries: make([]Entry, 0, len(r.Values))}
		for _, v := range r.Values {
			ns, err := strconv.ParseInt(v[0], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("loki: malformed entry timestamp")
			}
			s.Entries = append(s.Entries, Entry{Time: time.Unix(0, ns).UTC(), Line: v[1]})
		}
		out = append(out, s)
	}
	return out, nil
}

// LabelValues lists the values of label name within the window.
func (c *Client) LabelValues(ctx context.Context, name string, start, end time.Time) ([]string, error) {
	return get[[]string](ctx, c, "/loki/api/v1/label/"+url.PathEscape(name)+"/values",
		url.Values{"start": {nanos(start)}, "end": {nanos(end)}})
}
