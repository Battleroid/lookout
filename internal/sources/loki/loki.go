// Package loki is a read-only Loki HTTP API client.
package loki

import (
	"context"
	"errors"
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

var labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func nanos(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

// QueryRange runs a LogQL range query, newest entries first.
func (c *Client) QueryRange(ctx context.Context, logql string, start, end time.Time, limit int) ([]Stream, error) {
	data, _, err := httpx.GetEnvelope[struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"result"`
	}](ctx, c.hc, "loki", c.base+"/loki/api/v1/query_range?"+url.Values{
		"query": {logql}, "start": {nanos(start)}, "end": {nanos(end)},
		"limit": {strconv.Itoa(limit)}, "direction": {"backward"},
	}.Encode())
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
	if !labelNameRE.MatchString(name) {
		return nil, errors.New("loki: invalid label name")
	}
	v, _, err := httpx.GetEnvelope[[]string](ctx, c.hc, "loki",
		c.base+"/loki/api/v1/label/"+name+"/values?"+url.Values{"start": {nanos(start)}, "end": {nanos(end)}}.Encode())
	return v, err
}
