package httpx

import (
	"context"
	"fmt"
	"regexp"
)

type envelope[T any] struct {
	Status    string   `json:"status"`
	ErrorType string   `json:"errorType"`
	Warnings  []string `json:"warnings"`
	Data      T        `json:"data"`
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,40}$`)

// SafeToken returns s if it is a short identifier ([A-Za-z0-9_], at most 40
// characters), else "unknown". Use it for server-supplied text that must be
// quoted in an error.
func SafeToken(s string) string {
	if !tokenRE.MatchString(s) {
		return "unknown"
	}
	return s
}

// GetEnvelope GETs url and decodes the Prometheus/Loki style envelope
// {"status","errorType","warnings","data"}, returning data and the server's
// warnings. A status other than "success" yields an error naming source and
// the errorType only: the error text can echo the query. Other errors are
// prefixed with source.
func GetEnvelope[T any](ctx context.Context, c *Client, source, url string) (T, []string, error) {
	var env envelope[T]
	if err := c.GetJSON(ctx, url, &env); err != nil {
		return env.Data, nil, fmt.Errorf("%s: %w", source, err)
	}
	if env.Status != "success" {
		return env.Data, nil, fmt.Errorf("%s: query failed: %s", source, SafeToken(env.ErrorType))
	}
	return env.Data, env.Warnings, nil
}
