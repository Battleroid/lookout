// Package alertmanager is a read-only Alertmanager v2 API client.
package alertmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Battleroid/lookout/internal/sources/httpx"
)

// Client queries one Alertmanager.
type Client struct {
	base string
	hc   *httpx.Client
}

// New returns a Client for base (a validated URL with no trailing slash).
func New(base string, hc *httpx.Client) *Client { return &Client{base: base, hc: hc} }

// Alert is one alert. Labels and Annotations are operator-defined alert text
// and are returned as-is.
type Alert struct {
	Fingerprint string
	Name        string // labels["alertname"]
	Severity    string // labels["severity"]
	State       string // active, suppressed or unprocessed
	Labels      map[string]string
	Annotations map[string]string
	StartsAt    time.Time
	SilencedBy  []string
	InhibitedBy []string
}

// Matcher is one silence matcher.
type Matcher struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	IsRegex bool   `json:"isRegex"`
	IsEqual bool   `json:"isEqual"`
}

// UnmarshalJSON reads a matcher. Alertmanager before 0.22 omits isEqual, and
// the API treats a missing field as true, so it defaults to true.
func (m *Matcher) UnmarshalJSON(b []byte) error {
	var raw struct {
		Name    string `json:"name"`
		Value   string `json:"value"`
		IsRegex bool   `json:"isRegex"`
		IsEqual *bool  `json:"isEqual"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*m = Matcher{Name: raw.Name, Value: raw.Value, IsRegex: raw.IsRegex, IsEqual: raw.IsEqual == nil || *raw.IsEqual}
	return nil
}

// Silence is one silence.
type Silence struct {
	ID        string
	State     string
	Matchers  []Matcher
	StartsAt  time.Time
	EndsAt    time.Time
	CreatedBy string
	Comment   string
}

// Alerts lists current alerts.
func (c *Client) Alerts(ctx context.Context) ([]Alert, error) {
	var raw []struct {
		Fingerprint string            `json:"fingerprint"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
		StartsAt    time.Time         `json:"startsAt"`
		Status      struct {
			State       string   `json:"state"`
			SilencedBy  []string `json:"silencedBy"`
			InhibitedBy []string `json:"inhibitedBy"`
		} `json:"status"`
	}
	if err := c.hc.GetJSON(ctx, c.base+"/api/v2/alerts", &raw); err != nil {
		return nil, fmt.Errorf("alertmanager: %w", err)
	}
	out := make([]Alert, 0, len(raw))
	for _, a := range raw {
		out = append(out, Alert{
			Fingerprint: a.Fingerprint, Name: a.Labels["alertname"], Severity: a.Labels["severity"],
			State: a.Status.State, Labels: a.Labels, Annotations: a.Annotations,
			StartsAt: a.StartsAt, SilencedBy: a.Status.SilencedBy, InhibitedBy: a.Status.InhibitedBy,
		})
	}
	return out, nil
}

// Silences lists silences.
func (c *Client) Silences(ctx context.Context) ([]Silence, error) {
	var raw []struct {
		ID        string    `json:"id"`
		Matchers  []Matcher `json:"matchers"`
		StartsAt  time.Time `json:"startsAt"`
		EndsAt    time.Time `json:"endsAt"`
		CreatedBy string    `json:"createdBy"`
		Comment   string    `json:"comment"`
		Status    struct {
			State string `json:"state"`
		} `json:"status"`
	}
	if err := c.hc.GetJSON(ctx, c.base+"/api/v2/silences", &raw); err != nil {
		return nil, fmt.Errorf("alertmanager: %w", err)
	}
	out := make([]Silence, 0, len(raw))
	for _, s := range raw {
		out = append(out, Silence{
			ID: s.ID, State: s.Status.State, Matchers: s.Matchers,
			StartsAt: s.StartsAt, EndsAt: s.EndsAt, CreatedBy: s.CreatedBy, Comment: s.Comment,
		})
	}
	return out, nil
}
