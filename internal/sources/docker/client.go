// Package docker is Lookout's read-only boundary to the Docker Engine API.
//
// Every request goes through Client.do, which refuses anything but a GET to
// one of a fixed set of path templates before any network I/O happens.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	apiVersion = "v1.47"
	maxBody    = 8 << 20
	timeout    = 5 * time.Second
)

var (
	// ErrForbiddenPath is returned, before any I/O, for any request outside
	// the read-only allowlist.
	ErrForbiddenPath = errors.New("docker: request is not on the read-only allowlist")
	// ErrTooLarge means a response body exceeded the 8 MiB cap.
	ErrTooLarge = errors.New("docker: response body too large")
	// ErrStatus means the daemon answered with something other than 200.
	ErrStatus = errors.New("docker: unexpected response status")

	errDecode = errors.New("docker: response is not valid JSON")
	idRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// allowed maps a path template to its permitted query keys. "{id}" matches
// exactly one 64-hex segment.
var allowed = map[string][]string{
	"/version":              nil,
	"/info":                 nil,
	"/containers/json":      {"all"},
	"/containers/{id}/json": nil,
	"/networks":             nil,
	"/networks/{id}":        nil,
	"/images/json":          nil,
	"/events":               {"filters", "since"},
}

// Client talks to one Docker daemon over a unix socket or tcp.
type Client struct {
	hc   *http.Client
	base string // scheme://host used to build request URLs
}

// New returns a Client for host: unix:///abs/path or tcp://host:port.
func New(host string) (*Client, error) {
	u, err := url.Parse(host)
	if err != nil {
		return nil, errors.New("docker: invalid host")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // dialed directly; HTTP(S)_PROXY never carries Docker traffic
	c := &Client{}
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return nil, errors.New("docker: unix host needs an absolute socket path")
		}
		sock := u.Path
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
		c.base = "http://docker"
	case "tcp":
		if u.Host == "" {
			return nil, errors.New("docker: tcp host needs host:port")
		}
		c.base = "http://" + u.Host
	default:
		return nil, errors.New("docker: host must be unix:// or tcp://")
	}
	c.hc = &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// check reports whether method, path and query are on the allowlist.
func check(method, path string, q url.Values) error {
	if method != http.MethodGet {
		return ErrForbiddenPath
	}
	if strings.ContainsAny(path, "%?#\\") || strings.Contains(path, "..") || strings.Contains(path, "//") {
		return ErrForbiddenPath
	}
	for _, r := range path {
		if r < 0x21 || r > 0x7e {
			return ErrForbiddenPath
		}
	}
	rest, ok := strings.CutPrefix(path, "/"+apiVersion)
	if !ok {
		return ErrForbiddenPath
	}
	segs := strings.Split(rest, "/")
	var keys []string
	found := false
	for tmpl, k := range allowed {
		ts := strings.Split(tmpl, "/")
		if len(ts) != len(segs) {
			continue
		}
		match := true
		for i := range ts {
			if ts[i] == "{id}" {
				match = match && idRe.MatchString(segs[i])
			} else {
				match = match && ts[i] == segs[i]
			}
		}
		if match {
			keys, found = k, true
			break
		}
	}
	if !found {
		return ErrForbiddenPath
	}
	for k, vs := range q {
		permitted := false
		for _, a := range keys {
			permitted = permitted || a == k
		}
		if !permitted || len(vs) != 1 || len(vs[0]) > 1024 {
			return ErrForbiddenPath
		}
		if k == "all" && vs[0] != "0" && vs[0] != "1" && vs[0] != "true" && vs[0] != "false" {
			return ErrForbiddenPath
		}
	}
	return nil
}

// do is the single choke point for every request. It validates before any I/O,
// never sets Upgrade or Connection, and caps the body.
func (c *Client) do(ctx context.Context, method, path string, q url.Values) ([]byte, error) {
	if err := check(method, path, q); err != nil {
		return nil, err
	}
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return nil, errors.New("docker: invalid request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, errors.New("docker: request failed: " + err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode)
	}
	if resp.ContentLength > maxBody {
		return nil, ErrTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, errors.New("docker: reading response failed")
	}
	if int64(len(body)) > maxBody {
		return nil, ErrTooLarge
	}
	return body, nil
}

func (c *Client) get(ctx context.Context, path string, q url.Values, v any) error {
	body, err := c.do(ctx, http.MethodGet, "/"+apiVersion+path, q)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errDecode // json errors can quote bytes of the body
	}
	return nil
}

// Version returns the daemon version.
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v struct{ Version, ApiVersion, MinAPIVersion, Os, Arch string }
	if err := c.get(ctx, "/version", nil, &v); err != nil {
		return Version{}, err
	}
	return Version{Version: v.Version, APIVersion: v.ApiVersion, MinAPIVersion: v.MinAPIVersion, OS: v.Os, Arch: v.Arch}, nil
}

// Containers lists all containers, running or not.
func (c *Client) Containers(ctx context.Context) ([]ContainerSummary, error) {
	var raw []rawSummary
	if err := c.get(ctx, "/containers/json", url.Values{"all": {"1"}}, &raw); err != nil {
		return nil, err
	}
	out := make([]ContainerSummary, len(raw))
	for i, r := range raw {
		out[i] = redactSummary(r)
	}
	return out, nil
}

// Inspect returns one redacted container; id must be 64 hex characters.
func (c *Client) Inspect(ctx context.Context, id string) (Container, error) {
	var raw rawInspect
	if err := c.get(ctx, "/containers/"+id+"/json", nil, &raw); err != nil {
		return Container{}, err
	}
	return redactInspect(raw), nil
}

// Networks lists networks.
func (c *Client) Networks(ctx context.Context) ([]Network, error) {
	var raw []rawNetwork
	if err := c.get(ctx, "/networks", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Network, len(raw))
	for i, r := range raw {
		out[i] = redactNetwork(r)
	}
	return out, nil
}

// Network returns one network; id must be 64 hex characters.
func (c *Client) Network(ctx context.Context, id string) (Network, error) {
	var raw rawNetwork
	if err := c.get(ctx, "/networks/"+id, nil, &raw); err != nil {
		return Network{}, err
	}
	return redactNetwork(raw), nil
}

// Images lists images.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	var raw []rawImage
	if err := c.get(ctx, "/images/json", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Image, len(raw))
	for i, r := range raw {
		out[i] = redactImage(r)
	}
	return out, nil
}
