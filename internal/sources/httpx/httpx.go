// Package httpx is the hardened JSON-over-HTTP client shared by the sources.
package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

var (
	// ErrTooLarge means the response body exceeded the client's cap.
	ErrTooLarge = errors.New("httpx: response body too large")
	// ErrStatus means the response was not a 200 (redirects included).
	ErrStatus = errors.New("httpx: unexpected response status")

	errDecode = errors.New("httpx: response is not valid JSON")
)

// Client issues GET requests with a timeout, no redirects and a body cap.
// Its errors never contain the URL or any response text.
type Client struct {
	hc      *http.Client
	maxBody int64
}

// New returns a Client with the given per-request timeout and body cap.
func New(timeout time.Duration, maxBody int64) *Client {
	// A dedicated transport: sources are dialed directly, so HTTP(S)_PROXY
	// in the environment never carries source traffic.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &Client{
		maxBody: maxBody,
		hc: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// GetJSON GETs url and decodes the JSON body into v.
func (c *Client) GetJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errors.New("httpx: invalid request URL")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return transportErr(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %d", ErrStatus, resp.StatusCode)
	}
	if resp.ContentLength > c.maxBody {
		return ErrTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return transportErr(ctx, err)
	}
	if int64(len(body)) > c.maxBody {
		return ErrTooLarge
	}
	if err := json.Unmarshal(body, v); err != nil {
		return errDecode // json errors can quote bytes of the body
	}
	return nil
}

// transportErr drops the *url.Error wrapper, whose text includes the URL.
func transportErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return errors.New("httpx: request failed: " + err.Error())
}
