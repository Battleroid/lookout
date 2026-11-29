package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// healthcheck probes the internal listener; it reads only
// LOOKOUT_INTERNAL_LISTEN so the Docker HEALTHCHECK needs no other config.
func healthcheck(getenv func(string) string) error {
	listen := getenv("LOOKOUT_INTERNAL_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8081"
	}
	u, err := healthURL(listen)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	// A redirect is never followed: any non-200, including a 3xx, is unhealthy.
	client := &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: unexpected status %s", resp.Status)
	}
	return nil
}

// healthURL turns a listen address into the loopback URL of /healthz.
// Wildcard and empty hosts probe 127.0.0.1; a specific host is kept.
func healthURL(internalListen string) (string, error) {
	host, port, err := net.SplitHostPort(internalListen)
	if err != nil {
		return "", fmt.Errorf("invalid internal listen address %q: %w", internalListen, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return "", fmt.Errorf("invalid internal listen port in %q", internalListen)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}
