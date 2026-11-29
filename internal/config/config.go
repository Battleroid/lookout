// Package config loads Lookout's LOOKOUT_* environment configuration.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config is the process configuration. Later milestones add fields.
type Config struct {
	Listen         string     // LOOKOUT_LISTEN
	InternalListen string     // LOOKOUT_INTERNAL_LISTEN
	DataDir        string     // LOOKOUT_DATA_DIR
	BaseURL        string     // LOOKOUT_BASE_URL, normalized origin without trailing slash
	LogLevel       slog.Level // LOOKOUT_LOG_LEVEL
}

// Origin returns the public origin (scheme://host[:port]).
func (c Config) Origin() string { return c.BaseURL }

// Load reads configuration through getenv and reports every problem at once.
func Load(getenv func(string) string) (Config, error) {
	c := Config{
		Listen:         withDefault(getenv("LOOKOUT_LISTEN"), ":8080"),
		InternalListen: withDefault(getenv("LOOKOUT_INTERNAL_LISTEN"), "127.0.0.1:8081"),
		DataDir:        withDefault(getenv("LOOKOUT_DATA_DIR"), "/data"),
	}
	var errs []error

	base, err := parseBaseURL(getenv("LOOKOUT_BASE_URL"))
	if err != nil {
		errs = append(errs, err)
	}
	c.BaseURL = base

	level, err := parseLogLevel(getenv("LOOKOUT_LOG_LEVEL"))
	if err != nil {
		errs = append(errs, err)
	}
	c.LogLevel = level

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}

func withDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(withDefault(raw, "info")) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("LOOKOUT_LOG_LEVEL must be one of debug, info, warn, error (got %q)", raw)
}

func parseBaseURL(raw string) (string, error) {
	const name = "LOOKOUT_BASE_URL"
	if raw == "" {
		return "", errors.New(name + " is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse errors echo the raw value, which may hold credentials.
		if _, rest, ok := strings.Cut(raw, "://"); ok && !validAuthority(rest) {
			return "", errBadHost
		}
		return "", fmt.Errorf("%s must be an absolute URL such as https://lookout.example.com", name)
	}
	if u.User != nil {
		return "", fmt.Errorf("%s must not contain credentials", name)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%s must be an absolute URL such as https://lookout.example.com", name)
	}
	if !validHostPort(u.Host) {
		return "", errBadHost
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%s must not have a path, query or fragment", name)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return "", fmt.Errorf("%s must use https unless the host is loopback", name)
		}
	default:
		return "", fmt.Errorf("%s must use https", name)
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

var errBadHost = errors.New("LOOKOUT_BASE_URL host is not a valid hostname")

// validAuthority checks the host[:port] part of the text after "://", for
// inputs url.Parse rejected outright.
func validAuthority(rest string) bool {
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	return validHostPort(rest)
}

// validHostPort accepts a DNS name, an IPv4 address or a bracketed IPv6
// address, with an optional numeric port of 1-65535.
func validHostPort(hp string) bool {
	host, port := hp, ""
	if strings.HasPrefix(hp, "[") {
		end := strings.Index(hp, "]")
		if end < 0 {
			return false
		}
		ip := net.ParseIP(hp[1:end])
		if ip == nil || !strings.Contains(hp[1:end], ":") || strings.Contains(hp[1:end], "%") {
			return false
		}
		rest := hp[end+1:]
		if rest != "" {
			if rest[0] != ':' {
				return false
			}
			return validPort(rest[1:])
		}
		return true
	}
	if i := strings.LastIndex(hp, ":"); i >= 0 {
		host, port = hp[:i], hp[i+1:]
		if !validPort(port) {
			return false
		}
	}
	return validDNSName(host)
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return false
	}
	for _, r := range p { // reject signs and spaces Atoi would accept
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func validDNSName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
			if !alnum && c != '-' {
				return false
			}
		}
	}
	return true
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
