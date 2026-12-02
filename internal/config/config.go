// Package config loads Lookout's LOOKOUT_* environment configuration.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	netmail "net/mail"
	"net/netip"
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

	SecretKey      []byte         // LOOKOUT_SECRET_KEY / _FILE, required, at least 32 bytes
	TrustedProxies []netip.Prefix // LOOKOUT_TRUSTED_PROXIES, CIDRs or IPs
	RequireMFA     string         // LOOKOUT_REQUIRE_MFA: off, admins or all (default all)
	OIDC           OIDC           // LOOKOUT_OIDC_*
	SMTP           SMTP           // LOOKOUT_SMTP_*
	Sources        Sources        // LOOKOUT_DOCKER_HOST, LOOKOUT_*_URL and friends
	// MetricsToken, when set, is the bearer token /metrics requires on the
	// internal listener: LOOKOUT_METRICS_TOKEN / _FILE. Empty leaves it open.
	MetricsToken string
}

// OIDC configures single sign-on; it is enabled iff Issuer is set.
type OIDC struct {
	Issuer       string   // LOOKOUT_OIDC_ISSUER, https
	ClientID     string   // LOOKOUT_OIDC_CLIENT_ID
	ClientSecret string   // LOOKOUT_OIDC_CLIENT_SECRET / _FILE
	Name         string   // LOOKOUT_OIDC_NAME, button label (default Gitea)
	AllowedUsers []string // LOOKOUT_OIDC_ALLOWED_USERS, preferred_username values, case kept
	AdminSubs    []string // LOOKOUT_OIDC_ADMIN_SUBS
}

// SMTP configures outgoing mail; it is enabled iff Host is set.
type SMTP struct {
	Host     string // LOOKOUT_SMTP_HOST
	Port     int    // LOOKOUT_SMTP_PORT, default by TLS (465, 587, 25)
	TLS      string // LOOKOUT_SMTP_TLS: tls, starttls or none (default tls)
	Username string // LOOKOUT_SMTP_USERNAME
	Password string // LOOKOUT_SMTP_PASSWORD / _FILE
	From     string // LOOKOUT_SMTP_FROM
}

// Origin returns the public origin (scheme://host[:port]).
func (c Config) Origin() string { return c.BaseURL }

// Host returns the BASE_URL hostname, which is also the WebAuthn RP ID.
func (c Config) Host() string {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Secure reports whether BASE_URL is https.
func (c Config) Secure() bool { return strings.HasPrefix(c.BaseURL, "https://") }

// OIDCEnabled reports whether single sign-on is configured.
func (c Config) OIDCEnabled() bool { return c.OIDC.Issuer != "" }

// MailEnabled reports whether outgoing mail is configured.
func (c Config) MailEnabled() bool { return c.SMTP.Host != "" }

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

	l := &loader{getenv: getenv}
	c.SecretKey = l.secretKey()
	c.TrustedProxies = l.prefixes("TRUSTED_PROXIES")
	c.RequireMFA = strings.ToLower(l.str("REQUIRE_MFA", "all"))
	switch c.RequireMFA {
	case "off", "admins", "all":
	default:
		l.fail("LOOKOUT_REQUIRE_MFA must be one of off, admins, all")
	}
	c.OIDC = l.oidc()
	c.SMTP = l.smtp()
	c.Sources = l.sources()
	c.MetricsToken, _ = l.secret("METRICS_TOKEN")
	errs = append(errs, l.errs...)

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (l *loader) secretKey() []byte {
	k, ok := l.secret("SECRET_KEY")
	if !ok {
		return nil
	}
	if k == "" {
		l.fail("LOOKOUT_SECRET_KEY is required (set it or LOOKOUT_SECRET_KEY_FILE; at least 32 random bytes)")
		return nil
	}
	if len(k) < 32 {
		l.fail("LOOKOUT_SECRET_KEY must be at least 32 bytes")
		return nil
	}
	return []byte(k)
}

// oidc reads LOOKOUT_OIDC_*. With no issuer nothing else is read.
func (l *loader) oidc() OIDC {
	o := OIDC{Issuer: l.str("OIDC_ISSUER", "")}
	if o.Issuer == "" {
		return o
	}
	if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
		l.fail("LOOKOUT_OIDC_ISSUER must be an https URL")
	}
	if o.ClientID = l.str("OIDC_CLIENT_ID", ""); o.ClientID == "" {
		l.fail("LOOKOUT_OIDC_CLIENT_ID is required with LOOKOUT_OIDC_ISSUER")
	}
	var ok bool
	if o.ClientSecret, ok = l.secret("OIDC_CLIENT_SECRET"); ok && o.ClientSecret == "" {
		l.fail("LOOKOUT_OIDC_CLIENT_SECRET is required with LOOKOUT_OIDC_ISSUER")
	}
	o.Name = l.str("OIDC_NAME", "Gitea")
	o.AllowedUsers = l.list("OIDC_ALLOWED_USERS")
	o.AdminSubs = l.list("OIDC_ADMIN_SUBS")
	return o
}

// smtp reads LOOKOUT_SMTP_*. With no host nothing else is read, so a stray
// LOOKOUT_SMTP_PORT never stops a server that sends no mail.
func (l *loader) smtp() SMTP {
	s := SMTP{Host: l.str("SMTP_HOST", "")}
	if s.Host == "" {
		return s
	}
	s.TLS = strings.ToLower(l.str("SMTP_TLS", "tls"))
	def := 0
	switch s.TLS {
	case "tls":
		def = 465
	case "starttls":
		def = 587
	case "none":
		def = 25
	default:
		l.fail("LOOKOUT_SMTP_TLS must be tls, starttls or none")
	}
	s.Port = l.integer("SMTP_PORT", def)
	if s.Port < 1 || s.Port > 65535 {
		l.fail("LOOKOUT_SMTP_PORT must be between 1 and 65535")
	}
	s.Username = l.str("SMTP_USERNAME", "")
	s.Password, _ = l.secret("SMTP_PASSWORD")
	if s.Username == "" && s.Password != "" {
		l.fail("LOOKOUT_SMTP_PASSWORD needs LOOKOUT_SMTP_USERNAME")
	}
	if s.TLS == "none" && (s.Username != "" || s.Password != "") && !isLoopback(s.Host) {
		l.fail("LOOKOUT_SMTP_TLS=none would send credentials in cleartext")
	}
	s.From = l.str("SMTP_FROM", "")
	if s.From == "" {
		l.fail("LOOKOUT_SMTP_FROM is required with LOOKOUT_SMTP_HOST, e.g. Lookout <lookout@example.com>")
	} else if a, err := netmail.ParseAddress(s.From); err != nil || a.Address == "" {
		l.fail("LOOKOUT_SMTP_FROM must be an address such as lookout@example.com or Lookout <lookout@example.com>")
	}
	return s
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
