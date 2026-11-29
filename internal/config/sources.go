package config

import (
	"net/url"
	"strings"
)

// Sources configures the read-only data sources. Every field is optional: an
// empty endpoint means the source is disabled.
type Sources struct {
	DockerHost       string   // LOOKOUT_DOCKER_HOST, unix:///path or tcp://host:port
	Prometheus       string   // LOOKOUT_PROMETHEUS_URL, http(s) base URL or ""
	Loki             string   // LOOKOUT_LOKI_URL
	Alertmanager     string   // LOOKOUT_ALERTMANAGER_URL
	Grafana          string   // LOOKOUT_GRAFANA_URL, used for links only
	ManifestDir      string   // LOOKOUT_MANIFEST_DIR
	Caddyfile        string   // LOOKOUT_CADDYFILE
	LANOnlySuffixes  []string // LOOKOUT_LAN_ONLY_SUFFIXES, lowercased, leading dot stripped
	ZFSMetricsPrefix string   // LOOKOUT_ZFS_METRICS_PREFIX, [a-z_:]* only
}

const defaultDockerHost = "unix:///var/run/docker.sock"

func (l *loader) sources() Sources {
	s := Sources{
		DockerHost:   l.dockerHost(),
		Prometheus:   l.sourceURL("PROMETHEUS_URL"),
		Loki:         l.sourceURL("LOKI_URL"),
		Alertmanager: l.sourceURL("ALERTMANAGER_URL"),
		Grafana:      l.sourceURL("GRAFANA_URL"),
		ManifestDir:  l.str("MANIFEST_DIR", ""),
		Caddyfile:    l.str("CADDYFILE", ""),
	}
	for _, f := range l.list("LAN_ONLY_SUFFIXES") {
		f = strings.TrimLeft(strings.ToLower(f), ".")
		if f != "" {
			s.LANOnlySuffixes = append(s.LANOnlySuffixes, f)
		}
	}
	s.ZFSMetricsPrefix = l.str("ZFS_METRICS_PREFIX", "")
	for _, r := range s.ZFSMetricsPrefix {
		if r != '_' && r != ':' && (r < 'a' || r > 'z') {
			l.fail("LOOKOUT_ZFS_METRICS_PREFIX may only contain a-z, _ and :")
			s.ZFSMetricsPrefix = ""
			break
		}
	}
	return s
}

// sourceURL reads an optional http(s) base URL, trimming trailing slashes.
// Messages never echo the value, which may carry credentials.
func (l *loader) sourceURL(name string) string {
	raw := l.raw(name)
	if raw == "" {
		return ""
	}
	full := "LOOKOUT_" + name
	u, err := url.Parse(raw)
	if err != nil {
		l.fail("%s must be an http or https URL such as http://prometheus.example.com:9090", full)
		return ""
	}
	switch {
	case u.User != nil:
		l.fail("%s must not contain credentials", full)
	case u.Scheme != "http" && u.Scheme != "https", u.Host == "":
		l.fail("%s must be an http or https URL such as http://prometheus.example.com:9090", full)
	case !validHostPort(u.Host):
		l.fail("%s host is not a valid hostname", full)
	case u.RawQuery != "" || u.Fragment != "":
		l.fail("%s must not have a query or fragment", full)
	default:
		return u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
	}
	return ""
}

// dockerHost accepts unix:///absolute/path or tcp://host:port.
func (l *loader) dockerHost() string {
	raw := l.raw("DOCKER_HOST")
	if raw == "" {
		return defaultDockerHost
	}
	const msg = "LOOKOUT_DOCKER_HOST must be unix:///path or tcp://host:port"
	if strings.ContainsAny(raw, "?#") {
		l.fail("%s", msg)
		return defaultDockerHost
	}
	switch {
	case strings.HasPrefix(raw, "unix:///") && len(raw) > len("unix:///"):
		return raw
	case strings.HasPrefix(raw, "tcp://"):
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.Port() == "" || !validHostPort(u.Host) || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			l.fail("%s", msg)
			return defaultDockerHost
		}
		return "tcp://" + u.Host
	}
	l.fail("%s", msg)
	return defaultDockerHost
}
