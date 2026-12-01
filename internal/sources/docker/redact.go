package docker

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	labelProject   = "com.docker.compose.project"
	labelService   = "com.docker.compose.service"
	labelDependsOn = "com.docker.compose.depends_on"
)

// Only these label namespaces keep their values.
var keptLabelPrefixes = []string{"com.docker.compose.", "org.opencontainers.image."}

// KeptLabelPrefixes returns the label key prefixes whose values survive
// CleanLabelValue.
func KeptLabelPrefixes() []string { return append([]string(nil), keptLabelPrefixes...) }

// CleanLabelValue is the one label rule: a value under a kept prefix survives
// with any URL userinfo stripped; every other value is Hidden. Anything that
// exposes Docker label values (this client, or labels copied into metrics
// and alerts) must go through it.
func CleanLabelValue(key, value string) string {
	for _, p := range keptLabelPrefixes {
		if strings.HasPrefix(key, p) {
			return userinfoRe.ReplaceAllString(value, "$1")
		}
	}
	return Hidden
}

// filterLabels keeps keys, and applies CleanLabelValue to every value.
func filterLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = CleanLabelValue(k, v)
	}
	return out
}

// Only the scheme://user:pass@ form carries URL userinfo. A bare "x:y@sha256:.."
// is a tag plus a digest and is left exactly as it is.
var userinfoRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s]*@`)

// cleanImage strips URL userinfo from an image reference.
func cleanImage(ref string) string {
	return userinfoRe.ReplaceAllString(ref, "$1")
}

func cleanImages(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = cleanImage(s)
	}
	return out
}

// parseDependsOn reads "svc:condition:restart,..." into service names.
func parseDependsOn(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		name, _, _ := strings.Cut(strings.TrimSpace(part), ":")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// rawInspect is the subset of /containers/{id}/json that is decoded at all.
type rawInspect struct {
	ID           string
	Name         string
	Image        string
	Created      time.Time
	RestartCount int
	State        struct {
		Status    string
		ExitCode  int
		OOMKilled bool
		StartedAt time.Time
		Health    *struct{ Status string }
	}
	Config struct {
		Image       string
		Env         []string
		Cmd         []string
		Entrypoint  []string
		Labels      map[string]string
		Healthcheck *struct{ Test []string }
	}
	HostConfig struct {
		Memory   int64
		NanoCpus int64
	}
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIp   string
			HostPort string
		}
		Networks map[string]struct {
			NetworkID string
			IPAddress string
			Aliases   []string
		}
	}
	Mounts []struct {
		Type        string
		Source      string
		Destination string
		RW          bool
	}
}

// redactInspect is the only place raw inspect data becomes a Container.
func redactInspect(raw rawInspect) Container {
	c := Container{
		ID:           raw.ID,
		Name:         strings.TrimPrefix(raw.Name, "/"),
		Image:        cleanImage(raw.Config.Image),
		ImageID:      raw.Image,
		State:        raw.State.Status,
		RestartCount: raw.RestartCount,
		ExitCode:     raw.State.ExitCode,
		OOMKilled:    raw.State.OOMKilled,
		StartedAt:    raw.State.StartedAt,
		CreatedAt:    raw.Created,
		Labels:       filterLabels(raw.Config.Labels),
		MemLimit:     raw.HostConfig.Memory,
		NanoCPUs:     raw.HostConfig.NanoCpus,
	}
	if raw.State.Health != nil {
		c.Health = raw.State.Health.Status
	}
	c.Project = raw.Config.Labels[labelProject]
	c.Service = raw.Config.Labels[labelService]
	c.DependsOn = parseDependsOn(raw.Config.Labels[labelDependsOn])
	for _, e := range raw.Config.Env {
		k, _, _ := strings.Cut(e, "=")
		c.EnvKeys = append(c.EnvKeys, k)
	}
	sort.Strings(c.EnvKeys)
	if len(raw.Config.Cmd) > 0 {
		c.Cmd = Hidden
	}
	if len(raw.Config.Entrypoint) > 0 {
		c.Entrypoint = Hidden
	}
	if raw.Config.Healthcheck != nil && len(raw.Config.Healthcheck.Test) > 0 {
		c.Healthcheck = Hidden
	}
	for spec, binds := range raw.NetworkSettings.Ports {
		portStr, typ, _ := strings.Cut(spec, "/")
		priv, _ := strconv.Atoi(portStr)
		if len(binds) == 0 {
			c.Ports = append(c.Ports, Port{Private: priv, Type: typ})
		}
		for _, b := range binds {
			pub, _ := strconv.Atoi(b.HostPort)
			c.Ports = append(c.Ports, Port{Private: priv, Public: pub, Type: typ, IP: b.HostIp})
		}
	}
	sort.Slice(c.Ports, func(i, j int) bool {
		a, b := c.Ports[i], c.Ports[j]
		if a.Private != b.Private {
			return a.Private < b.Private
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Public < b.Public
	})
	for name, n := range raw.NetworkSettings.Networks {
		c.Networks = append(c.Networks, NetAttach{Name: name, ID: n.NetworkID, IP: n.IPAddress, Aliases: n.Aliases})
	}
	sort.Slice(c.Networks, func(i, j int) bool { return c.Networks[i].Name < c.Networks[j].Name })
	for _, m := range raw.Mounts {
		c.Mounts = append(c.Mounts, Mount{Type: m.Type, Source: m.Source, Destination: m.Destination, RW: m.RW})
	}
	return c
}

type rawSummary struct {
	ID      string
	Names   []string
	Image   string
	ImageID string
	State   string
	Status  string
	Labels  map[string]string
}

func redactSummary(r rawSummary) ContainerSummary {
	names := make([]string, len(r.Names))
	for i, n := range r.Names {
		names[i] = strings.TrimPrefix(n, "/")
	}
	return ContainerSummary{
		ID: r.ID, Names: names, Image: cleanImage(r.Image), ImageID: r.ImageID,
		State: r.State, Status: r.Status,
		Project: r.Labels[labelProject], Service: r.Labels[labelService],
		Labels: filterLabels(r.Labels),
	}
}

type rawNetwork struct {
	ID       string
	Name     string
	Driver   string
	Scope    string
	Internal bool
	Labels   map[string]string
	IPAM     struct {
		Config []struct{ Subnet string }
	}
	Containers map[string]struct {
		Name        string
		IPv4Address string
	}
}

func redactNetwork(r rawNetwork) Network {
	n := Network{ID: r.ID, Name: r.Name, Driver: r.Driver, Scope: r.Scope, Internal: r.Internal, Labels: filterLabels(r.Labels)}
	for _, cfg := range r.IPAM.Config {
		if _, _, err := net.ParseCIDR(cfg.Subnet); err == nil {
			n.Subnets = append(n.Subnets, cfg.Subnet)
		}
	}
	for id, c := range r.Containers {
		ip, _, _ := strings.Cut(c.IPv4Address, "/")
		n.Containers = append(n.Containers, NetContainer{ID: id, Name: c.Name, IPv4: ip})
	}
	sort.Slice(n.Containers, func(i, j int) bool { return n.Containers[i].ID < n.Containers[j].ID })
	return n
}

type rawImage struct {
	ID       string
	RepoTags []string
	Created  int64
	Size     int64
	Labels   map[string]string
}

func redactImage(r rawImage) Image {
	return Image{ID: r.ID, RepoTags: cleanImages(r.RepoTags), Created: time.Unix(r.Created, 0).UTC(), Size: r.Size, Labels: filterLabels(r.Labels)}
}
