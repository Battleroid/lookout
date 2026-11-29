// Package inventory joins Docker, Prometheus, Alertmanager, stack manifests
// and Caddyfile routes into one in-memory model of the host's Compose stacks.
// It is rebuilt on start, on Docker events (debounced) and on a periodic full
// resync, and read through Snapshot, which returns a deep copy.
package inventory

import (
	"maps"
	"slices"
	"time"

	"github.com/Battleroid/lookout/internal/sources/docker"
)

// Stack health values.
const (
	HealthOK       = "ok"
	HealthDegraded = "degraded"
	HealthDown     = "down"
	HealthEmpty    = "empty" // no containers
)

// Stack sources.
const (
	SourceDocker   = "docker"
	SourceManifest = "manifest"
	SourceBoth     = "both"
)

// Route sources.
const (
	RouteManifest  = "manifest"
	RouteCaddyfile = "caddyfile"
)

// Source states.
const (
	StateOK       = "ok"
	StateDown     = "down"
	StateDisabled = "disabled"
)

// Source names, in the order Snapshot lists them.
const (
	NameDocker       = "docker"
	NamePrometheus   = "prometheus"
	NameAlertmanager = "alertmanager"
	NameManifests    = "manifests"
	NameCaddyfile    = "caddyfile"
)

// Unmatched reasons.
const (
	ReasonNoContainer = "no container"   // the host names no container
	ReasonAmbiguous   = "ambiguous"      // the host names more than one container
	ReasonNoStack     = "no stack"       // nothing places the route in a known stack
	ReasonUnmanaged   = "unmanaged"      // the container has no compose project
	ReasonNoHost      = "no host"        // the address has no usable host
	reasonNotLoaded   = "not loaded yet" // before the first build
)

// Snapshot is one built inventory. Every field is a copy owned by the caller.
type Snapshot struct {
	BuiltAt   time.Time   `json:"built_at"`
	Stacks    []Stack     `json:"stacks"`
	Unmanaged []Container `json:"unmanaged"`
	// HostTargets are host agents (host.docker.internal) and targets of
	// unmanaged containers: everything that belongs to the host overview.
	HostTargets []MetricTarget `json:"host_targets"`
	// HostAlerts are alerts no rule placed in a stack.
	HostAlerts []Alert        `json:"host_alerts"`
	Unmatched  Unmatched      `json:"unmatched"`
	Sources    []SourceStatus `json:"sources"`
}

// Unmatched lists what could not be joined, for check-sources.
type Unmatched struct {
	Targets []UnmatchedTarget `json:"targets"`
	Routes  []UnmatchedRoute  `json:"routes"`
}

// UnmatchedTarget is a scrape target whose host named zero or several
// containers.
type UnmatchedTarget struct {
	Target     MetricTarget `json:"target"`
	Reason     string       `json:"reason"`
	Candidates []string     `json:"candidates,omitempty"` // container names, when ambiguous
}

// UnmatchedRoute is a route whose upstream named zero or several containers,
// or which no rule placed in a stack. A route can be both in a stack and
// listed here, when its stack is declared but its upstream is unresolved.
type UnmatchedRoute struct {
	Route      Route    `json:"route"`
	Reason     string   `json:"reason"`
	Candidates []string `json:"candidates,omitempty"`
}

// SourceStatus is one source's state. Error is a fixed reason, never raw
// error text. Since is when the state last changed.
type SourceStatus struct {
	Name  string    `json:"name"`
	State string    `json:"state"`
	Error string    `json:"error,omitempty"`
	Since time.Time `json:"since"`
}

// Stack is one Compose project, a manifest, or both.
type Stack struct {
	Name        string         `json:"name"`
	Source      string         `json:"source"`
	Description string         `json:"description,omitempty"`
	ReadmeURL   string         `json:"readme_url,omitempty"`
	Services    []string       `json:"services"`
	Containers  []Container    `json:"containers"`
	Networks    []NetworkRef   `json:"networks"`
	Mounts      []MountRef     `json:"mounts"`
	Routes      []Route        `json:"routes"`
	Volumes     []Volume       `json:"volumes"`
	Targets     []MetricTarget `json:"targets"`
	Alerts      []Alert        `json:"alerts"`
	Health      string         `json:"health"`
}

// Container is a redacted container: env key names only, no labels, no
// command lines.
type Container struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	Project      string             `json:"project,omitempty"`
	Service      string             `json:"service,omitempty"`
	Image        string             `json:"image"`
	ImageID      string             `json:"image_id"`
	State        string             `json:"state"`
	Health       string             `json:"health,omitempty"`
	RestartCount int                `json:"restart_count"`
	StartedAt    time.Time          `json:"started_at"`
	CreatedAt    time.Time          `json:"created_at"`
	DependsOn    []string           `json:"depends_on,omitempty"`
	EnvKeys      []string           `json:"env_keys,omitempty"`
	Ports        []docker.Port      `json:"ports,omitempty"`
	Networks     []docker.NetAttach `json:"networks,omitempty"`
	Mounts       []docker.Mount     `json:"mounts,omitempty"`
	MemLimit     int64              `json:"mem_limit"`
	NanoCPUs     int64              `json:"nano_cpus"`
}

// NetworkRef is one network a stack's containers are attached to.
type NetworkRef struct {
	Name     string `json:"name"`
	Driver   string `json:"driver,omitempty"`
	Internal bool   `json:"internal"`
	// Shared is true when containers outside this stack are attached too.
	Shared     bool     `json:"shared"`
	Containers []string `json:"containers"` // this stack's containers on it
}

// MountRef is one container mount and the ZFS dataset behind it, if known.
type MountRef struct {
	Container   string `json:"container"`
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
	Volume      string `json:"volume,omitempty"`  // manifest volume name
	Dataset     string `json:"dataset,omitempty"` // ZFS dataset
	// Inferred is true when Dataset came from the appdata path convention
	// rather than a manifest volume.
	Inferred  bool   `json:"inferred,omitempty"`
	UsedBytes *int64 `json:"used_bytes,omitempty"`
}

// Volume is a manifest volume with its current usage, if known.
type Volume struct {
	Name       string `json:"name"`
	Class      string `json:"class,omitempty"`
	Dataset    string `json:"dataset,omitempty"`
	Path       string `json:"path,omitempty"`
	QuotaBytes int64  `json:"quota_bytes,omitempty"`
	Snapshot   bool   `json:"snapshot"`
	UsedBytes  *int64 `json:"used_bytes,omitempty"`
}

// Route is one routed hostname and path.
type Route struct {
	Stack     string `json:"stack"`
	FQDN      string `json:"fqdn"`
	Path      string `json:"path"` // "/" when the source gave none
	Upstream  string `json:"upstream,omitempty"`
	Static    bool   `json:"static"`
	StaticDir string `json:"static_dir,omitempty"`
	Exposure  string `json:"exposure"`
	// Verified is false for a Caddyfile route whose comment and handle block
	// disagree. Manifest routes are declared, so always verified.
	Verified  bool   `json:"verified"`
	Source    string `json:"source"`              // manifest or caddyfile
	Container string `json:"container,omitempty"` // the one container the upstream names
}

// MetricTarget is one Prometheus scrape target.
type MetricTarget struct {
	Job       string `json:"job"`
	Instance  string `json:"instance"` // host:port only
	Health    string `json:"health"`
	LastError string `json:"last_error,omitempty"` // sanitized by the prom client
	Container string `json:"container,omitempty"`
}

// Alert is one Alertmanager alert. MatchedBy names the rule that placed it.
type Alert struct {
	Fingerprint string            `json:"fingerprint"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity,omitempty"`
	State       string            `json:"state"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"starts_at"`
	SilencedBy  []string          `json:"silenced_by,omitempty"`
	InhibitedBy []string          `json:"inhibited_by,omitempty"`
	Stack       string            `json:"stack,omitempty"`
	MatchedBy   string            `json:"matched_by,omitempty"`
}

// Alert match rules, in the order they are tried.
const (
	MatchProject   = "compose_project"
	MatchContainer = "container"
	MatchJob       = "job"
	MatchInstance  = "instance"
)

// clone returns a deep copy of s.
func (s Snapshot) clone() Snapshot {
	out := s
	out.Stacks = cloneEach(s.Stacks, Stack.clone)
	out.Unmanaged = cloneEach(s.Unmanaged, Container.clone)
	out.HostTargets = slices.Clone(s.HostTargets)
	out.HostAlerts = cloneEach(s.HostAlerts, Alert.clone)
	out.Unmatched.Targets = cloneEach(s.Unmatched.Targets, func(t UnmatchedTarget) UnmatchedTarget {
		t.Candidates = slices.Clone(t.Candidates)
		return t
	})
	out.Unmatched.Routes = cloneEach(s.Unmatched.Routes, func(r UnmatchedRoute) UnmatchedRoute {
		r.Candidates = slices.Clone(r.Candidates)
		return r
	})
	out.Sources = slices.Clone(s.Sources)
	return out
}

func (s Stack) clone() Stack {
	out := s
	out.Services = slices.Clone(s.Services)
	out.Containers = cloneEach(s.Containers, Container.clone)
	out.Networks = cloneEach(s.Networks, func(n NetworkRef) NetworkRef {
		n.Containers = slices.Clone(n.Containers)
		return n
	})
	out.Mounts = cloneEach(s.Mounts, func(m MountRef) MountRef {
		m.UsedBytes = clonePtr(m.UsedBytes)
		return m
	})
	out.Routes = slices.Clone(s.Routes)
	out.Volumes = cloneEach(s.Volumes, func(v Volume) Volume {
		v.UsedBytes = clonePtr(v.UsedBytes)
		return v
	})
	out.Targets = slices.Clone(s.Targets)
	out.Alerts = cloneEach(s.Alerts, Alert.clone)
	return out
}

func (c Container) clone() Container {
	out := c
	out.DependsOn = slices.Clone(c.DependsOn)
	out.EnvKeys = slices.Clone(c.EnvKeys)
	out.Ports = slices.Clone(c.Ports)
	out.Networks = cloneEach(c.Networks, func(n docker.NetAttach) docker.NetAttach {
		n.Aliases = slices.Clone(n.Aliases)
		return n
	})
	out.Mounts = slices.Clone(c.Mounts)
	return out
}

func (a Alert) clone() Alert {
	out := a
	out.Labels = maps.Clone(a.Labels)
	out.Annotations = maps.Clone(a.Annotations)
	out.SilencedBy = slices.Clone(a.SilencedBy)
	out.InhibitedBy = slices.Clone(a.InhibitedBy)
	return out
}

func cloneEach[T any](in []T, f func(T) T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
