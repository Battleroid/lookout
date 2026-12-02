// Package inventory joins Docker, Prometheus, Alertmanager, stack manifests
// and Caddyfile routes into one in-memory model of the host's Compose stacks.
// It is rebuilt on start, on Docker events (debounced) and on a periodic full
// resync, and read through Snapshot, which returns a deep copy.
package inventory

import (
	"maps"
	"reflect"
	"regexp"
	"slices"
	"time"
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

// Source names, in the order Snapshot lists them. Prometheus targets and the
// ZFS dataset query are tracked apart: one can fail while the other works.
const (
	NameDocker       = "docker"
	NamePrometheus   = "prometheus"
	NameDatasets     = "prometheus_datasets"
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

// Route conflict kinds.
const (
	// ConflictManifest: a manifest route and the Caddyfile disagree (or the
	// Caddyfile has no route, or only an unverified one, for that key).
	ConflictManifest = "manifest_caddyfile"
	// ConflictDuplicate: a later Caddyfile route repeats an earlier one's key.
	ConflictDuplicate = "duplicate_caddyfile"
)

// Snapshot is one built inventory. Every field is a copy owned by the caller.
// Lists are never null in JSON.
type Snapshot struct {
	BuiltAt   time.Time   `json:"built_at"`
	Stacks    []Stack     `json:"stacks"`
	Unmanaged []Container `json:"unmanaged"`
	// HostTargets are host agents (host.docker.internal) and targets of
	// unmanaged containers: everything that belongs to the host overview.
	HostTargets []MetricTarget `json:"host_targets"`
	// HostAlerts are alerts no rule placed in a stack.
	HostAlerts []Alert `json:"host_alerts"`
	// unmanagedNetworks and unmanagedMounts back the _unmanaged pseudo-stack.
	unmanagedNetworks []NetworkRef
	unmanagedMounts   []MountRef
	Unmatched         Unmatched `json:"unmatched"`
	// ManifestProblems are the manifest files skipped as invalid.
	ManifestProblems []ManifestProblem `json:"manifest_problems"`
	// Caddyfile counts what the route source parsed.
	Caddyfile CaddyfileStats `json:"caddyfile"`
	Sources   []SourceStatus `json:"sources"`
}

// ManifestProblem is one skipped manifest file. Reason is the manifest
// package's fixed message, which names fields, never content; File has its
// non-printable bytes replaced.
type ManifestProblem struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// CaddyfileStats are the Caddyfile route counts. Truncated means the current
// file ends inside an unclosed block and the last good copy is being served.
type CaddyfileStats struct {
	Routes     int  `json:"routes"`
	Skipped    int  `json:"skipped"`
	Unverified int  `json:"unverified"`
	Truncated  bool `json:"truncated"`
}

// Unmatched lists what could not be joined or does not agree, for
// check-sources.
type Unmatched struct {
	Targets        []UnmatchedTarget `json:"targets"`
	Routes         []UnmatchedRoute  `json:"routes"`
	RouteConflicts []RouteConflict   `json:"route_conflicts"`
}

// UnmatchedTarget is a scrape target whose host named zero or several
// containers.
type UnmatchedTarget struct {
	Target     MetricTarget `json:"target"`
	Reason     string       `json:"reason"`
	Candidates []string     `json:"candidates"` // container names, when ambiguous
}

// UnmatchedRoute is a route whose upstream named zero or several containers,
// or which no rule placed in a stack. A route can be both in a stack and
// listed here, when its stack is declared but its upstream is unresolved.
type UnmatchedRoute struct {
	Route      Route    `json:"route"`
	Reason     string   `json:"reason"`
	Candidates []string `json:"candidates"`
}

// RouteConflict is one (FQDN, path) on which two route sources disagree.
// Fields names what differs: upstream, exposure, static, verified (the
// Caddyfile route is unverified) or missing (no Caddyfile route). Upstreams
// and Exposures hold the kept value first, then the other; no other values
// are reported.
type RouteConflict struct {
	FQDN      string   `json:"fqdn"`
	Path      string   `json:"path"`
	Kind      string   `json:"kind"`
	Fields    []string `json:"fields"`
	Upstreams []string `json:"upstreams"` // host:port
	Exposures []string `json:"exposures"`
}

// SourceStatus is one source's state. Error is a fixed reason, never raw
// error text. Detail is a fixed-format note on a working source, such as
// Docker's count of containers it could not inspect. Since is when the state
// last changed.
type SourceStatus struct {
	Name   string    `json:"name"`
	State  string    `json:"state"`
	Error  string    `json:"error,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Since  time.Time `json:"since"`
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

// UnmanagedStack is the pseudo-stack name for containers without a compose
// project. Compose project names cannot start with "_", so it never collides
// with a real stack, and it is not a ValidStackName.
const UnmanagedStack = "_unmanaged"

// stackNameRE bounds a requested stack name. Compose sets no length limit on
// project names; 255 is a sanity cap.
var stackNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,254}$`)

// ValidStackName reports whether name can be a compose project's stack name.
func ValidStackName(name string) bool { return stackNameRE.MatchString(name) }

// containerNameRE bounds a requested container name.
var containerNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)

// ValidContainerName reports whether name can be a container's detail page name.
func ValidContainerName(name string) bool { return containerNameRE.MatchString(name) }

// Stack returns a deep copy of the named stack. For UnmanagedStack it builds
// a synthetic stack from the unmanaged containers, and reports false when
// there are none.
func (s Snapshot) Stack(name string) (Stack, bool) {
	if name == UnmanagedStack {
		if len(s.Unmanaged) == 0 {
			return Stack{}, false
		}
		st := Stack{
			Name: UnmanagedStack, Source: SourceDocker,
			Containers: s.Unmanaged, Networks: s.unmanagedNetworks, Mounts: s.unmanagedMounts,
		}
		for _, c := range s.Unmanaged {
			if c.Service != "" && !slices.Contains(st.Services, c.Service) {
				st.Services = append(st.Services, c.Service)
			}
		}
		st.Health = health(&st)
		st = st.clone()
		fillNil(reflect.ValueOf(&st).Elem())
		return st, true
	}
	for _, st := range s.Stacks {
		if st.Name == name {
			return st.clone(), true
		}
	}
	return Stack{}, false
}

// Container is a redacted container: env key names only, kept labels only,
// no command lines.
type Container struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Project      string `json:"project,omitempty"`
	Service      string `json:"service,omitempty"`
	Image        string `json:"image"`
	ImageID      string `json:"image_id"`
	State        string `json:"state"`
	Health       string `json:"health,omitempty"`
	RestartCount int    `json:"restart_count"`
	ExitCode     int    `json:"exit_code"`
	OOMKilled    bool   `json:"oom_killed"`
	// LastOOMAt is the time of the newest oom event Lookout saw for this
	// container; zero for none.
	LastOOMAt time.Time   `json:"last_oom_at,omitzero"`
	StartedAt time.Time   `json:"started_at"`
	CreatedAt time.Time   `json:"created_at"`
	DependsOn []string    `json:"depends_on"`
	EnvKeys   []string    `json:"env_keys"`
	Ports     []Port      `json:"ports"`
	Networks  []NetAttach `json:"networks"`
	Mounts    []Mount     `json:"mounts"`
	MemLimit  int64       `json:"mem_limit"`
	NanoCPUs  int64       `json:"nano_cpus"`
	// Labels are the compose and OCI labels the Docker client kept; no other
	// label is listed.
	Labels map[string]string `json:"labels"`
}

// Port is a container port and, when published, its host side.
type Port struct {
	Private int    `json:"private"`
	Public  int    `json:"public,omitempty"`
	Type    string `json:"type"`
	IP      string `json:"ip,omitempty"`
}

// NetAttach is one network a container is attached to.
type NetAttach struct {
	Name    string   `json:"name"`
	IP      string   `json:"ip,omitempty"`
	Aliases []string `json:"aliases"`
}

// Mount is one container mount.
type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

// NetworkRef is one network a stack's containers are attached to.
type NetworkRef struct {
	Name     string `json:"name"`
	Driver   string `json:"driver,omitempty"`
	Internal bool   `json:"internal"`
	// Shared is true when containers outside this stack are attached too.
	Shared     bool     `json:"shared"`
	Containers []string `json:"containers"` // this stack's containers on it
	Subnets    []string `json:"subnets"`
	// Members is every container on the network, across all stacks and the
	// unmanaged ones, sorted by stack then container.
	Members []NetMember `json:"members"`
}

// NetMember is one container on a network. Stack is "" when unmanaged.
type NetMember struct {
	Container string `json:"container"`
	Stack     string `json:"stack"`
	IP        string `json:"ip,omitempty"`
}

// MountRef is one container mount, or one manifest data mount, and the ZFS
// dataset behind it if known.
type MountRef struct {
	Container   string `json:"container,omitempty"` // "" for a data mount no container uses
	Type        string `json:"type,omitempty"`
	Source      string `json:"source"`
	Destination string `json:"destination,omitempty"`
	RW          bool   `json:"rw"`
	Volume      string `json:"volume,omitempty"`  // manifest volume name
	Dataset     string `json:"dataset,omitempty"` // ZFS dataset
	// Inferred is true when Dataset came from the appdata path convention
	// rather than a manifest volume.
	Inferred bool `json:"inferred,omitempty"`
	// DataMount, ReadOnly and Note come from a manifest data_mounts entry.
	// A data mount's dataset is never inferred.
	DataMount bool   `json:"data_mount,omitempty"`
	ReadOnly  bool   `json:"read_only,omitempty"`
	Note      string `json:"note,omitempty"`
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
	// Verified, for a Caddyfile route, is whether its comment and handle
	// block agree. For a manifest route it is whether an agreeing, verified
	// Caddyfile route backs it, or true when the Caddyfile source is off.
	Verified  bool   `json:"verified"`
	Source    string `json:"source"`              // manifest or caddyfile
	Container string `json:"container,omitempty"` // the one container the upstream names
}

// MetricTarget is one Prometheus scrape target.
type MetricTarget struct {
	Job       string `json:"job"`
	Instance  string `json:"instance"` // the scrape host:port only
	Health    string `json:"health"`
	LastError string `json:"last_error,omitempty"` // sanitized by the prom client
	Container string `json:"container,omitempty"`
	// Declared is true when a manifest metrics entry placed the target.
	Declared bool `json:"declared,omitempty"`

	// instance is the target's instance label, for alert matching only. It
	// can be a probed URL (blackbox) and is never serialized.
	instance string
}

// Alert is one Alertmanager alert. MatchedBy names the rule that placed it.
// Labels pass through the container-label filter. Annotations are
// operator-authored text from alert rules and are passed on as written.
type Alert struct {
	Fingerprint string            `json:"fingerprint"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity,omitempty"`
	State       string            `json:"state"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"starts_at"`
	SilencedBy  []string          `json:"silenced_by"`
	InhibitedBy []string          `json:"inhibited_by"`
	Stack       string            `json:"stack,omitempty"`
	MatchedBy   string            `json:"matched_by,omitempty"`
}

// Firing says the alert is active and neither silenced nor inhibited.
func (a Alert) Firing() bool {
	return a.State == "active" && len(a.SilencedBy) == 0 && len(a.InhibitedBy) == 0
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
	out.Unmatched.RouteConflicts = cloneEach(s.Unmatched.RouteConflicts, func(c RouteConflict) RouteConflict {
		c.Fields = slices.Clone(c.Fields)
		c.Upstreams = slices.Clone(c.Upstreams)
		c.Exposures = slices.Clone(c.Exposures)
		return c
	})
	out.unmanagedNetworks = cloneEach(s.unmanagedNetworks, NetworkRef.clone)
	out.unmanagedMounts = cloneEach(s.unmanagedMounts, MountRef.clone)
	out.ManifestProblems = slices.Clone(s.ManifestProblems)
	out.Sources = slices.Clone(s.Sources)
	return out
}

func (s Stack) clone() Stack {
	out := s
	out.Services = slices.Clone(s.Services)
	out.Containers = cloneEach(s.Containers, Container.clone)
	out.Networks = cloneEach(s.Networks, NetworkRef.clone)
	out.Mounts = cloneEach(s.Mounts, MountRef.clone)
	out.Routes = slices.Clone(s.Routes)
	out.Volumes = cloneEach(s.Volumes, func(v Volume) Volume {
		v.UsedBytes = clonePtr(v.UsedBytes)
		return v
	})
	out.Targets = slices.Clone(s.Targets)
	out.Alerts = cloneEach(s.Alerts, Alert.clone)
	return out
}

func (n NetworkRef) clone() NetworkRef {
	n.Containers = slices.Clone(n.Containers)
	n.Subnets = slices.Clone(n.Subnets)
	n.Members = slices.Clone(n.Members)
	return n
}

func (m MountRef) clone() MountRef {
	m.UsedBytes = clonePtr(m.UsedBytes)
	return m
}

func (c Container) clone() Container {
	out := c
	out.Labels = maps.Clone(c.Labels)
	out.DependsOn = slices.Clone(c.DependsOn)
	out.EnvKeys = slices.Clone(c.EnvKeys)
	out.Ports = slices.Clone(c.Ports)
	out.Networks = cloneEach(c.Networks, func(n NetAttach) NetAttach {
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

// cloneEach deep-copies in with f. A non-nil empty slice stays non-nil, so
// JSON keeps [].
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

// fillNil replaces every nil slice and map reachable from v (exported fields
// only) with an empty one, so the snapshot marshals [] and {} instead of
// null. Pointers are left alone: a nil pointer means "unknown".
func fillNil(v reflect.Value) {
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				fillNil(f)
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
		}
		for i := range v.Len() {
			fillNil(v.Index(i))
		}
	case reflect.Map:
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
	}
}
