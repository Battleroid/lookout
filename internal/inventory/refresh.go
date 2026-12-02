package inventory

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/caddyfile"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/manifest"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

// Default refresh timings.
const (
	DefaultDebounce = 2 * time.Second
	DefaultResync   = 60 * time.Second
	// Per-source fetch deadlines. Sources are fetched in parallel, each under
	// its own deadline, so a slow one never eats another's budget.
	DefaultDockerTimeout = 30 * time.Second
	DefaultPromTimeout   = 15 * time.Second
	DefaultAlertTimeout  = 15 * time.Second
)

// DockerSource is the part of the Docker client the inventory uses.
type DockerSource interface {
	Containers(ctx context.Context) ([]docker.ContainerSummary, error)
	Inspect(ctx context.Context, id string) (docker.Container, error)
	Networks(ctx context.Context) ([]docker.Network, error)
	Subscribe(ctx context.Context, since time.Time, onEvent func(docker.Event), onStatus func(connected bool))
}

// PromSource is the part of the Prometheus client the inventory uses.
type PromSource interface {
	Query(ctx context.Context, q string, at time.Time) (prom.Vector, error)
	Targets(ctx context.Context) ([]prom.Target, error)
}

// AlertSource is the part of the Alertmanager client the inventory uses.
type AlertSource interface {
	Alerts(ctx context.Context) ([]alertmanager.Alert, error)
}

// ManifestSource is a manifest poller. Snapshot's string is the fixed reason
// the source is failing, "" when it works.
type ManifestSource interface {
	Snapshot() (map[string]manifest.Manifest, []manifest.Problem, string)
}

// RouteSource is a Caddyfile poller. Snapshot's string is the fixed reason
// the source is failing, "" when it works.
type RouteSource interface {
	Snapshot() ([]caddyfile.Route, caddyfile.Stats, string)
}

// Deps configures an Inventory. A nil source (including a typed nil pointer)
// is disabled. The pollers behind Manifests and Caddy are run by the caller.
type Deps struct {
	Docker    DockerSource
	Prom      PromSource
	AM        AlertSource
	Manifests ManifestSource
	Caddy     RouteSource
	ZFSPrefix string           // metric-name prefix of the ZFS textfile series
	Clock     func() time.Time // nil: time.Now
	Log       *slog.Logger     // nil: slog.Default()
	Debounce  time.Duration    // 0: DefaultDebounce
	Resync    time.Duration    // 0: DefaultResync
	// Per-source fetch deadlines; 0 means the default. A source still
	// unanswered at its deadline is down with reason "timeout". The
	// Prometheus deadline applies to the targets call and the dataset query
	// separately.
	DockerTimeout time.Duration
	PromTimeout   time.Duration
	AlertTimeout  time.Duration
	// OnBuild, if set, gets each published build as a deep copy, as
	// Snapshot returns it. It runs on the refresh goroutine, so it must
	// return at once (hand the snapshot off; never do I/O in it).
	OnBuild func(Snapshot)
	// ObserveBuild, if set, gets the duration of each published build and
	// whether every enabled source answered (false: at least one is down).
	// It runs on the refresh goroutine, so it must return at once.
	ObserveBuild func(d time.Duration, ok bool)
}

// Fixed source error reasons. Raw error text never reaches status or logs.
const (
	reasonTimeout     = "timeout"
	reasonUnreachable = "unreachable"
	reasonStatus      = "unexpected status"
	reasonTooLarge    = "response too large"
	reasonFailed      = "request failed"
	reasonStream      = "events stream down"
	// reasonInconsistent: the list named containers, but every inspect said
	// "not found".
	reasonInconsistent = "inconsistent"
	reasonBadPrefix    = "invalid metrics prefix"
)

const (
	iDocker = iota
	iProm
	iDatasets
	iAM
	iManifests
	iCaddy
	nSources
)

var sourceNames = [nSources]string{NameDocker, NamePrometheus, NameDatasets, NameAlertmanager, NameManifests, NameCaddyfile}

// SourceNames lists the fixed names a SourceStatus can carry.
func SourceNames() []string { return slices.Clone(sourceNames[:]) }

// Inventory is the live, joined model. Run keeps it fresh; Snapshot reads it.
type Inventory struct {
	d            Deps
	datasetQuery string // "" when the prefix is invalid
	kick         chan struct{}
	reconnected  chan struct{}

	buildMu sync.Mutex // one build at a time
	in      inputs     // last good data per source; guarded by buildMu

	mu           sync.RWMutex
	snap         Snapshot
	status       [nSources]SourceStatus
	dockerErr    string // last Docker API reason, "" when the last fetch worked
	dockerDetail string // the last working fetch's detail, "" if none
	streamDown   bool
	// oomAt is each container's newest oom event time, by ID. Under a
	// restart policy the daemon clears State.OOMKilled on the restart, long
	// before the debounced build can inspect it, so the event is the only
	// sign. The time is kept while the container exists and is in every
	// build as Container.LastOOMAt, so history still sees it after a build
	// it skipped or coalesced.
	oomAt map[string]time.Time
}

// New returns an Inventory. Nothing is fetched until Run.
func New(d Deps) *Inventory {
	if isNil(d.Docker) {
		d.Docker = nil
	}
	if isNil(d.Prom) {
		d.Prom = nil
	}
	if isNil(d.AM) {
		d.AM = nil
	}
	if isNil(d.Manifests) {
		d.Manifests = nil
	}
	if isNil(d.Caddy) {
		d.Caddy = nil
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Debounce <= 0 {
		d.Debounce = DefaultDebounce
	}
	if d.Resync <= 0 {
		d.Resync = DefaultResync
	}
	for _, t := range []struct {
		p   *time.Duration
		def time.Duration
	}{{&d.DockerTimeout, DefaultDockerTimeout}, {&d.PromTimeout, DefaultPromTimeout}, {&d.AlertTimeout, DefaultAlertTimeout}} {
		if *t.p <= 0 {
			*t.p = t.def
		}
	}
	i := &Inventory{d: d, kick: make(chan struct{}, 1), reconnected: make(chan struct{}, 1),
		oomAt: map[string]time.Time{}}
	q, err := datasetUsedQuery(d.ZFSPrefix)
	if err != nil && d.Prom != nil {
		d.Log.Warn("inventory: ZFS metrics prefix is invalid; dataset usage is off")
	}
	i.datasetQuery = q
	now := d.Clock()
	enabled := [nSources]bool{d.Docker != nil, d.Prom != nil, d.Prom != nil, d.AM != nil, d.Manifests != nil, d.Caddy != nil}
	for n := range nSources {
		i.status[n] = SourceStatus{Name: sourceNames[n], State: StateDisabled, Since: now}
		if enabled[n] {
			i.status[n].State, i.status[n].Error = StateDown, reasonNotLoaded
		}
	}
	return i
}

// isNil reports a nil interface or an interface holding a nil pointer.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// Snapshot returns a deep copy of the latest build with current source
// states. It is safe to keep and modify.
func (i *Inventory) Snapshot() Snapshot {
	i.mu.RLock()
	defer i.mu.RUnlock()
	s := i.snap.clone()
	s.Sources = slices.Clone(i.status[:])
	return s
}

// FiringCount is how many alerts are firing on the host and every stack in
// the latest build. It reads under the lock and copies nothing, for the
// navigation on every page.
func (i *Inventory) FiringCount() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	n := 0
	for _, a := range i.snap.HostAlerts {
		if a.Firing() {
			n++
		}
	}
	for _, st := range i.snap.Stacks {
		for _, a := range st.Alerts {
			if a.Firing() {
				n++
			}
		}
	}
	return n
}

// Run builds once, subscribes to Docker events, and rebuilds after each
// relevant event (debounced and coalesced), after the events stream
// reconnects, and on every resync tick, until ctx is cancelled. It returns
// once every goroutine it started has stopped.
func (i *Inventory) Run(ctx context.Context) {
	since := time.Now() // the daemon's clock, not the injected one
	i.refresh(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	if i.d.Docker != nil {
		wg.Go(func() { i.d.Docker.Subscribe(ctx, since, i.onEvent, i.onStatus) })
	}
	resync := time.NewTicker(i.d.Resync)
	defer resync.Stop()
	var timer *time.Timer
	var fire <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-resync.C:
			i.refresh(ctx)
		case <-i.reconnected:
			i.refresh(ctx)
		case <-i.kick:
			// Armed by the first event; later ones coalesce into it, so a
			// steady stream of events still rebuilds every debounce period.
			if fire == nil {
				timer = time.NewTimer(i.d.Debounce)
				fire = timer.C
			}
		case <-fire:
			fire = nil
			i.refresh(ctx)
		}
	}
}

// BuildOnce fetches every source and publishes one build, as Run does at
// start, without subscribing to events or looping. check-sources uses it.
func (i *Inventory) BuildOnce(ctx context.Context) { i.refresh(ctx) }

// onEvent schedules a rebuild, and keeps a container's oom event time. A
// resumed stream can repeat an event; a rebuild only coalesces, and an oom
// event no newer than the one kept changes nothing. exec_* events are
// skipped: healthchecks emit them on every probe and they change nothing
// the inventory shows.
func (i *Inventory) onEvent(e docker.Event) {
	if strings.HasPrefix(e.Action, "exec_") {
		return
	}
	if e.Type == "container" && e.Action == "oom" {
		at := e.Time
		if at.IsZero() { // the daemon sent no time
			at = i.d.Clock()
		}
		i.mu.Lock()
		if at.After(i.oomAt[e.ID]) {
			i.oomAt[e.ID] = at
		}
		i.mu.Unlock()
	}
	signal(i.kick)
}

// oomTimes returns a copy of the kept oom times for a build. After a working
// Docker fetch (fetched) it first forgets those of containers cs no longer
// lists; a failed fetch proves nothing, so nothing is forgotten.
func (i *Inventory) oomTimes(cs []docker.Container, fetched bool) map[string]time.Time {
	i.mu.Lock()
	defer i.mu.Unlock()
	if fetched {
		present := make(map[string]bool, len(cs))
		for _, c := range cs {
			present[c.ID] = true
		}
		for id := range i.oomAt {
			if !present[id] {
				delete(i.oomAt, id)
			}
		}
	}
	return maps.Clone(i.oomAt)
}

// onStatus tracks the events stream. A drop marks Docker down; a reconnect
// rebuilds at once, since events were missed meanwhile.
func (i *Inventory) onStatus(connected bool) {
	i.mu.Lock()
	wasDown := i.streamDown
	i.streamDown = !connected
	if !connected || i.status[iDocker].Error != reasonNotLoaded {
		i.setDockerStatus() // a connect before the first build proves nothing yet
	}
	i.mu.Unlock()
	if connected && wasDown {
		signal(i.reconnected)
	}
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// refresh fetches every network source in parallel, each under its own
// deadline, merges the results once all have returned, keeps last good data
// for any that failed, and publishes a new build. A cancelled parent ctx
// publishes nothing; a passed deadline is a "timeout" on that source only.
// When the parent has a deadline, each source's deadline is cut to fall
// strictly before it, so the build is still published.
func (i *Inventory) refresh(parent context.Context) {
	i.buildMu.Lock()
	defer i.buildMu.Unlock()
	now := i.d.Clock()
	began := time.Now() // wall time of the build itself, not the injected clock
	var (
		wg           sync.WaitGroup
		reasons      [nSources]string
		containers   []docker.Container
		networks     []docker.Network
		notInspected int
		targets      []prom.Target
		datasets     prom.Vector
		alerts       []alertmanager.Alert
	)
	budget := time.Duration(-1)
	if dl, ok := parent.Deadline(); ok {
		left := time.Until(dl)
		budget = left - left/10 // a tenth of what is left is kept to publish
	}
	// fetch runs f under its own deadline; each goroutine writes only its
	// own variables and reasons slot.
	fetch := func(slot int, timeout time.Duration, f func(ctx context.Context) error) {
		if budget >= 0 && timeout > budget {
			timeout = budget
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(parent, timeout)
			defer cancel()
			reasons[slot] = reason(f(ctx))
		})
	}
	if i.d.Docker != nil {
		fetch(iDocker, i.d.DockerTimeout, func(ctx context.Context) (err error) {
			containers, networks, notInspected, err = i.fetchDocker(ctx)
			return err
		})
	}
	if i.d.Prom != nil {
		fetch(iProm, i.d.PromTimeout, func(ctx context.Context) (err error) {
			targets, err = i.d.Prom.Targets(ctx)
			return err
		})
		if i.datasetQuery == "" {
			reasons[iDatasets] = reasonBadPrefix
		} else {
			fetch(iDatasets, i.d.PromTimeout, func(ctx context.Context) (err error) {
				datasets, err = i.d.Prom.Query(ctx, i.datasetQuery, now)
				return err
			})
		}
	}
	if i.d.AM != nil {
		fetch(iAM, i.d.AlertTimeout, func(ctx context.Context) (err error) {
			alerts, err = i.d.AM.Alerts(ctx)
			return err
		})
	}
	wg.Wait()
	if parent.Err() != nil {
		return
	}
	fetched := i.d.Docker != nil && reasons[iDocker] == ""
	if fetched {
		i.in.containers, i.in.networks = containers, networks
	}
	i.in.oomAt = i.oomTimes(containers, fetched)
	if i.d.Prom != nil && reasons[iProm] == "" {
		i.in.targets = targets
	}
	if i.d.Prom != nil && i.datasetQuery != "" && reasons[iDatasets] == "" {
		i.in.datasets = datasets.Samples
	}
	if i.d.AM != nil && reasons[iAM] == "" {
		i.in.alerts = alerts
	}
	// The pollers keep their own last good copy; their reasons are fixed
	// strings.
	if i.d.Manifests != nil {
		i.in.manifests, i.in.problems, reasons[iManifests] = i.d.Manifests.Snapshot()
	}
	i.in.caddyEnabled = i.d.Caddy != nil
	if i.d.Caddy != nil {
		i.in.routes, i.in.caddyStats, reasons[iCaddy] = i.d.Caddy.Snapshot()
	}
	i.publish(build(i.in, now), reasons, notInspected)
	if i.d.ObserveBuild != nil {
		i.d.ObserveBuild(time.Since(began), !slices.ContainsFunc(reasons[:], func(r string) bool { return r != "" }))
	}
	if i.d.OnBuild != nil {
		i.d.OnBuild(i.Snapshot())
	}
}

// publish makes snap the current build and records each source's reason.
func (i *Inventory) publish(snap Snapshot, reasons [nSources]string, notInspected int) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.snap = snap
	if i.d.Docker != nil {
		i.dockerErr, i.dockerDetail = reasons[iDocker], ""
		if reasons[iDocker] == "" && notInspected > 0 {
			i.dockerDetail = plural(notInspected, "container") + " not inspected"
		}
		i.setDockerStatus()
	}
	for _, n := range []int{iProm, iDatasets, iAM, iManifests, iCaddy} {
		if i.status[n].State != StateDisabled {
			i.setStatus(n, reasons[n])
		}
	}
}

var errInconsistent = errors.New("inventory: every listed container vanished on inspect")

// fetchDocker lists and inspects every container. A container whose inspect
// fails (other than "not found") is kept from its list row and counted, so
// one bad container never hides the rest; a failed list or networks call, or
// a passed deadline, fails the whole fetch.
func (i *Inventory) fetchDocker(ctx context.Context) ([]docker.Container, []docker.Network, int, error) {
	list, err := i.d.Docker.Containers(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	cs := make([]docker.Container, 0, len(list))
	failed := 0
	for _, s := range list {
		c, err := i.d.Docker.Inspect(ctx, s.ID)
		switch {
		case errors.Is(err, docker.ErrNotFound):
			continue // removed between list and inspect
		case err != nil && ctx.Err() != nil:
			return nil, nil, 0, err
		case err != nil:
			failed++
			c = fromSummary(s)
		}
		cs = append(cs, c)
	}
	if len(list) > 0 && len(cs) == 0 {
		return nil, nil, 0, errInconsistent
	}
	ns, err := i.d.Docker.Networks(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	return cs, ns, failed, nil
}

// fromSummary is the container as far as its list row tells: the client has
// already cleaned the image reference and filtered the labels.
func fromSummary(s docker.ContainerSummary) docker.Container {
	c := docker.Container{
		ID: s.ID, Image: s.Image, ImageID: s.ImageID, State: s.State,
		Project: s.Project, Service: s.Service, Labels: s.Labels,
	}
	if len(s.Names) > 0 {
		c.Name = s.Names[0]
	}
	return c
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// reason maps an error to a fixed reason; "" for nil.
func reason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errInconsistent):
		return reasonInconsistent
	case errors.Is(err, docker.ErrTimeout), errors.Is(err, httpx.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return reasonTimeout
	case errors.Is(err, docker.ErrConnect), errors.Is(err, httpx.ErrUnreachable):
		return reasonUnreachable
	case errors.Is(err, docker.ErrStatus), errors.Is(err, httpx.ErrStatus):
		return reasonStatus
	case errors.Is(err, docker.ErrTooLarge), errors.Is(err, httpx.ErrTooLarge):
		return reasonTooLarge
	}
	return reasonFailed
}

// setDockerStatus combines the API result and the events stream. i.mu must
// be held.
func (i *Inventory) setDockerStatus() {
	r := i.dockerErr
	if r == "" && i.streamDown {
		r = reasonStream
	}
	i.setStatus(iDocker, r)
	i.status[iDocker].Detail = i.dockerDetail
}

// setStatus records a source's reason ("" for ok). Since moves only when the
// state changes, and only those changes are logged. i.mu must be held.
func (i *Inventory) setStatus(n int, r string) {
	st := &i.status[n]
	state := StateOK
	if r != "" {
		state = StateDown
	}
	first := st.Error == reasonNotLoaded
	if state != st.State {
		st.State, st.Since = state, i.d.Clock()
		switch {
		case state == StateDown:
			i.d.Log.Warn("inventory source down", "source", st.Name, "reason", r)
		case !first:
			i.d.Log.Info("inventory source recovered", "source", st.Name)
		}
	} else if first && state == StateDown {
		st.Since = i.d.Clock() // down from the start: first failure is the real start
		i.d.Log.Warn("inventory source down", "source", st.Name, "reason", r)
	}
	st.Error = r
}
