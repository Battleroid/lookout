package inventory

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/httpx"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

func fixedReason(r string) bool {
	switch r {
	case reasonTimeout, reasonUnreachable, reasonStatus, reasonTooLarge, reasonFailed, reasonStream, reasonInconsistent:
		return true
	}
	return false
}

// Review Focus 2: Docker going away mid-run marks it down and keeps the last
// good containers.
func TestDockerDownKeepsLastSnapshot(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	d.Resync = 50 * time.Millisecond
	i := New(d)
	running(t, i)
	eventually(t, 5*time.Second, "docker ok", func() bool {
		return sourceOf(i.Snapshot(), NameDocker).State == StateOK
	})
	before := i.Snapshot()
	upSince := sourceOf(before, NameDocker).Since

	r.docker.down.Store(true)
	r.w.DropEvents()
	r.w.Stop("shop-db") // the world changes while Docker is unreachable
	eventually(t, 5*time.Second, "docker down", func() bool {
		st := sourceOf(i.Snapshot(), NameDocker)
		return st.State == StateDown && st.Error == reasonStatus
	})
	builtAt := i.Snapshot().BuiltAt
	eventually(t, 5*time.Second, "a resync while down", func() bool { return i.Snapshot().BuiltAt.After(builtAt) })

	s := i.Snapshot()
	st := sourceOf(s, NameDocker)
	if !fixedReason(st.Error) || !st.Since.After(upSince) {
		t.Fatalf("docker status %+v", st)
	}
	shop := stackOf(t, s, "shop")
	if c, ok := containerOf(shop, "shop-db"); !ok || c.State != "running" || shop.Health != HealthOK {
		t.Fatalf("last good snapshot not kept: %+v", shop)
	}
	if p := sourceOf(s, NamePrometheus); p.State != StateOK {
		t.Fatalf("prometheus %+v", p)
	}
	since := st.Since
	time.Sleep(150 * time.Millisecond) // more failed resyncs
	if got := sourceOf(i.Snapshot(), NameDocker).Since; !got.Equal(since) {
		t.Fatalf("Since moved on a repeated failure: %v -> %v", since, got)
	}
}

// Review Focus 2: Docker unreachable at start, then reachable, then the events
// stream dropping: the inventory recovers each time without a restart. The
// resync is long, so recovery comes from the reconnect alone.
func TestRecovers(t *testing.T) {
	r := newRig(t)
	r.docker.down.Store(true)
	d := r.deps()
	d.Resync = time.Hour
	i := New(d)
	running(t, i)
	eventually(t, 5*time.Second, "first build", func() bool { return !i.Snapshot().BuiltAt.IsZero() })
	s := i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateDown || !fixedReason(st.Error) {
		t.Fatalf("docker at start %+v", st)
	}
	if shop := stackOf(t, s, "shop"); shop.Source != SourceManifest || shop.Health != HealthEmpty {
		t.Fatalf("shop from the manifest alone %+v", shop)
	}

	r.docker.down.Store(false)
	eventually(t, 15*time.Second, "docker recovered", func() bool {
		s := i.Snapshot()
		return sourceOf(s, NameDocker).State == StateOK && len(stackOf(t, s, "shop").Containers) == 4
	})

	// The stream drops; an event is missed while it is down.
	r.w.DropEvents()
	eventually(t, 5*time.Second, "stream down", func() bool {
		st := sourceOf(i.Snapshot(), NameDocker)
		return st.State == StateDown && st.Error == reasonStream
	})
	r.w.Stop("shop-web")
	eventually(t, 15*time.Second, "rebuilt after reconnect", func() bool {
		s := i.Snapshot()
		c, _ := containerOf(stackOf(t, s, "shop"), "shop-web")
		return sourceOf(s, NameDocker).State == StateOK && c.State == "exited"
	})
	if !strings.Contains(r.logs.String(), "inventory source recovered") {
		t.Fatalf("no recovery log:\n%s", r.logs.String())
	}
}

// Only a 404 on inspect means the container is gone. Any other inspect
// failure keeps the container, built from its list row, and is counted in
// the Docker status detail; Docker stays ok.
func TestInspectErrors(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	shop := stackOf(t, i.Snapshot(), "shop")
	if len(shop.Containers) != 4 {
		t.Fatalf("shop has %d containers", len(shop.Containers))
	}
	var dbID string
	for _, c := range shop.Containers {
		if c.Name == "shop-db" {
			dbID = c.ID
		}
	}

	r.docker.inspectID.Store(dbID)
	r.docker.inspectCode.Store(http.StatusInternalServerError)
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateOK || st.Error != "" || st.Detail != "1 container not inspected" {
		t.Fatalf("docker after one inspect 500: %+v", st)
	}
	shop = stackOf(t, s, "shop")
	db, ok := containerOf(shop, "shop-db")
	if !ok || len(shop.Containers) != 4 || db.State != "running" || db.Service != "db" || db.Image == "" || len(db.EnvKeys) != 0 {
		t.Fatalf("shop-db not kept from its list row: %+v", shop.Containers)
	}
	if api, _ := containerOf(shop, "shop-api"); len(api.EnvKeys) == 0 {
		t.Fatalf("other containers lost their inspect data: %+v", api)
	}

	r.docker.inspectID.Store("")
	i.refresh(ctx)
	s = i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateOK || st.Detail != "7 containers not inspected" {
		t.Fatalf("docker after every inspect 500: %+v", st)
	}
	if n := len(stackOf(t, s, "shop").Containers); n != 4 {
		t.Fatalf("shop has %d containers", n)
	}

	r.docker.inspectID.Store(dbID)
	r.docker.inspectCode.Store(http.StatusNotFound)
	i.refresh(ctx)
	s = i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateOK || st.Detail != "" {
		t.Fatalf("docker after one inspect 404: %+v", st)
	}
	shop = stackOf(t, s, "shop")
	if _, ok := containerOf(shop, "shop-db"); ok || len(shop.Containers) != 3 {
		t.Fatalf("removed container kept: %+v", shop.Containers)
	}
}

func TestPromDownKeepsLastData(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	r.prom.down.Store(true)
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NamePrometheus); st.State != StateDown || st.Error != reasonStatus {
		t.Fatalf("prometheus %+v", st)
	}
	shop := stackOf(t, s, "shop")
	if len(shop.Targets) != 1 || shop.Volumes[0].UsedBytes == nil {
		t.Fatalf("last good targets/datasets dropped: %+v", shop)
	}
	r.prom.down.Store(false)
	i.refresh(ctx)
	if st := sourceOf(i.Snapshot(), NamePrometheus); st.State != StateOK || st.Error != "" {
		t.Fatalf("prometheus after recovery %+v", st)
	}
}

func TestEventDebounce(t *testing.T) {
	const debounce = 300 * time.Millisecond
	r := newRig(t)
	cd := &countingDocker{DockerSource: r.dc, connected: make(chan struct{})}
	d := r.deps()
	d.Docker, d.Debounce, d.Resync = cd, debounce, time.Hour
	i := New(d)
	running(t, i)
	select {
	case <-cd.connected:
	case <-time.After(5 * time.Second):
		t.Fatal("events stream never connected")
	}
	base := cd.lists.Load()

	start := time.Now()
	r.w.AddStack("blog") // create, start
	r.w.Stop("blog-app") // kill, die, stop: five events at once
	eventually(t, 5*time.Second, "debounced rebuild", func() bool { return cd.lists.Load() > base })
	if el := time.Since(start); el < debounce-50*time.Millisecond {
		t.Fatalf("rebuilt after %v, before the debounce", el)
	}
	time.Sleep(3 * debounce)
	if n := cd.lists.Load() - base; n < 1 || n > 2 {
		t.Fatalf("%d rebuilds for 5 events, want 1 or 2", n)
	}
	if h := stackOf(t, i.Snapshot(), "blog").Health; h != HealthDown {
		t.Fatalf("blog %s", h)
	}
}

// A steady event stream must not starve rebuilds: the debounce is armed by
// the first event and not reset by later ones.
func TestEventStreamDoesNotStarve(t *testing.T) {
	const debounce = 150 * time.Millisecond
	r := newRig(t)
	cd := &countingDocker{DockerSource: r.dc, connected: make(chan struct{})}
	d := r.deps()
	d.Docker, d.Debounce, d.Resync = cd, debounce, time.Hour
	i := New(d)
	running(t, i)
	<-cd.connected
	base := cd.lists.Load()
	stop := time.Now().Add(8 * debounce)
	for time.Now().Before(stop) {
		i.onEvent(docker.Event{Type: "container", Action: "health_status"})
		time.Sleep(debounce / 10)
	}
	if n := cd.lists.Load() - base; n < 4 {
		t.Fatalf("%d rebuilds during a steady stream over 8 debounce periods", n)
	}
}

func TestExecEventsIgnored(t *testing.T) {
	i := New(Deps{})
	i.onEvent(docker.Event{Type: "container", Action: "exec_start"})
	select {
	case <-i.kick:
		t.Fatal("exec event scheduled a rebuild")
	default:
	}
	i.onEvent(docker.Event{Type: "container", Action: "health_status"})
	select {
	case <-i.kick:
	default:
		t.Fatal("health_status did not schedule a rebuild")
	}
}

// Review I2 and concern 2: under a restart policy the daemon restarts an
// OOM-killed container before the debounced build inspects it, so
// State.OOMKilled is already false. The oom event's time is kept as the
// container's LastOOMAt, in every build while that container exists, so a
// build history skips or coalesces loses nothing.
func TestOOMEventSetsLastOOMAt(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	api := func() Container {
		t.Helper()
		c, ok := containerOf(stackOf(t, i.Snapshot(), "shop"), "shop-api")
		if !ok {
			t.Fatal("no shop-api")
		}
		return c
	}
	id := api().ID
	if c := api(); !c.LastOOMAt.IsZero() {
		t.Fatalf("LastOOMAt before any oom event: %+v", c)
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	oom := docker.Event{Type: "container", Action: "oom", ID: id, Time: at}
	if !r.w.Mutate("oom_restart", "shop-api") { // the daemon's side: running again, flag clear
		t.Fatal("mutate")
	}
	i.onEvent(oom)
	i.refresh(ctx)
	if c := api(); !c.LastOOMAt.Equal(at) || c.OOMKilled || c.State != "running" {
		t.Fatalf("build after the oom event: %+v", c)
	}
	i.refresh(ctx)
	if c := api(); !c.LastOOMAt.Equal(at) {
		t.Fatalf("LastOOMAt lost by a later build: %+v", c)
	}

	// A resumed events stream repeats its last event: the time stays.
	i.onEvent(oom)
	i.onEvent(docker.Event{Type: "container", Action: "oom", ID: id, Time: at.Add(-time.Minute)})
	i.refresh(ctx)
	if c := api(); !c.LastOOMAt.Equal(at) {
		t.Fatalf("a replayed or older oom event moved LastOOMAt: %+v", c)
	}

	// An oom seen while Docker can't be read is in that build and the next.
	r.docker.down.Store(true)
	later := at.Add(time.Hour)
	i.onEvent(docker.Event{Type: "container", Action: "oom", ID: id, Time: later})
	i.refresh(ctx)
	if c := api(); !c.LastOOMAt.Equal(later) {
		t.Fatalf("Docker-down build: %+v", c)
	}
	r.docker.down.Store(false)
	i.refresh(ctx)
	if c := api(); !c.LastOOMAt.Equal(later) {
		t.Fatalf("the oom seen while Docker was down was lost: %+v", c)
	}

	// Other actions and types set nothing.
	i.onEvent(docker.Event{Type: "container", Action: "die", ID: id, Time: later.Add(time.Hour)})
	i.onEvent(docker.Event{Type: "network", Action: "oom", ID: id, Time: later.Add(time.Hour)})
	i.refresh(ctx)
	for _, st := range i.Snapshot().Stacks {
		for _, c := range st.Containers {
			if c.ID == id && !c.LastOOMAt.Equal(later) || c.ID != id && !c.LastOOMAt.IsZero() {
				t.Fatalf("%s LastOOMAt %v", c.Name, c.LastOOMAt)
			}
		}
	}

	// It lives as long as the container: a recreate is a new ID, and the
	// old ID's time is forgotten.
	if !r.w.Mutate("recreate", "shop-api") {
		t.Fatal("mutate")
	}
	i.refresh(ctx)
	if c := api(); c.ID == id || !c.LastOOMAt.IsZero() {
		t.Fatalf("recreated container: %+v", c)
	}
	i.mu.RLock()
	n := len(i.oomAt)
	i.mu.RUnlock()
	if n != 0 {
		t.Fatalf("%d oom times kept for gone containers", n)
	}
}

// Review M9: FiringCount counts the firing alerts (active, neither silenced
// nor inhibited) of the host and every stack, without copying the snapshot.
func TestFiringCount(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	if n := i.FiringCount(); n != 0 {
		t.Fatalf("before the first build: %d", n)
	}
	i.refresh(context.Background())
	s := i.Snapshot()
	want, quiet := 0, 0
	for _, as := range append([][]Alert{s.HostAlerts}, func() (out [][]Alert) {
		for _, st := range s.Stacks {
			out = append(out, st.Alerts)
		}
		return out
	}()...) {
		for _, a := range as {
			if a.State == "active" && len(a.SilencedBy) == 0 && len(a.InhibitedBy) == 0 {
				want++
			} else {
				quiet++
			}
		}
	}
	if want == 0 || quiet == 0 {
		t.Fatalf("the fake world needs firing and quiet alerts: %d, %d", want, quiet)
	}
	if n := i.FiringCount(); n != want {
		t.Fatalf("FiringCount %d, want %d", n, want)
	}
}

func TestRunStops(t *testing.T) {
	r := newRig(t)
	cd := &countingDocker{DockerSource: r.dc, connected: make(chan struct{})}
	d := r.deps()
	d.Docker = cd
	i := New(d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); i.Run(ctx) }()
	select {
	case <-cd.connected:
	case <-time.After(5 * time.Second):
		t.Fatal("events stream never connected")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	// Disabled sources only: Run still starts and stops.
	i = New(Deps{})
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { defer close(done); i.Run(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run with no sources did not return")
	}
}

func TestDisabledSources(t *testing.T) {
	var nilProm *prom.Client // a typed nil is disabled too
	clock := func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	i := New(Deps{Prom: nilProm, Clock: clock})
	i.refresh(context.Background())
	s := i.Snapshot()
	if len(s.Sources) != 6 {
		t.Fatalf("sources %+v", s.Sources)
	}
	for _, st := range s.Sources {
		if st.State != StateDisabled || st.Error != "" || !st.Since.Equal(clock()) {
			t.Fatalf("source %+v", st)
		}
	}
	if !s.BuiltAt.Equal(clock()) || len(s.Stacks) != 0 {
		t.Fatalf("snapshot %+v", s)
	}
}

func TestSnapshotIsDeepCopy(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	i.refresh(context.Background())
	want, err := json.Marshal(i.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	cp := i.Snapshot()
	scribble(reflect.ValueOf(&cp).Elem())
	if scribbled, _ := json.Marshal(cp); string(scribbled) == string(want) {
		t.Fatal("scribble changed nothing; the test proves nothing")
	}
	got, err := json.Marshal(i.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("mutating a returned Snapshot changed the inventory")
	}
}

// scribble overwrites every string, number, bool, map entry and pointee
// reachable from v, in place.
func scribble(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			scribble(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Unix(1, 0)))
			return
		}
		for f := range v.NumField() {
			if v.Field(f).CanSet() {
				scribble(v.Field(f))
			}
		}
	case reflect.Slice:
		for j := range v.Len() {
			scribble(v.Index(j))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			v.SetMapIndex(k, reflect.ValueOf("x").Convert(v.Type().Elem()))
		}
	case reflect.String:
		v.SetString("x")
	case reflect.Int, reflect.Int64:
		v.SetInt(-7)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	}
}

func TestNoSecretsInSnapshot(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	d.Resync = 50 * time.Millisecond
	// A non-aggregating rule over cAdvisor series carries container labels
	// and env into the alert.
	d.AM = extraAlerts{AlertSource: r.ac, extra: []alertmanager.Alert{{
		Fingerprint: "c1", Name: "MemoryHigh", Labels: map[string]string{
			"alertname": "MemoryHigh", "name": "shop-api",
			"container_label_x_basicauth_users": "u:$2y$05$fakehash",
			"container_env_db_password":         "hunter2",
		},
	}}}
	i := New(d)
	running(t, i)
	eventually(t, 5*time.Second, "docker ok", func() bool {
		return sourceOf(i.Snapshot(), NameDocker).State == StateOK
	})
	full, err := json.Marshal(i.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(full), "DB_PASSWORD") || !strings.Contains(string(full), "MemoryHigh") ||
		!strings.Contains(string(full), "container_label_x_basicauth_users") {
		t.Fatal("snapshot is missing the planted container; the test proves nothing")
	}

	r.docker.down.Store(true)
	r.prom.down.Store(true)
	r.w.DropEvents()
	eventually(t, 5*time.Second, "sources down", func() bool {
		s := i.Snapshot()
		return sourceOf(s, NameDocker).State == StateDown && sourceOf(s, NamePrometheus).State == StateDown
	})
	down, err := json.Marshal(i.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	addrs := []string{strings.TrimPrefix(r.dockerSrv.URL, "http://"), strings.TrimPrefix(r.promSrv.URL, "http://")}
	for name, text := range map[string]string{"snapshot": string(full), "down snapshot": string(down), "logs": r.logs.String()} {
		for _, secret := range append([]string{"hunter2", "fakehash", "not-a-real-token"}, addrs...) {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains %q", name, secret)
			}
		}
	}
}

func TestAlertmanagerDownAndRecovers(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	r.am.down.Store(true)
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NameAlertmanager); st.State != StateDown || st.Error != reasonStatus {
		t.Fatalf("alertmanager %+v", st)
	}
	if len(stackOf(t, s, "shop").Alerts) != 2 || len(s.HostAlerts) != 1 {
		t.Fatalf("last good alerts dropped: %+v %+v", stackOf(t, s, "shop").Alerts, s.HostAlerts)
	}
	since := sourceOf(s, NameAlertmanager).Since
	r.am.down.Store(false)
	i.refresh(ctx)
	if st := sourceOf(i.Snapshot(), NameAlertmanager); st.State != StateOK || st.Error != "" || st.Since.Before(since) {
		t.Fatalf("alertmanager after recovery %+v", st)
	}
	if !strings.Contains(r.logs.String(), "source=alertmanager") {
		t.Fatalf("no alertmanager transition logged:\n%s", r.logs.String())
	}
}

// failQuery fails every instant query; targets still work.
type failQuery struct{ PromSource }

func (failQuery) Query(context.Context, string, time.Time) (prom.Vector, error) {
	return prom.Vector{}, httpx.ErrStatus
}

func TestDatasetQueryFailureKeepsFreshTargets(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	i := New(d)
	ctx := context.Background()
	i.refresh(ctx)
	i.d.Prom = failQuery{r.pc}
	r.w.Stop("shop-api") // its target goes down
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NamePrometheus); st.State != StateOK {
		t.Fatalf("prometheus %+v", st)
	}
	if st := sourceOf(s, NameDatasets); st.State != StateDown || st.Error != reasonStatus {
		t.Fatalf("datasets %+v", st)
	}
	shop := stackOf(t, s, "shop")
	if len(shop.Targets) != 1 || shop.Targets[0].Health != "down" {
		t.Fatalf("targets not fresh: %+v", shop.Targets)
	}
	if shop.Volumes[0].UsedBytes == nil {
		t.Fatalf("last good dataset usage dropped: %+v", shop.Volumes)
	}
}

func TestEveryInspectNotFoundIsInconsistent(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	r.docker.inspectCode.Store(http.StatusNotFound)
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateDown || st.Error != reasonInconsistent {
		t.Fatalf("docker %+v", st)
	}
	if n := len(stackOf(t, s, "shop").Containers); n != 4 {
		t.Fatalf("last good containers dropped: %d", n)
	}
}

// blockingAlerts hangs until its context ends while block is set.
type blockingAlerts struct {
	AlertSource
	block *atomic.Bool
}

func (b blockingAlerts) Alerts(ctx context.Context) ([]alertmanager.Alert, error) {
	if b.block.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.AlertSource.Alerts(ctx)
}

func TestAlertDeadline(t *testing.T) {
	r := newRig(t)
	block := &atomic.Bool{}
	d := r.deps()
	d.AM, d.AlertTimeout = blockingAlerts{AlertSource: r.ac, block: block}, 300*time.Millisecond
	i := New(d)
	ctx := context.Background()
	i.refresh(ctx)
	block.Store(true)
	start := time.Now()
	i.refresh(ctx)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("build took %v past its deadline", el)
	}
	s := i.Snapshot()
	if st := sourceOf(s, NameAlertmanager); st.State != StateDown || st.Error != reasonTimeout {
		t.Fatalf("alertmanager %+v", st)
	}
	if st := sourceOf(s, NameDocker); st.State != StateOK {
		t.Fatalf("docker %+v", st)
	}
	if len(stackOf(t, s, "shop").Alerts) != 2 {
		t.Fatal("last good alerts dropped on timeout")
	}
}

// blockingDocker hangs on the container list until its context ends while
// block is set.
type blockingDocker struct {
	DockerSource
	block *atomic.Bool
}

func (b blockingDocker) Containers(ctx context.Context) ([]docker.ContainerSummary, error) {
	if b.block.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.DockerSource.Containers(ctx)
}

// A slow Docker uses only its own deadline: Prometheus and Alertmanager are
// fetched in parallel and stay ok with fresh data.
func TestSlowDockerDoesNotStallOthers(t *testing.T) {
	r := newRig(t)
	block := &atomic.Bool{}
	d := r.deps()
	d.Docker, d.DockerTimeout, d.PromTimeout, d.AlertTimeout = blockingDocker{DockerSource: r.dc, block: block}, time.Second, 300*time.Millisecond, 300*time.Millisecond
	i := New(d)
	ctx := context.Background()
	i.refresh(ctx)
	block.Store(true)
	r.w.Stop("shop-api") // its target goes down: fresh Prometheus data shows it
	start := time.Now()
	i.refresh(ctx)
	if el := time.Since(start); el < 900*time.Millisecond || el > 3*time.Second {
		t.Fatalf("build took %v; want about the Docker deadline", el)
	}
	s := i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateDown || st.Error != reasonTimeout {
		t.Fatalf("docker %+v", st)
	}
	for _, n := range []string{NamePrometheus, NameDatasets, NameAlertmanager} {
		if st := sourceOf(s, n); st.State != StateOK {
			t.Fatalf("%s marked down by a slow Docker: %+v", n, st)
		}
	}
	shop := stackOf(t, s, "shop")
	if len(shop.Targets) != 1 || shop.Targets[0].Health != "down" {
		t.Fatalf("prometheus data not fresh: %+v", shop.Targets)
	}
	if c, _ := containerOf(shop, "shop-api"); c.State != "running" {
		t.Fatalf("last good docker data not kept: %+v", c)
	}
}

// OnBuild gets each published build, as a deep copy with the source states;
// a cancelled build publishes nothing and calls nothing.
func TestOnBuildAfterPublish(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	var got []Snapshot
	d.OnBuild = func(s Snapshot) { got = append(got, s) }
	i := New(d)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	i.BuildOnce(ctx)
	if len(got) != 0 {
		t.Fatalf("cancelled build called OnBuild %d times", len(got))
	}
	i.BuildOnce(context.Background())
	if len(got) != 1 {
		t.Fatalf("OnBuild called %d times", len(got))
	}
	s := got[0]
	if s.BuiltAt.IsZero() || !s.BuiltAt.Equal(i.Snapshot().BuiltAt) || sourceOf(s, NameDocker).State != StateOK {
		t.Fatalf("snapshot %v docker %+v", s.BuiltAt, sourceOf(s, NameDocker))
	}
	shop := stackOf(t, s, "shop")
	shop.Containers[0].Name = "scribbled"
	if c := stackOf(t, i.Snapshot(), "shop").Containers[0].Name; c == "scribbled" {
		t.Fatal("OnBuild got a shared copy")
	}
}

// ObserveBuild gets each published build's duration and whether every source
// answered; a cancelled build reports nothing.
func TestObserveBuild(t *testing.T) {
	r := newRig(t)
	d := r.deps()
	type obs struct {
		d  time.Duration
		ok bool
	}
	var got []obs
	d.ObserveBuild = func(dur time.Duration, ok bool) { got = append(got, obs{dur, ok}) }
	i := New(d)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	i.BuildOnce(ctx)
	if len(got) != 0 {
		t.Fatalf("cancelled build reported %v", got)
	}
	i.BuildOnce(context.Background())
	if len(got) != 1 || !got[0].ok || got[0].d < 0 {
		t.Fatalf("working build reported %v", got)
	}
	if names := SourceNames(); len(names) != 6 || names[0] != NameDocker {
		t.Fatalf("SourceNames = %v", names)
	}
}
