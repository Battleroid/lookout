package inventory

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/sources/docker"
	"github.com/Battleroid/lookout/internal/sources/prom"
)

func fixedReason(r string) bool {
	switch r {
	case reasonTimeout, reasonUnreachable, reasonStatus, reasonTooLarge, reasonFailed, reasonStream:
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
		return sourceOf(s, NameDocker).State == StateOK && len(stackOf(t, s, "shop").Containers) == 3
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

// Only a 404 on inspect means the container is gone; any other inspect
// failure fails the Docker fetch and keeps the last good containers.
func TestInspectErrors(t *testing.T) {
	r := newRig(t)
	i := New(r.deps())
	ctx := context.Background()
	i.refresh(ctx)
	if n := len(stackOf(t, i.Snapshot(), "shop").Containers); n != 3 {
		t.Fatalf("shop has %d containers", n)
	}

	r.docker.inspectCode.Store(http.StatusInternalServerError)
	i.refresh(ctx)
	s := i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateDown || st.Error != reasonStatus {
		t.Fatalf("docker after inspect 500: %+v", st)
	}
	if n := len(stackOf(t, s, "shop").Containers); n != 3 {
		t.Fatalf("last good containers dropped on inspect 500: %d", n)
	}

	var dbID string
	for _, c := range stackOf(t, s, "shop").Containers {
		if c.Name == "shop-db" {
			dbID = c.ID
		}
	}
	r.docker.inspectID.Store(dbID)
	r.docker.inspectCode.Store(http.StatusNotFound)
	i.refresh(ctx)
	s = i.Snapshot()
	if st := sourceOf(s, NameDocker); st.State != StateOK {
		t.Fatalf("docker after one inspect 404: %+v", st)
	}
	shop := stackOf(t, s, "shop")
	if _, ok := containerOf(shop, "shop-db"); ok || len(shop.Containers) != 2 {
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
	r := newRig(t)
	cd := &countingDocker{DockerSource: r.dc, connected: make(chan struct{})}
	d := r.deps()
	d.Docker, d.Resync = cd, time.Hour // the default 2s debounce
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
	time.Sleep(400 * time.Millisecond)
	r.w.Stop("blog-app") // kill, die, stop: five events inside one second
	if time.Since(start) > time.Second {
		t.Fatal("events took over a second to emit")
	}
	eventually(t, 5*time.Second, "debounced rebuild", func() bool { return cd.lists.Load() > base })
	if el := time.Since(start); el < DefaultDebounce-100*time.Millisecond {
		t.Fatalf("rebuilt after %v, before the debounce", el)
	}
	time.Sleep(DefaultDebounce + 500*time.Millisecond)
	if n := cd.lists.Load() - base; n != 1 {
		t.Fatalf("%d rebuilds for 5 events, want 1", n)
	}
	if h := stackOf(t, i.Snapshot(), "blog").Health; h != HealthDown {
		t.Fatalf("blog %s", h)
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
	if len(s.Sources) != 5 {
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
	i := New(d)
	running(t, i)
	eventually(t, 5*time.Second, "docker ok", func() bool {
		return sourceOf(i.Snapshot(), NameDocker).State == StateOK
	})
	full, err := json.Marshal(i.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(full), "DB_PASSWORD") || !strings.Contains(string(full), "shop-api") {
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
