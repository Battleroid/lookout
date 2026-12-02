package history_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/testutil"
)

func base() *history.StackFP {
	return &history.StackFP{
		Health: "ok",
		Containers: map[string]history.ContainerFP{
			"web": {ID: "c1", Image: "web:1", ImageID: "sha256:aaaaaaaaaaaaaaaa", State: "running", Health: "healthy"},
			"db":  {ID: "c2", Image: "db:1", ImageID: "sha256:bbbbbbbbbbbbbbbb", State: "running"},
		},
		Routes:      []string{"a.example.com /"},
		Volumes:     []string{"data"},
		RoutesKnown: true, VolumesKnown: true,
	}
}

func clone(f *history.StackFP) *history.StackFP {
	out := *f
	out.Containers = map[string]history.ContainerFP{}
	for k, v := range f.Containers {
		out.Containers[k] = v
	}
	out.Routes = append([]string{}, f.Routes...)
	out.Volumes = append([]string{}, f.Volumes...)
	return &out
}

func ev(k history.Kind, subject, detail string) history.Event {
	return history.Event{Stack: "shop", Kind: k, Subject: subject, Detail: detail}
}

func TestDiffKinds(t *testing.T) {
	mut := func(f func(*history.StackFP)) *history.StackFP { c := clone(base()); f(c); return c }
	setC := func(name string, f func(*history.ContainerFP)) func(*history.StackFP) {
		return func(s *history.StackFP) { c := s.Containers[name]; f(&c); s.Containers[name] = c }
	}
	tests := []struct {
		name     string
		old, cur *history.StackFP
		want     []history.Event
	}{
		{"appeared", nil, base(), []history.Event{ev(history.StackAppeared, "", "")}},
		{"disappeared", base(), nil, []history.Event{ev(history.StackDisappeared, "", "")}},
		{"created", base(), mut(func(s *history.StackFP) { s.Containers["cache"] = history.ContainerFP{ID: "c9"} }),
			[]history.Event{ev(history.ContainerCreated, "cache", "")}},
		{"removed", base(), mut(func(s *history.StackFP) { delete(s.Containers, "db") }),
			[]history.Event{ev(history.ContainerRemoved, "db", "")}},
		{"recreated", base(), mut(setC("db", func(c *history.ContainerFP) { c.ID = "c3" })),
			[]history.Event{ev(history.ContainerRecreated, "db", "")}},
		{"image tag", base(), mut(setC("web", func(c *history.ContainerFP) { c.Image = "web:2" })),
			[]history.Event{ev(history.ImageChanged, "web", "web:1 → web:2")}},
		{"image digest", base(), mut(setC("web", func(c *history.ContainerFP) { c.ImageID = "sha256:cccccccccccccccccccc" })),
			[]history.Event{ev(history.ImageChanged, "web", "aaaaaaaaaaaa → cccccccccccc")}},
		{"restarted", base(), mut(setC("web", func(c *history.ContainerFP) { c.RestartCount = 3 })),
			[]history.Event{ev(history.Restarted, "web", "3 restarts")}},
		{"restart count decrease", mut(setC("web", func(c *history.ContainerFP) { c.RestartCount = 3 })), base(), nil},
		{"container health", base(), mut(setC("web", func(c *history.ContainerFP) { c.Health = "unhealthy" })),
			[]history.Event{ev(history.HealthChanged, "web", "healthy → unhealthy")}},
		{"container state when no health", base(), mut(setC("db", func(c *history.ContainerFP) { c.State = "exited" })),
			[]history.Event{ev(history.HealthChanged, "db", "running → exited")}},
		{"health to none", base(), mut(setC("web", func(c *history.ContainerFP) { c.Health = "" })),
			[]history.Event{ev(history.HealthChanged, "web", "healthy → running")}},
		{"health running to restarting", base(), mut(setC("web", func(c *history.ContainerFP) { c.State = "restarting" })),
			[]history.Event{ev(history.HealthChanged, "web", "healthy → restarting")}},
		{"health healthy to unhealthy running", base(), mut(setC("web", func(c *history.ContainerFP) { c.Health = "unhealthy" })),
			[]history.Event{ev(history.HealthChanged, "web", "healthy → unhealthy")}},
		{"no health running to exited", base(), mut(setC("db", func(c *history.ContainerFP) { c.State = "exited" })),
			[]history.Event{ev(history.HealthChanged, "db", "running → exited")}},
		{"healthy unchanged", base(), clone(base()), nil},
		{"stack health", base(), mut(func(s *history.StackFP) { s.Health = "" }),
			[]history.Event{ev(history.HealthChanged, "", "ok → none")}},
		{"oom", base(), mut(setC("db", func(c *history.ContainerFP) { c.OOMKilled = true })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"oom cleared", mut(setC("db", func(c *history.ContainerFP) { c.OOMKilled = true })), base(), nil},
		// LastOOMAt is the newest oom event's time: it outlives the build
		// that saw the event, so a skipped or coalesced build loses nothing.
		{"oom event", base(), mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"later oom event", mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 2000 })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"same oom event", mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), nil},
		{"oom event and flag", base(), mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt, c.OOMKilled = 1000, true })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"oom flag, event missed", mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt, c.OOMKilled = 1000, true })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"oom event gone", mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), base(), nil},
		// Oom times live in memory, so after a Lookout restart the first
		// build has none: a kill while Lookout was down shows only as the
		// flag, under an older stored time.
		{"oom flag after a lookout restart", mut(setC("db", func(c *history.ContainerFP) { c.LastOOMAt = 1000 })), mut(setC("db", func(c *history.ContainerFP) { c.OOMKilled = true })),
			[]history.Event{ev(history.OOMKilled, "db", "")}},
		{"route added", base(), mut(func(s *history.StackFP) { s.Routes = []string{"a.example.com /", "b.example.com /x"} }),
			[]history.Event{ev(history.RouteAdded, "b.example.com /x", "")}},
		{"route removed", base(), mut(func(s *history.StackFP) { s.Routes = nil }),
			[]history.Event{ev(history.RouteRemoved, "a.example.com /", "")}},
		{"volume added", base(), mut(func(s *history.StackFP) { s.Volumes = []string{"data", "logs"} }),
			[]history.Event{ev(history.VolumeAdded, "logs", "")}},
		{"volume removed", base(), mut(func(s *history.StackFP) { s.Volumes = nil }),
			[]history.Event{ev(history.VolumeRemoved, "data", "")}},
		{"routes unknown before", mut(func(s *history.StackFP) { s.Routes, s.RoutesKnown = nil, false }), base(), nil},
		{"routes unknown now", base(), mut(func(s *history.StackFP) { s.Routes, s.RoutesKnown = nil, false }), nil},
		{"volumes unknown before", mut(func(s *history.StackFP) { s.Volumes, s.VolumesKnown = nil, false }), base(), nil},
		{"volumes unknown now", base(), mut(func(s *history.StackFP) { s.Volumes, s.VolumesKnown = nil, false }), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := history.Diff("shop", tc.old, tc.cur)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestDiffOrder(t *testing.T) {
	cur := clone(base())
	cur.Health = "degraded"
	cur.Routes = []string{"z.example.com /"}
	cur.Volumes = nil
	cur.Containers["aaa"] = history.ContainerFP{ID: "n"}
	delete(cur.Containers, "db")
	w := cur.Containers["web"]
	w.RestartCount, w.Health, w.OOMKilled, w.Image = 2, "unhealthy", true, "web:2"
	cur.Containers["web"] = w
	got := history.Diff("shop", base(), cur)
	var kinds []string
	for _, e := range got {
		kinds = append(kinds, string(e.Kind)+":"+e.Subject)
	}
	want := "health_changed:,container_created:aaa,container_removed:db,health_changed:web,image_changed:web,oom_killed:web,restarted:web,route_added:z.example.com /,route_removed:a.example.com /,volume_removed:data"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("order\n got %s\nwant %s", strings.Join(kinds, ","), want)
	}
}

func TestDiffDeterministic(t *testing.T) {
	cur := clone(base())
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		cur.Containers[n] = history.ContainerFP{ID: n}
	}
	first := history.Diff("shop", base(), cur)
	for i := 0; i < 50; i++ {
		if got := history.Diff("shop", base(), cur); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
}

// A real daemon changes a container's image only by recreating it, so a new
// ID with a new image is a recreate and an image change; it is never a
// restart, whatever the new container's RestartCount.
func TestDiffRecreatedNotRestarted(t *testing.T) {
	old := base()
	recreated := func(f func(c *history.ContainerFP)) *history.StackFP {
		cur := clone(old)
		c := cur.Containers["web"]
		c.ID, c.RestartCount = "new", 5
		f(&c)
		cur.Containers["web"] = c
		return cur
	}
	oldWeb := old.Containers["web"]
	for _, tc := range []struct {
		name string
		cur  *history.StackFP
		want []history.Event
	}{
		{"same image", recreated(func(*history.ContainerFP) {}), []history.Event{
			{Stack: "shop", Kind: history.ContainerRecreated, Subject: "web"}}},
		{"new tag", recreated(func(c *history.ContainerFP) { c.Image, c.ImageID = "web:2", "sha256:2222222222222222" }), []history.Event{
			{Stack: "shop", Kind: history.ContainerRecreated, Subject: "web"},
			{Stack: "shop", Kind: history.ImageChanged, Subject: "web", Detail: oldWeb.Image + " → web:2"}}},
		{"new digest", recreated(func(c *history.ContainerFP) { c.ImageID = "sha256:2222222222222222" }), []history.Event{
			{Stack: "shop", Kind: history.ContainerRecreated, Subject: "web"},
			{Stack: "shop", Kind: history.ImageChanged, Subject: "web", Detail: "aaaaaaaaaaaa → 222222222222"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := history.Diff("shop", old, tc.cur)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

func TestDiffNoChange(t *testing.T) {
	if got := history.Diff("shop", base(), clone(base())); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
	if got := history.Diff("shop", nil, nil); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestFingerprintFields(t *testing.T) {
	st := inventory.Stack{
		Name: "shop", Health: "ok",
		Containers: []inventory.Container{{ID: "c1", Name: "web", Image: "i:1", ImageID: "sha256:x", State: "running", Health: "healthy", RestartCount: 2, OOMKilled: true, LastOOMAt: time.UnixMilli(1_700_000_000_123)}},
		Routes:     []inventory.Route{{FQDN: "b.example.com", Path: "/"}, {FQDN: "a.example.com", Path: "/x"}},
		Volumes:    []inventory.Volume{{Name: "z"}, {Name: "a"}},
	}
	want := history.StackFP{
		Health:      "ok",
		Containers:  map[string]history.ContainerFP{"web": {ID: "c1", Image: "i:1", ImageID: "sha256:x", State: "running", Health: "healthy", RestartCount: 2, OOMKilled: true, LastOOMAt: 1_700_000_000_123}},
		Routes:      []string{"a.example.com /x", "b.example.com /"},
		Volumes:     []string{"a", "z"},
		RoutesKnown: true, VolumesKnown: true,
	}
	if got := history.Fingerprint(st); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	b, _ := json.Marshal(history.Fingerprint(inventory.Stack{}))
	if string(b) != `{"health":"","containers":{},"routes":[],"routes_known":true,"volumes":[],"volumes_known":true}` {
		t.Fatalf("empty json %s", b)
	}
}

func TestFingerprintNoSecrets(t *testing.T) {
	opt, _ := testutil.FakeSources(t)
	s := testutil.NewServer(t, opt)
	var snap inventory.Snapshot
	deadline := time.Now().Add(10 * time.Second)
	for {
		snap = s.App.Inventory().Snapshot()
		if len(snap.Stacks) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inventory never built")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var shop *inventory.Stack
	for i := range snap.Stacks {
		if snap.Stacks[i].Name == "shop" {
			shop = &snap.Stacks[i]
		}
	}
	if shop == nil || len(shop.Containers) == 0 {
		t.Fatal("no shop stack with containers")
	}
	b, err := json.Marshal(history.Fingerprint(*shop))
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, bad := range []string{"hunter2", "$2y$", "requirepass", "curl -u", "fakehash", "u:hunter2@", "DB_PASSWORD", "basicauth"} {
		if strings.Contains(out, bad) {
			t.Errorf("fingerprint contains %q: %s", bad, out)
		}
	}
	var generic map[string]any
	if err := json.Unmarshal(b, &generic); err != nil {
		t.Fatal(err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if k == "env" || k == "labels" {
					t.Errorf("forbidden field %q", k)
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(generic)
	if !strings.Contains(out, "image") {
		t.Errorf("fingerprint looks empty: %s", out)
	}
}
