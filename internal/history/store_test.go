package history_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/testutil"
)

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(filepath.Join(t.TempDir(), "lookout.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d
}

func newStore(t *testing.T) (*history.Store, *db.DB, *testutil.Clock) {
	t.Helper()
	d := openDB(t)
	clk := testutil.NewClock()
	return history.NewStore(d, clk.Now, discard()), d, clk
}

// logStore is newStore with its log kept.
func logStore(t *testing.T) (*history.Store, *db.DB, *testutil.Clock, *syncBuf) {
	t.Helper()
	d := openDB(t)
	clk := testutil.NewClock()
	logs := &syncBuf{}
	return history.NewStore(d, clk.Now, slog.New(slog.NewTextHandler(logs, nil))), d, clk, logs
}

func ctr(name, id string, restarts int) inventory.Container {
	return inventory.Container{Name: name, ID: id, Image: name + ":1", ImageID: "sha256:" + strings.Repeat("a", 64),
		State: "running", RestartCount: restarts}
}

func stk(name string, cs ...inventory.Container) inventory.Stack {
	return inventory.Stack{Name: name, Health: "ok", Containers: cs}
}

// snap is a complete build: Docker ok, BuiltAt set.
func snap(stacks ...inventory.Stack) inventory.Snapshot {
	return inventory.Snapshot{
		BuiltAt: time.Unix(1_700_000_000, 0),
		Stacks:  stacks,
		Sources: []inventory.SourceStatus{
			{Name: inventory.NameDocker, State: inventory.StateOK},
			{Name: inventory.NamePrometheus, State: inventory.StateOK},
		},
	}
}

func apply(t *testing.T, s *history.Store, sn inventory.Snapshot) int {
	t.Helper()
	n, err := s.Apply(context.Background(), sn)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func all(t *testing.T, s *history.Store, q history.ListQuery) []history.Change {
	t.Helper()
	var out []history.Change
	for {
		page, next, err := s.List(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, page...)
		if next == nil {
			return out
		}
		q.Before = next
	}
}

func fingerprints(t *testing.T, d *db.DB) map[string]string {
	t.Helper()
	rows, err := d.R.QueryContext(context.Background(), `SELECT stack, fp FROM stack_fingerprints`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func count(t *testing.T, d *db.DB, where string, args ...any) int {
	t.Helper()
	var n int
	if err := d.R.QueryRowContext(context.Background(), `SELECT count(*) FROM changes WHERE `+where, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func summary(cs []history.Change) string {
	var b []string
	for _, c := range cs {
		b = append(b, c.Stack+"/"+string(c.Kind)+"/"+c.Subject+"/"+c.Detail)
	}
	return strings.Join(b, ",")
}

// Review Focus 1: the first build on an empty table is a silent baseline.
func TestApplyBaseline(t *testing.T) {
	s, d, _ := newStore(t)
	if n := apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0)))); n != 0 {
		t.Fatalf("baseline wrote %d events", n)
	}
	if fps := fingerprints(t, d); len(fps) != 2 || fps["shop"] == "" || fps["blog"] == "" {
		t.Fatalf("fingerprints %v", fps)
	}
	if n := count(t, d, "1"); n != 0 {
		t.Fatalf("%d changes after baseline", n)
	}
}

func TestApplyChanges(t *testing.T) {
	s, d, clk := newStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0), ctr("db", "c2", 0)), stk("blog", ctr("app", "c9", 0))))
	clk.Advance(time.Minute)
	at := clk.Now().UnixMilli()

	cur := snap(stk("shop", ctr("web", "c1", 2), ctr("db", "c3", 0)), stk("wiki"),
		stk(inventory.UnmanagedStack, ctr("stray", "c7", 0)))
	cur.Unmanaged = []inventory.Container{ctr("loose", "c8", 0)}
	if n := apply(t, s, cur); n != 4 {
		t.Fatalf("wrote %d events, want 4", n)
	}
	got := all(t, s, history.ListQuery{})
	want := "wiki/stack_appeared//,shop/restarted/web/2 restarts,shop/container_recreated/db/,blog/stack_disappeared//"
	if summary(got) != want {
		t.Fatalf("changes\n got %s\nwant %s", summary(got), want)
	}
	for _, c := range got {
		if c.At.UnixMilli() != at || c.ID == 0 {
			t.Fatalf("change %+v: at %d want %d", c, c.At.UnixMilli(), at)
		}
	}
	fps := fingerprints(t, d)
	if _, ok := fps["blog"]; ok || fps["wiki"] == "" || len(fps) != 2 {
		t.Fatalf("fingerprints %v", fps)
	}
	for k, v := range fps {
		if strings.Contains(v, "stray") || strings.Contains(v, "loose") || k == inventory.UnmanagedStack {
			t.Fatalf("unmanaged recorded: %s %s", k, v)
		}
	}

	// The same build again changes nothing.
	clk.Advance(time.Minute)
	if n := apply(t, s, cur); n != 0 {
		t.Fatalf("repeat wrote %d", n)
	}

	// Filters.
	if got := all(t, s, history.ListQuery{Stack: "shop"}); len(got) != 2 {
		t.Fatalf("shop: %s", summary(got))
	}
	if got := all(t, s, history.ListQuery{Kinds: []history.Kind{history.StackAppeared, history.StackDisappeared}}); summary(got) != "wiki/stack_appeared//,blog/stack_disappeared//" {
		t.Fatalf("kinds: %s", summary(got))
	}

	// LastChange answers for the stacks asked about; one without changes is
	// left out.
	last, err := s.LastChange(context.Background(), []string{"shop", "blog", "wiki", "quiet"})
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 3 || last["shop"].UnixMilli() != at || last["blog"].UnixMilli() != at || last["wiki"].UnixMilli() != at {
		t.Fatalf("last change %v", last)
	}
	if last, err := s.LastChange(context.Background(), []string{"wiki"}); err != nil || len(last) != 1 || last["wiki"].UnixMilli() != at {
		t.Fatalf("last change of wiki %v, %v", last, err)
	}
	if last, err := s.LastChange(context.Background(), nil); err != nil || len(last) != 0 {
		t.Fatalf("last change of no stacks %v, %v", last, err)
	}
}

// Review Focus 1: a restart after downtime records only real differences.
func TestApplyAfterRestart(t *testing.T) {
	d := openDB(t)
	clk := testutil.NewClock()
	s1 := history.NewStore(d, clk.Now, discard())
	apply(t, s1, snap(stk("shop", ctr("web", "c1", 0), ctr("db", "c2", 0)), stk("blog", ctr("app", "c9", 0))))
	clk.Advance(6 * time.Hour)
	s2 := history.NewStore(d, clk.Now, discard())
	if n := apply(t, s2, snap(stk("shop", ctr("web", "c1", 0), ctr("db", "c2", 1)), stk("blog", ctr("app", "c9", 0)))); n != 1 {
		t.Fatalf("wrote %d", n)
	}
	if got := summary(all(t, s2, history.ListQuery{})); got != "shop/restarted/db/1 restarts" {
		t.Fatalf("changes %s", got)
	}
}

// Review Focus 1: a build whose Docker source isn't fully ok is never diffed.
// oomed is c after an OOM kill under a restart policy, as the inventory
// builds it: restarted, State.OOMKilled already clear, and the oom event's
// time in LastOOMAt.
func oomed(c inventory.Container, at time.Time) inventory.Container {
	c.RestartCount++
	c.LastOOMAt = at
	return c
}

func oomKills(t *testing.T, s *history.Store) int {
	t.Helper()
	return len(all(t, s, history.ListQuery{Kinds: []history.Kind{history.OOMKilled}}))
}

// Review concern 2: an OOM survives a build history never applies. With
// Docker down that build is skipped; the next good build still carries the
// oom event's time, so it records the kill.
func TestApplyOOMAfterSkippedBuild(t *testing.T) {
	s, _, _ := newStore(t)
	web := ctr("web", "c1", 0)
	apply(t, s, snap(stk("shop", web)))
	at := time.Unix(1_700_000_100, 0)
	down := snap(stk("shop", oomed(web, at)))
	down.Sources[0].State, down.Sources[0].Error = inventory.StateDown, "unreachable"
	if n := apply(t, s, down); n != 0 {
		t.Fatalf("a Docker-down build wrote %d", n)
	}
	apply(t, s, snap(stk("shop", oomed(web, at))))
	if n := oomKills(t, s); n != 1 {
		t.Fatalf("%d oom_killed after the skipped build", n)
	}
}

// Two OOM kills of one container are two events; a build that sees the
// same oom event again adds none.
func TestApplyTwoOOMs(t *testing.T) {
	s, _, _ := newStore(t)
	web := ctr("web", "c1", 0)
	apply(t, s, snap(stk("shop", web)))
	first := oomed(web, time.Unix(1_700_000_100, 0))
	apply(t, s, snap(stk("shop", first)))
	apply(t, s, snap(stk("shop", first)))
	apply(t, s, snap(stk("shop", oomed(first, time.Unix(1_700_000_200, 0)))))
	if n := oomKills(t, s); n != 2 {
		t.Fatalf("%d oom_killed, want 2", n)
	}
}

func TestApplyDockerDownSkips(t *testing.T) {
	s, d, clk, logs := logStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0))))
	before := fingerprints(t, d)

	down := snap()
	down.Sources[0].State = inventory.StateDown
	down.Sources[0].Error = "unreachable"
	disabled := snap()
	disabled.Sources = disabled.Sources[1:]
	unbuilt := snap()
	unbuilt.BuiltAt = time.Time{}
	partial := snap(stk("shop", inventory.Container{Name: "web", ID: "c1", State: "running"}))
	partial.Sources[0].Detail = "1 container not inspected"

	for name, sn := range map[string]inventory.Snapshot{"down": down, "disabled": disabled, "unbuilt": unbuilt, "partial": partial} {
		clk.Advance(time.Minute)
		if n := apply(t, s, sn); n != 0 {
			t.Fatalf("%s: wrote %d", name, n)
		}
	}
	if n := count(t, d, "1"); n != 0 {
		t.Fatalf("%d changes", n)
	}
	after := fingerprints(t, d)
	if len(after) != len(before) || after["shop"] != before["shop"] || after["blog"] != before["blog"] {
		t.Fatalf("fingerprints changed:\n%v\n%v", before, after)
	}
	// The pause is logged once when it starts and once when it ends.
	clk.Advance(time.Minute)
	apply(t, s, partial)
	if n := strings.Count(logs.String(), "history: build skipped; some containers were not inspected"); n != 1 {
		t.Fatalf("skip logged %d times: %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "history resumed") {
		t.Fatalf("resumed while paused: %s", logs.String())
	}
	for range 2 {
		clk.Advance(time.Minute)
		if n := apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0)))); n != 0 {
			t.Fatalf("resumed build wrote %d", n)
		}
	}
	if n := strings.Count(logs.String(), "history resumed"); n != 1 {
		t.Fatalf("resume logged %d times: %s", n, logs.String())
	}
}

// Once history has run, an empty fingerprint table is not a first run: the
// last stack going and coming back is recorded both ways.
func TestApplyLastStackReturns(t *testing.T) {
	s, d, clk := newStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0))))
	clk.Advance(time.Minute)
	if n := apply(t, s, snap()); n != 1 {
		t.Fatalf("disappear wrote %d", n)
	}
	if fps := fingerprints(t, d); len(fps) != 0 {
		t.Fatalf("fingerprints %v", fps)
	}
	clk.Advance(time.Minute)
	if n := apply(t, s, snap(stk("shop", ctr("web", "c1", 0)))); n != 1 {
		t.Fatalf("return wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/stack_appeared//,shop/stack_disappeared//" {
		t.Fatalf("changes %s", got)
	}
}

// Routes and volumes whose source is down are carried from the stored
// fingerprint instead of read as removed; container events still record.
func TestApplyCarriesRoutesAndVolumes(t *testing.T) {
	s, d, clk := newStore(t)
	full := func(restarts int, routes []inventory.Route, vols []inventory.Volume, states map[string]string) inventory.Snapshot {
		st := stk("shop", ctr("web", "c1", restarts))
		st.Routes, st.Volumes = routes, vols
		sn := snap(st)
		for _, name := range []string{inventory.NameManifests, inventory.NameCaddyfile} {
			state := inventory.StateOK
			if v, ok := states[name]; ok {
				state = v
			}
			sn.Sources = append(sn.Sources, inventory.SourceStatus{Name: name, State: state})
		}
		return sn
	}
	routes := []inventory.Route{{FQDN: "shop.example.com", Path: "/"}}
	vols := []inventory.Volume{{Name: "data"}}
	apply(t, s, full(0, routes, vols, nil))
	base := fingerprints(t, d)["shop"]

	// Manifests down: no routes or volumes in the build, a restart.
	clk.Advance(time.Minute)
	if n := apply(t, s, full(1, nil, nil, map[string]string{inventory.NameManifests: inventory.StateDown})); n != 1 {
		t.Fatalf("manifests down wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/restarted/web/1 restarts" {
		t.Fatalf("changes %s", got)
	}
	if fp := fingerprints(t, d)["shop"]; !strings.Contains(fp, "shop.example.com /") || !strings.Contains(fp, `"data"`) || fp == base {
		t.Fatalf("fingerprint %s", fp)
	}

	// Caddyfile down: routes are carried, a volume change still records.
	clk.Advance(time.Minute)
	if n := apply(t, s, full(1, nil, []inventory.Volume{{Name: "data"}, {Name: "logs"}}, map[string]string{inventory.NameCaddyfile: inventory.StateDown})); n != 1 {
		t.Fatalf("caddyfile down wrote %d", n)
	}
	// Caddyfile disabled counts as fine: the route is really gone.
	clk.Advance(time.Minute)
	if n := apply(t, s, full(1, nil, []inventory.Volume{{Name: "data"}, {Name: "logs"}}, map[string]string{inventory.NameCaddyfile: inventory.StateDisabled})); n != 1 {
		t.Fatalf("caddyfile disabled wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{Kinds: []history.Kind{history.VolumeAdded, history.RouteRemoved}})); got != "shop/route_removed/shop.example.com //,shop/volume_added/logs/" {
		t.Fatalf("changes %s", got)
	}
	// A new stack seen while manifests are down starts with no routes or volumes.
	clk.Advance(time.Minute)
	sn := full(1, nil, []inventory.Volume{{Name: "data"}, {Name: "logs"}}, map[string]string{inventory.NameManifests: inventory.StateDown})
	extra := stk("blog")
	extra.Routes, extra.Volumes = routes, vols
	sn.Stacks = append(sn.Stacks, extra)
	if n := apply(t, s, sn); n != 1 {
		t.Fatalf("new stack wrote %d", n)
	}
	if fp := fingerprints(t, d)["blog"]; !strings.Contains(fp, `"routes":[],"routes_known":false,"volumes":[],"volumes_known":false`) {
		t.Fatalf("blog fingerprint %s", fp)
	}
}

func TestApplyBadFingerprint(t *testing.T) {
	s, d, clk, logs := logStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0))))
	if _, err := d.W.Exec(`UPDATE stack_fingerprints SET fp = '{not json' WHERE stack = 'shop'`); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if n := apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0)))); n != 1 {
		t.Fatalf("wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/stack_appeared//" {
		t.Fatalf("changes %s", got)
	}
	if !strings.Contains(logs.String(), "history: stored fingerprint unreadable") || strings.Contains(logs.String(), "not json") {
		t.Fatalf("log %q", logs.String())
	}
	if fp := fingerprints(t, d)["shop"]; !strings.HasPrefix(fp, "{\"health\"") {
		t.Fatalf("fingerprint not repaired: %s", fp)
	}
}

// Review Focus 2: a restart loop is capped per build and per rolling hour.
func TestApplyCaps(t *testing.T) {
	t.Run("per apply", func(t *testing.T) {
		s, d, clk := newStore(t)
		apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog")))
		clk.Advance(time.Minute)
		cs := []inventory.Container{ctr("web", "c1", 0)}
		for i := range 80 {
			cs = append(cs, ctr(fmt.Sprintf("w%02d", i), fmt.Sprintf("n%02d", i), 0))
		}
		if n := apply(t, s, snap(stk("shop", cs...), stk("blog", ctr("x", "x1", 0)))); n != 52 {
			t.Fatalf("wrote %d, want 50 + suppressed + blog", n)
		}
		if n := count(t, d, "stack = 'shop' AND kind = 'container_created'"); n != 50 {
			t.Fatalf("%d created", n)
		}
		sup := all(t, s, history.ListQuery{Kinds: []history.Kind{history.Suppressed}})
		if summary(sup) != "shop/suppressed//30 more changes suppressed" {
			t.Fatalf("suppressed %s", summary(sup))
		}
		// The fingerprint moved on, so the dropped events don't replay.
		clk.Advance(time.Minute)
		if n := apply(t, s, snap(stk("shop", cs...), stk("blog", ctr("x", "x1", 0)))); n != 0 {
			t.Fatalf("replayed %d", n)
		}
		// More drops in the same hour add to the one Suppressed event.
		clk.Advance(time.Minute)
		for i := range 80 {
			cs = append(cs, ctr(fmt.Sprintf("v%02d", i), fmt.Sprintf("m%02d", i), 0))
		}
		if n := apply(t, s, snap(stk("shop", cs...), stk("blog", ctr("x", "x1", 0)))); n != 50 {
			t.Fatalf("second burst wrote %d", n)
		}
		sup = all(t, s, history.ListQuery{Kinds: []history.Kind{history.Suppressed}})
		if summary(sup) != "shop/suppressed//60 more changes suppressed" {
			t.Fatalf("suppressed %s", summary(sup))
		}
	})
	t.Run("per hour", func(t *testing.T) {
		s, d, clk := newStore(t)
		apply(t, s, snap(stk("shop", ctr("web", "c1", 0)), stk("blog", ctr("app", "c9", 0))))
		for i := 1; i <= 300; i++ {
			clk.Advance(10 * time.Second)
			apply(t, s, snap(stk("shop", ctr("web", "c1", i)), stk("blog", ctr("app", "c9", i))))
		}
		for _, st := range []string{"shop", "blog"} {
			if n := count(t, d, "stack = ? AND kind = 'restarted'", st); n != 200 {
				t.Fatalf("%s: %d restarts recorded", st, n)
			}
			sup := all(t, s, history.ListQuery{Stack: st, Kinds: []history.Kind{history.Suppressed}})
			if summary(sup) != st+"/suppressed//100 more changes suppressed" {
				t.Fatalf("%s suppressed %s", st, summary(sup))
			}
		}
		// Once the hour has rolled past, changes are recorded again.
		clk.Advance(time.Hour)
		if n := apply(t, s, snap(stk("shop", ctr("web", "c1", 301)), stk("blog", ctr("app", "c9", 300)))); n != 1 {
			t.Fatalf("after the window: wrote %d", n)
		}
	})
}

// seed inserts n rows for stack, all at at (ties on at).
func seed(t *testing.T, d *db.DB, n int, stack string, at int64) {
	t.Helper()
	err := d.Tx(context.Background(), func(tx *sql.Tx) error {
		for i := range n {
			if _, err := tx.Exec(`INSERT INTO changes (at, stack, kind, subject, detail) VALUES (?, ?, 'restarted', ?, '')`,
				at, stack, fmt.Sprintf("c%d", i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Review Focus 4: a cursor on (at, id), stable across ties, strictly parsed.
func TestListCursor(t *testing.T) {
	s, d, _ := newStore(t)
	seed(t, d, 30, "shop", 5000)
	seed(t, d, 15, "blog", 5000)
	seed(t, d, 20, "shop", 4000)

	full, next, err := s.List(context.Background(), history.ListQuery{})
	if err != nil || next != nil || len(full) != 65 {
		t.Fatalf("full %d next %v err %v", len(full), next, err)
	}
	var paged []history.Change
	q := history.ListQuery{Limit: 7}
	for pages := 0; ; pages++ {
		page, next, err := s.List(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) > 7 || pages > 20 {
			t.Fatalf("page of %d, %d pages", len(page), pages)
		}
		paged = append(paged, page...)
		if next == nil {
			break
		}
		// The cursor survives its text form.
		c, err := history.ParseCursor(next.String())
		if err != nil || *c != *next {
			t.Fatalf("cursor %v round trip %v %v", next, c, err)
		}
		q.Before = c
	}
	if len(paged) != len(full) {
		t.Fatalf("paged %d of %d", len(paged), len(full))
	}
	for i := range full {
		if paged[i].ID != full[i].ID {
			t.Fatalf("row %d: paged id %d, full id %d", i, paged[i].ID, full[i].ID)
		}
		if i > 0 {
			p, c := full[i-1], full[i]
			if c.At.After(p.At) || (c.At.Equal(p.At) && c.ID >= p.ID) {
				t.Fatalf("order at %d: %+v then %+v", i, p, c)
			}
		}
	}

	for _, bad := range []string{"", "1", "1-", "-1", "1-2-3", "+1-2", "1-+2", "01-2", "1-02", " 1-2", "1-2 ", "a-b",
		"1_2", "99999999999999999999-1", "1-99999999999999999999", "１-2"} {
		if c, err := history.ParseCursor(bad); !errors.Is(err, history.ErrBadCursor) || c != nil {
			t.Errorf("ParseCursor(%q) = %v, %v", bad, c, err)
		}
	}
	if c, err := history.ParseCursor("1700000000000-42"); err != nil || *c != (history.Cursor{At: 1700000000000, ID: 42}) {
		t.Errorf("good cursor: %v %v", c, err)
	}
	if c, err := history.ParseCursor("0-0"); err != nil || *c != (history.Cursor{}) {
		t.Errorf("zero cursor: %v %v", c, err)
	}

	seed(t, d, 100, "wiki", 3000)
	for _, tc := range []struct{ limit, want int }{{0, 100}, {1000, 100}, {-5, 1}, {1, 1}, {100, 100}, {37, 37}} {
		page, next, err := s.List(context.Background(), history.ListQuery{Limit: tc.limit})
		if err != nil || len(page) != tc.want || next == nil {
			t.Errorf("limit %d: %d rows, next %v, err %v", tc.limit, len(page), next, err)
		}
	}
}

// Several kinds without a stack are read as one merged query per kind: its
// pages are the kinds' rows in the same order, with no row lost or repeated
// at a page edge, and a repeated kind changes nothing.
func TestListKindsPaging(t *testing.T) {
	s, d, _ := newStore(t)
	kinds := []string{"restarted", "oom_killed", "health_changed", "volume_added"}
	err := d.Tx(context.Background(), func(tx *sql.Tx) error {
		for i := range 90 {
			// Runs of equal at, so pages break inside a group of one build.
			if _, err := tx.Exec(`INSERT INTO changes (at, stack, kind, subject, detail) VALUES (?, ?, ?, 'c', '')`,
				5000+i/7, []string{"shop", "blog"}[i%2], kinds[i%len(kinds)]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	full, _, err := s.List(ctx, history.ListQuery{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	want := []history.Kind{history.Restarted, history.OOMKilled, history.HealthChanged}
	var ids []int64
	for _, c := range full {
		if slices.Contains(want, c.Kind) {
			ids = append(ids, c.ID)
		}
	}
	q := history.ListQuery{Kinds: append(want, history.Restarted), Limit: 4}
	var got []int64
	for pages := 0; ; pages++ {
		page, next, err := s.List(ctx, q)
		if err != nil || pages > 30 {
			t.Fatalf("page %d: %v", pages, err)
		}
		for _, c := range page {
			got = append(got, c.ID)
		}
		if next == nil {
			break
		}
		q.Before = next
	}
	if !slices.Equal(got, ids) {
		t.Fatalf("paged %v\nwant  %v", got, ids)
	}
}

// Review Focus 4: with 50,000 rows the list and last-change queries answer
// from an index. A query with a filter must SEARCH an index: a SCAN, even of
// an index, reads every row when the filter is rare. Only the unfiltered
// list scans, and its LIMIT stops it.
func TestListUsesIndex(t *testing.T) {
	_, d, _ := newStore(t)
	ctx := context.Background()
	if _, err := d.W.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50000)
		INSERT INTO changes (at, stack, kind, subject, detail)
		SELECT 1000000 + i / 3, 'stack' || (i % 25), CASE WHEN i % 100 = 0 THEN 'oom_killed' ELSE 'restarted' END, 'web', '' FROM n`); err != nil {
		t.Fatal(err)
	}
	cur := &history.Cursor{At: 1010000, ID: 30000}
	two := []history.Kind{history.Restarted, history.OOMKilled}
	one := []history.Kind{history.OOMKilled}
	list := func(q history.ListQuery) func() (string, []any) {
		return func() (string, []any) { return history.ListSQL(q) }
	}
	for _, tc := range []struct {
		name   string
		sql    func() (string, []any)
		index  string // the index the plan must use; "" for any
		search bool   // every step that reads changes is a SEARCH
	}{
		{"stack", list(history.ListQuery{Stack: "stack3"}), "changes_stack_at", true},
		{"stack cursor", list(history.ListQuery{Stack: "stack3", Before: cur}), "changes_stack_at", true},
		{"stack kinds", list(history.ListQuery{Stack: "stack3", Kinds: two}), "", true},
		{"stack kinds cursor", list(history.ListQuery{Stack: "stack3", Before: cur, Kinds: two}), "", true},
		{"all", list(history.ListQuery{}), "changes_at", false},
		{"all cursor", list(history.ListQuery{Before: cur}), "changes_at", true},
		{"kind", list(history.ListQuery{Kinds: one}), "changes_kind_at", true},
		{"kind cursor", list(history.ListQuery{Before: cur, Kinds: one}), "changes_kind_at", true},
		{"kinds", list(history.ListQuery{Kinds: two}), "changes_kind_at", true},
		{"kinds cursor", list(history.ListQuery{Before: cur, Kinds: two}), "changes_kind_at", true},
		{"last change", func() (string, []any) { return history.LastChangeSQL([]string{"stack1", "stack3", "none"}) }, "changes_stack_at", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query, args := tc.sql()
			rows, err := d.R.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			var plan []string
			for rows.Next() {
				var id, parent, notused int
				var detail string
				if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
					t.Fatal(err)
				}
				plan = append(plan, detail)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			text := strings.Join(plan, "; ")
			t.Log(text)
			if !strings.Contains(text, "INDEX "+tc.index) {
				t.Errorf("plan does not use %s: %s", tc.index, text)
			}
			if !strings.Contains(text, "SEARCH changes") {
				if tc.search {
					t.Errorf("plan never searches changes: %s", text)
				}
			}
			for _, line := range plan {
				if line == "SCAN changes" || strings.Contains(line, "TEMP B-TREE") || (tc.search && strings.HasPrefix(line, "SCAN changes")) {
					t.Errorf("plan has %q: %s", line, text)
				}
			}
		})
	}
}

func TestPrune(t *testing.T) {
	s, d, clk := newStore(t)
	now := clk.Now()
	day := 24 * time.Hour
	seed(t, d, 2, "old", now.Add(-181*day).UnixMilli())
	seed(t, d, 3, "kept", now.Add(-179*day).UnixMilli())
	if _, err := d.W.Exec(`INSERT INTO stack_fingerprints (stack, fp, updated_at) VALUES ('old', '{}', ?)`, now.Add(-400*day).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	n, err := s.Prune(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	if c := count(t, d, "stack = 'old'"); c != 0 {
		t.Fatalf("%d old rows left", c)
	}
	if c := count(t, d, "stack = 'kept'"); c != 3 {
		t.Fatalf("%d kept rows", c)
	}
	if fps := fingerprints(t, d); fps["old"] != "{}" {
		t.Fatalf("fingerprint pruned: %v", fps)
	}
}

// syncBuf is a goroutine-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// with sets source states on a snapshot (adding the source if missing).
func with(sn inventory.Snapshot, states map[string]string) inventory.Snapshot {
	for name, state := range states {
		found := false
		for i := range sn.Sources {
			if sn.Sources[i].Name == name {
				sn.Sources[i].State, found = state, true
			}
		}
		if !found {
			sn.Sources = append(sn.Sources, inventory.SourceStatus{Name: name, State: state})
		}
	}
	return sn
}

// Review I1: a stack known only from its manifest is not "gone" while the
// manifests are down; a stack that had containers still is.
func TestApplyManifestOnlyStackKept(t *testing.T) {
	s, d, clk := newStore(t)
	ok := map[string]string{inventory.NameManifests: inventory.StateOK}
	apply(t, s, with(snap(stk("shop", ctr("web", "c1", 0)), stk("notes"), stk("gone", ctr("x", "x1", 0))), ok))
	notes := fingerprints(t, d)["notes"]

	clk.Advance(time.Minute)
	if n := apply(t, s, with(snap(stk("shop", ctr("web", "c1", 0))), map[string]string{inventory.NameManifests: inventory.StateDown})); n != 1 {
		t.Fatalf("wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{})); got != "gone/stack_disappeared//" {
		t.Fatalf("changes %s", got)
	}
	fps := fingerprints(t, d)
	if _, ok := fps["gone"]; ok || fps["notes"] != notes {
		t.Fatalf("fingerprints %v", fps)
	}
	clk.Advance(time.Minute)
	if n := apply(t, s, with(snap(stk("shop", ctr("web", "c1", 0)), stk("notes")), ok)); n != 0 {
		t.Fatalf("manifests back wrote %d", n)
	}
}

// Review I2: a baseline taken while the Caddyfile or manifests are down marks
// routes or volumes unknown; when the source recovers the real lists are
// adopted without a flood of additions, and later changes record.
func TestApplyUnknownListsAdopted(t *testing.T) {
	s, d, clk := newStore(t)
	routes := []inventory.Route{{FQDN: "a.example.com", Path: "/"}, {FQDN: "b.example.com", Path: "/"}}
	vols := []inventory.Volume{{Name: "data"}, {Name: "logs"}}
	build := func(rs []inventory.Route, vs []inventory.Volume, states map[string]string) inventory.Snapshot {
		st := stk("shop", ctr("web", "c1", 0))
		st.Routes, st.Volumes = rs, vs
		return with(snap(st), states)
	}
	apply(t, s, build(nil, vols, map[string]string{inventory.NameCaddyfile: inventory.StateDown, inventory.NameManifests: inventory.StateOK}))
	if fp := fingerprints(t, d)["shop"]; !strings.Contains(fp, `"routes":[],"routes_known":false`) || !strings.Contains(fp, `"volumes_known":true`) {
		t.Fatalf("baseline fingerprint %s", fp)
	}
	clk.Advance(time.Minute)
	if n := apply(t, s, build(routes, vols, map[string]string{inventory.NameCaddyfile: inventory.StateOK, inventory.NameManifests: inventory.StateOK})); n != 0 {
		t.Fatalf("recovery wrote %d: %s", n, summary(all(t, s, history.ListQuery{})))
	}
	if fp := fingerprints(t, d)["shop"]; !strings.Contains(fp, `"routes":["a.example.com /","b.example.com /"],"routes_known":true`) {
		t.Fatalf("adopted fingerprint %s", fp)
	}
	clk.Advance(time.Minute)
	if n := apply(t, s, build(routes[:1], vols, map[string]string{inventory.NameCaddyfile: inventory.StateOK, inventory.NameManifests: inventory.StateOK})); n != 1 {
		t.Fatalf("real change wrote %d", n)
	}
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/route_removed/b.example.com //" {
		t.Fatalf("changes %s", got)
	}
}

// Stack health includes Prometheus targets, so it is carried while
// Prometheus is down; container events still record.
func TestApplyHealthCarried(t *testing.T) {
	s, d, clk := newStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0))))
	degraded := stk("shop", ctr("web", "c1", 1))
	degraded.Health = "degraded"
	clk.Advance(time.Minute)
	if n := apply(t, s, with(snap(degraded), map[string]string{inventory.NamePrometheus: inventory.StateDown})); n != 1 {
		t.Fatalf("wrote %d", n)
	}
	if fp := fingerprints(t, d)["shop"]; !strings.HasPrefix(fp, `{"health":"ok"`) {
		t.Fatalf("fingerprint %s", fp)
	}
	clk.Advance(time.Minute)
	apply(t, s, snap(degraded))
	if got := summary(all(t, s, history.ListQuery{})); got != "shop/health_changed//ok → degraded,shop/restarted/web/1 restarts" {
		t.Fatalf("changes %s", got)
	}
}

// The cap window is (at-1h, at]: a row at exactly at-1h is outside it, one
// at at-1h+1ms inside.
func TestApplyCapWindowBoundary(t *testing.T) {
	s, d, clk := newStore(t)
	apply(t, s, snap(stk("edge", ctr("web", "c1", 0)), stk("inside", ctr("web", "c2", 0))))
	at := clk.Now().UnixMilli()
	seed(t, d, 200, "edge", at-time.Hour.Milliseconds())
	seed(t, d, 200, "inside", at-time.Hour.Milliseconds()+1)
	if n := apply(t, s, snap(stk("edge", ctr("web", "c1", 1)), stk("inside", ctr("web", "c2", 1)))); n != 2 {
		t.Fatalf("wrote %d", n)
	}
	if n := count(t, d, "stack = 'edge' AND at = ?", at); n != 1 {
		t.Fatalf("edge: %d rows at %d", n, at)
	}
	if n := count(t, d, "stack = 'inside' AND at = ? AND kind = 'restarted'", at); n != 0 {
		t.Fatalf("inside: %d restarts recorded over the cap", n)
	}
	if n := count(t, d, "stack = 'inside' AND at = ? AND kind = 'suppressed' AND detail = '1 more changes suppressed'", at); n != 1 {
		t.Fatalf("inside: no suppressed row")
	}
}

// Stack appeared and disappeared are always written, whatever the caps.
func TestApplyStackEventsExempt(t *testing.T) {
	s, d, clk := newStore(t)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0))))
	at := clk.Now().UnixMilli()
	seed(t, d, 200, "shop", at)
	seed(t, d, 200, "blog", at)
	clk.Advance(time.Minute)
	if n := apply(t, s, snap(stk("blog"))); n != 2 {
		t.Fatalf("wrote %d", n)
	}
	if n := count(t, d, "kind IN ('stack_appeared', 'stack_disappeared')"); n != 2 {
		t.Fatalf("%d stack events", n)
	}
	if n := count(t, d, "kind = 'suppressed'"); n != 0 {
		t.Fatalf("%d suppressed", n)
	}
}

type obsRec struct {
	kinds      map[string]int
	suppressed int
	errs       int
}

func (o *obsRec) HistoryEvents(kind string, n int) { o.kinds[kind] += n }
func (o *obsRec) HistorySuppressed(n int)          { o.suppressed += n }
func (o *obsRec) HistoryApplyError()               { o.errs++ }

// The observer hears each written kind, the dropped count and a failed apply,
// and nothing for a baseline or a skipped build.
func TestObserver(t *testing.T) {
	s, d, clk := newStore(t)
	o := &obsRec{kinds: map[string]int{}}
	s.SetObserver(o)
	apply(t, s, snap(stk("shop", ctr("web", "c1", 0))))
	if len(o.kinds) != 0 {
		t.Fatalf("baseline reported %v", o.kinds)
	}
	clk.Advance(time.Minute)
	cs := []inventory.Container{ctr("web", "c1", 0)}
	for i := range 80 {
		cs = append(cs, ctr(fmt.Sprintf("w%02d", i), fmt.Sprintf("n%02d", i), 0))
	}
	apply(t, s, snap(stk("shop", cs...)))
	if o.kinds[string(history.ContainerCreated)] != 50 || o.kinds[string(history.Suppressed)] != 1 || o.suppressed != 30 {
		t.Fatalf("reported %v, suppressed %d", o.kinds, o.suppressed)
	}
	_ = d.Close()
	if _, err := s.Apply(context.Background(), snap(stk("shop"))); err == nil || o.errs != 1 {
		t.Fatalf("closed database: %v, %d errors reported", err, o.errs)
	}
}
