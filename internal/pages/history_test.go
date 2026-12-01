package pages_test

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/web"
)

var histNow = time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)

type seedRow struct {
	at                           time.Time
	stack, kind, subject, detail string
}

func histDB(t *testing.T) *db.DB {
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

func seedChanges(t *testing.T, d *db.DB, rows ...seedRow) {
	t.Helper()
	err := d.Tx(context.Background(), func(tx *sql.Tx) error {
		for _, r := range rows {
			if _, err := tx.Exec(`INSERT INTO changes (at, stack, kind, subject, detail) VALUES (?, ?, ?, ?, ?)`,
				db.Millis(r.at), r.stack, r.kind, r.subject, r.detail); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func histRouter(t *testing.T, snap inventory.Snapshot, st *history.Store) *web.Router {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	assets, err := web.NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := web.NewRenderer(assets, log)
	if err != nil {
		t.Fatal(err)
	}
	inv := snapInv{snap}
	rd.SetNav(pages.NavFunc(inv))
	errs := &web.ErrorPages{R: rd}
	rt := web.NewRouter(log, "", false, web.RouterOptions{CSRF: web.NewCSRF([]byte(strings.Repeat("k", 32)))})
	rt.SetErrorPages(errs)
	rt.SetAuthenticator(authn{p: &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1"}})
	pg := pages.New(pages.Deps{Render: rd, Errors: errs, Inv: inv, History: st})
	pg.SetNow(func() time.Time { return histNow })
	pg.Register(rt)
	return rt
}

func histSnap() inventory.Snapshot {
	return inventory.Snapshot{BuiltAt: histNow, Stacks: []inventory.Stack{{Name: "shop", Health: "ok"}, {Name: "wiki", Health: "ok"}}}
}

func historyEnv(t *testing.T, rows ...seedRow) (*web.Router, *db.DB) {
	t.Helper()
	d := histDB(t)
	seedChanges(t, d, rows...)
	return histRouter(t, histSnap(), history.NewStore(d, nil, nil)), d
}

func TestHistoryTab(t *testing.T) {
	rt, _ := historyEnv(t,
		seedRow{histNow.Add(-time.Hour), "shop", "restarted", "shop-api", "3 restarts"},
		seedRow{histNow.Add(-2 * time.Hour), "shop", "oom_killed", "shop-db", ""},
		seedRow{histNow.Add(-26 * time.Hour), "shop", "health_changed", "shop-api", "healthy → unhealthy"},
		seedRow{histNow.Add(-27 * time.Hour), "shop", "health_changed", "shop-api", "unhealthy → healthy"},
		seedRow{histNow.Add(-5 * 24 * time.Hour), "shop", "container_recreated", "shop-web", ""},
		seedRow{histNow.Add(-5 * 24 * time.Hour), "shop", "stack_appeared", "", ""},
		seedRow{histNow.Add(-time.Hour), "wiki", "restarted", "wiki-web", "9 restarts"},
		seedRow{histNow.Add(-time.Hour), "shop", "volume_added", `<b>x</b>`, ""},
	)
	rec := get(rt, "/stacks/shop")
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, want := range []string{
		`id="tab-history"`, `id="panel-history"`,
		`<li class="pb-timeline__day">Today</li>`, `<li class="pb-timeline__day">Yesterday</li>`, `<li class="pb-timeline__day">Fri 27 Nov 2026</li>`,
		`<b>shop-api</b> restarted`, `<p class="pb-event__body">3 restarts</p>`, `<b>shop-web</b> was recreated`, `Stack <b>shop</b> appeared`,
		`Volume <b>&lt;b&gt;x&lt;/b&gt;</b> added`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "wiki-web") || strings.Contains(body, "9 restarts") {
		t.Error("another stack's event is on the tab")
	}
	if strings.Contains(body, "<b>x</b>") {
		t.Error("subject not escaped")
	}
	if strings.Contains(body, "oom_killed") {
		t.Error("kind name leaked into the page")
	}
	// Tab order: History follows Alerts, and precedes Networks.
	if a, h, n := strings.Index(body, `id="tab-alerts"`), strings.Index(body, `id="tab-history"`), strings.Index(body, `id="tab-networks"`); a >= h || h >= n {
		t.Errorf("tab order alerts %d history %d networks %d", a, h, n)
	}
	// Newest first within the page, and the colours by kind.
	li := regexp.MustCompile(`<li class="pb-event"( data-status="(\w+)")?>.*?<p class="pb-event__title">(.*?)</p>`)
	var got []string
	for _, m := range li.FindAllStringSubmatch(body, -1) {
		got = append(got, m[2]+" "+m[3])
	}
	want := []string{
		"info Volume <b>&lt;b&gt;x&lt;/b&gt;</b> added",
		"warn <b>shop-api</b> restarted",
		"down <b>shop-db</b> was killed for running out of memory",
		"warn <b>shop-api</b> health changed",
		"ok <b>shop-api</b> health changed",
		"info Stack <b>shop</b> appeared",
		"info <b>shop-web</b> was recreated",
	}
	if len(got) != len(want) {
		t.Fatalf("events:\n%s", strings.Join(got, "\n"))
	}
	// Equal timestamps order by id descending: the volume row has the highest id of the first hour.
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d: %q, want %q", i, got[i], want[i])
		}
	}
	if strings.Contains(body, "Older changes") {
		t.Error("an Older link on a single page")
	}
}

func TestHistoryStatuses(t *testing.T) {
	rows := []seedRow{
		{histNow, "shop", "container_removed", "a", ""},
		{histNow, "shop", "stack_disappeared", "", ""},
		{histNow, "shop", "health_changed", "", "ok → down"},
		{histNow, "shop", "health_changed", "c1", "unhealthy → running"},
		{histNow, "shop", "health_changed", "c2", "running → restarting"},
		{histNow, "shop", "health_changed", "c3", "running → paused"},
		{histNow, "shop", "health_changed", "c4", "ok → degraded"},
		{histNow, "shop", "restarted", "c5", "<img src=x onerror=alert(1)>"},
		{histNow, "shop", "image_changed", "a", "x → y"},
	}
	rt, _ := historyEnv(t, rows...)
	body := get(rt, "/stacks/shop").Body.String()
	if strings.Contains(body, "<img") || !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Error("detail not escaped")
	}
	title := func(status, text string) string {
		return `data-status="` + status + `"><span class="pb-event__mark"><span class="pb-icon pb-icon--status-` + status + `"></span></span><p class="pb-event__title">` + text
	}
	for _, want := range []string{
		title("ok", "<b>c1</b> health changed"), title("warn", "<b>c2</b> health changed"),
		title("info", "<b>c3</b> health changed"), title("warn", "<b>c4</b> health changed"),
		`data-status="info"><span class="pb-event__mark"><span class="pb-icon pb-icon--status-info"></span></span><p class="pb-event__title"><b>a</b> image changed`,
		`data-status="warn"><span class="pb-event__mark"><span class="pb-icon pb-icon--status-warn"></span></span><p class="pb-event__title">Stack <b>shop</b> health changed`,
		`data-status="down"><span class="pb-event__mark"><span class="pb-icon pb-icon--status-down"></span></span><p class="pb-event__title">Stack <b>shop</b> disappeared`,
		`data-status="down"><span class="pb-event__mark"><span class="pb-icon pb-icon--status-down"></span></span><p class="pb-event__title"><b>a</b> was removed`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestHistoryTabEmptyAndUnmanaged(t *testing.T) {
	rt, _ := historyEnv(t)
	for _, p := range []string{"/stacks/shop", "/changes", "/changes?kind=restarted"} {
		b := get(rt, p).Body.String()
		if !strings.Contains(b, `<h2 class="pb-empty__title">No changes`) || strings.Contains(b, `<h3 class="pb-empty__title">No changes`) {
			t.Errorf("%s: empty state heading is not h2", p)
		}
	}
	body := get(rt, "/stacks/shop").Body.String()
	if !strings.Contains(body, "No changes recorded yet") || !strings.Contains(body, "Changes appear here as stacks are deployed and restarted.") {
		t.Errorf("no empty state:\n%s", body)
	}
	snap := histSnap()
	snap.Stacks = append(snap.Stacks, inventory.Stack{Name: inventory.UnmanagedStack})
	rt = histRouter(t, snap, nil)
	if body := get(rt, "/stacks/_unmanaged").Body.String(); strings.Contains(body, "tab-history") {
		t.Error("_unmanaged has a History tab")
	}
}

func changesPaths(body string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`<b>(?:<a [^>]*>)?([^<]*)`).FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestChangesPage(t *testing.T) {
	var rows []seedRow
	for i := range 130 {
		stack := []string{"shop", "wiki"}[i%2]
		kind := "restarted"
		if i%5 == 0 {
			kind = "container_created"
		}
		rows = append(rows, seedRow{histNow.Add(-time.Duration(i) * time.Minute), stack, kind, fmt.Sprintf("c%03d", i), ""})
	}
	rt, _ := historyEnv(t, rows...)
	body := get(rt, "/changes").Body.String()
	if !strings.Contains(body, `href="/stacks/shop"`) || !strings.Contains(body, `href="/stacks/wiki"`) {
		t.Error("no stack links")
	}
	if !strings.Contains(body, `aria-current="page"`) || !strings.Contains(body, `href="/changes"`) {
		t.Error("no Changes nav item")
	}
	first := changesPaths(body)
	if len(first) != 100 {
		t.Fatalf("%d events on the first page", len(first))
	}
	m := regexp.MustCompile(`<a class="pb-link" href="([^"]*)">Older changes</a>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no Older changes link")
	}
	href := strings.ReplaceAll(m[1], "&amp;", "&")
	rest := changesPaths(get(rt, href).Body.String())
	if len(rest) != 30 {
		t.Fatalf("%d events on the second page", len(rest))
	}
	seen := map[string]bool{}
	for _, c := range append(first, rest...) {
		if seen[c] {
			t.Errorf("%s on both pages", c)
		}
		seen[c] = true
	}
	if rec := get(rt, href); strings.Contains(rec.Body.String(), "Older changes") {
		t.Error("an Older link on the last page")
	}

	// A kind filter, repeated, is kept by the Older link.
	body = get(rt, "/changes?kind=container_created&kind=volume_added&stack=shop").Body.String()
	for _, c := range changesPaths(body) {
		n := 0
		fmt.Sscanf(c, "c%d", &n)
		if n%5 != 0 || n%2 != 0 {
			t.Errorf("%s does not match the filter", c)
		}
	}
	if !strings.Contains(body, `checked`) {
		t.Error("filter not shown as checked")
	}
	body = get(rt, "/changes?kind=container_created&kind=volume_added").Body.String()
	m = regexp.MustCompile(`href="([^"]*)">Older changes`).FindStringSubmatch(body)
	if m != nil {
		t.Errorf("26 matching events fit on one page, got link %q", m[1])
	}
	body = get(rt, "/changes?kind=restarted&kind=container_created").Body.String()
	m = regexp.MustCompile(`href="([^"]*)">Older changes`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no Older link")
	}
	u, err := url.Parse(strings.ReplaceAll(m[1], "&amp;", "&"))
	if err != nil || strings.Join(u.Query()["kind"], ",") != "container_created,restarted" && strings.Join(u.Query()["kind"], ",") != "restarted,container_created" || u.Query().Get("before") == "" {
		t.Errorf("Older link %q", m[1])
	}
}

// Review M5: on /changes a stack name links to its page only while the stack
// is in the snapshot; a gone stack's name is plain bold text, not a 404 link.
func TestChangesLinksOnlyCurrentStacks(t *testing.T) {
	rt, _ := historyEnv(t,
		seedRow{histNow.Add(-time.Hour), "blog", "stack_disappeared", "", ""},
		seedRow{histNow.Add(-2 * time.Hour), "blog", "restarted", "blog-web", "2 restarts"},
		seedRow{histNow.Add(-3 * time.Hour), "shop", "stack_appeared", "", ""},
		seedRow{histNow.Add(-4 * time.Hour), "wiki", "restarted", "wiki-web", "1 restarts"},
	)
	body := get(rt, "/changes").Body.String()
	for _, want := range []string{
		`Stack <b>blog</b> disappeared`, `<b>blog-web</b> restarted in <b>blog</b></p>`,
		`Stack <b><a class="pb-link" href="/stacks/shop">shop</a></b> appeared`,
		`<b>wiki-web</b> restarted in <a class="pb-link" href="/stacks/wiki">wiki</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `href="/stacks/blog"`) {
		t.Error("a link to the gone stack blog")
	}
	// The stack filter's heading too.
	body = get(rt, "/changes?stack=blog").Body.String()
	if !strings.Contains(body, `Showing changes for <b>blog</b>.`) || strings.Contains(body, `href="/stacks/blog"`) {
		t.Error("the filter heading links the gone stack blog")
	}
	if body = get(rt, "/changes?stack=shop").Body.String(); !strings.Contains(body, `Showing changes for <a class="pb-link" href="/stacks/shop">shop</a>.`) {
		t.Error("the filter heading does not link the current stack shop")
	}
}

func TestChangesBadParams(t *testing.T) {
	rt, _ := historyEnv(t)
	for _, q := range []string{
		"kind=nope", "kind=restarted&kind=", "before=abc", "before=1-", "before=01-2", "before=1-2&before=3-4",
		"stack=Bad%20Stack", "stack=", "stack=a&stack=b", "stack=_unmanaged", "stack=../x",
	} {
		rec := get(rt, "/changes?"+q)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "That filter isn&#39;t valid.") {
			t.Errorf("%s: %d %q", q, rec.Code, rec.Body.String())
		}
	}
	// A stack that no longer exists is fine.
	if rec := get(rt, "/changes?stack=gone"); rec.Code != 200 {
		t.Errorf("stack=gone: %d", rec.Code)
	}
}

func TestLastChangeColumn(t *testing.T) {
	rt, d := historyEnv(t,
		seedRow{histNow.Add(-time.Hour), "shop", "restarted", "a", ""},
		seedRow{histNow.Add(-3 * time.Hour), "shop", "restarted", "a", ""},
	)
	row := func(body, stack string) string {
		m := regexp.MustCompile(`(?s)<tr>\s*<td class="pb-table__name"><a class="pb-link" href="/stacks/` + stack + `">.*?</tr>`).FindString(body)
		if m == "" {
			t.Fatalf("no row for %s", stack)
		}
		return m
	}
	body := get(rt, "/").Body.String()
	if !strings.Contains(body, "<th>Last change</th>") {
		t.Error("no column")
	}
	if r := row(body, "shop"); !strings.Contains(r, `datetime="2026-12-02T14:00:00Z"`) {
		t.Errorf("shop row: %s", r)
	}
	if r := row(body, "wiki"); !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(r), "</tr>")), "<td>—</td>") {
		t.Errorf("wiki row: %s", r)
	}

	// A failing query shows dashes and no notice; the page is still a 200.
	_ = d.Close()
	rec := get(rt, "/")
	body = rec.Body.String()
	if rec.Code != 200 || strings.Contains(body, "History isn") || strings.Contains(row(body, "shop"), "datetime=") {
		t.Errorf("db error: %d", rec.Code)
	}
	if !strings.Contains(row(body, "shop"), "<td>—</td>") {
		t.Error("no dash")
	}
}

func TestHistoryDBError(t *testing.T) {
	rt, d := historyEnv(t, seedRow{histNow, "shop", "restarted", "a", ""})
	_ = d.Close()
	for _, p := range []string{"/stacks/shop", "/changes"} {
		rec := get(rt, p)
		body := rec.Body.String()
		if rec.Code != 200 || !strings.Contains(body, "History isn&#39;t available") || strings.Contains(body, `class="pb-timeline"`) {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func TestHistoryOff(t *testing.T) {
	rt := histRouter(t, histSnap(), nil)
	for _, p := range []string{"/stacks/shop", "/changes"} {
		rec := get(rt, p)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "History isn&#39;t available") {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if body := get(rt, "/").Body.String(); !strings.Contains(body, "<td>—</td>") {
		t.Error("no dashes without a store")
	}
}

func TestChangesNeedsSignIn(t *testing.T) {
	rt := newRouter(t, histSnap(), false)
	rec := httptest.NewRecorder()
	rt.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/changes", nil))
	if rec.Code != http.StatusSeeOther {
		t.Errorf("signed out: %d", rec.Code)
	}
}
