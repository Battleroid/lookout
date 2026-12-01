package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/readings"
)

func TestRenderFailureIsLogged(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	rd, err := NewRenderer(a, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	rd.Page(rec, httptest.NewRequest("GET", "/", nil), 200, "nope/missing", View{})
	if rec.Code != 500 {
		t.Fatalf("status %d, want 500", rec.Code)
	}
	out := buf.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "nope/missing") {
		t.Errorf("log lacks the page: %q", out)
	}
}

// The shared partials render the states the pages need, with the kit's
// markup and no inline code.
func TestPartials(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := NewRenderer(a, discard())
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, data any) string {
		t.Helper()
		var b strings.Builder
		if err := rd.pages["pages/loading"].ExecuteTemplate(&b, name, data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return b.String()
	}
	ct := func(state, health string, code int) inventory.Container {
		return inventory.Container{State: state, Health: health, ExitCode: code}
	}
	for _, tc := range []struct{ name, got, want string }{
		{"health ok", run("health.badge", "ok"), `data-status="ok"><span class="pb-icon"></span>healthy`},
		{"health degraded", run("health.badge", "degraded"), `data-status="warn"`},
		{"health down", run("health.badge", "down"), `data-status="down"`},
		{"health empty", run("health.badge", "empty"), `data-status="paused"><span class="pb-icon"></span>no containers`},
		{"running", run("state.badge", ct("running", "healthy", 0)), `data-status="ok"><span class="pb-icon"></span>running`},
		{"running, no check", run("state.badge", ct("running", "", 0)), `data-status="ok"`},
		{"starting", run("state.badge", ct("running", "starting", 0)), `data-status="info"><span class="pb-icon"></span>starting`},
		{"unhealthy", run("state.badge", ct("running", "unhealthy", 0)), `data-status="down"><span class="pb-icon"></span>unhealthy`},
		{"restarting", run("state.badge", ct("restarting", "", 0)), `data-status="warn"`},
		{"exited 0", run("state.badge", ct("exited", "", 0)), `data-status="paused"><span class="pb-icon"></span>exited 0`},
		{"exited 137", run("state.badge", ct("exited", "", 137)), `data-status="down"><span class="pb-icon"></span>exited 137`},
		{"paused", run("state.badge", ct("paused", "", 0)), `data-status="paused"><span class="pb-icon"></span>paused`},
		{"other", run("state.badge", ct("created", "", 0)), `data-status="unknown"><span class="pb-icon"></span>created`},
		{"public", run("exposure.pill", "public"), `pb-pill--yellow`},
		{"basic auth", run("exposure.pill", "basic_auth_external"), `pb-pill--mint">basic auth`},
		{"lan", run("exposure.pill", "lan_only"), `<span class="pb-pill">lan only`},
		{"exposure other", run("exposure.pill", "x"), `<span class="pb-pill">unknown`},
		{"probe up", run("probe.badge", "up"), `data-status="ok"`},
		{"probe down", run("probe.badge", "down"), `data-status="down"`},
		{"probe unknown", run("probe.badge", ""), `data-status="unknown"`},
		{"metric", run("spark.metric", map[string]any{"Value": "1.5 GiB", "Series": readings.Series{Points: []float64{0, 1}}}), `pb-spark--sm" width="64" height="20" viewBox="0 0 64 20" aria-hidden="true"><path d="M0.0 20.0 L64.0 0.0"/>`},
		{"reltime", run("reltime", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)), `<time class="pb-reltime" datetime="2026-01-02T03:04:05Z">2026-01-02 03:04 UTC</time>`},
		{"reltime zero", run("reltime", time.Time{}), `—`},
		{"crumbs", run("crumbs", []struct{ Label, Href string }{{"Stacks", "/"}, {"shop", ""}}), `<li><a href="/">Stacks</a></li><li><span aria-current="page">shop</span></li>`},
	} {
		if !strings.Contains(tc.got, tc.want) {
			t.Errorf("%s: %q lacks %q", tc.name, tc.got, tc.want)
		}
	}
	// No sparkline without a line, and user text is escaped.
	if got := run("spark.metric", map[string]any{"Value": "—", "Series": readings.Series{}}); strings.Contains(got, "<svg") {
		t.Errorf("empty series drew an svg: %s", got)
	}
	if got := run("state.badge", ct("<b>x", "", 0)); strings.Contains(got, "<b>") {
		t.Errorf("state not escaped: %s", got)
	}
}

// Review M7: the firing count and the command palette are for a full
// principal only. A session that must still set up two-factor or change its
// password sees neither (its /api/search would answer 403), and no auth page
// has them.
func TestNavAndPaletteNeedFullPrincipal(t *testing.T) {
	a, err := NewAssets()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := NewRenderer(a, discard())
	if err != nil {
		t.Fatal(err)
	}
	rd.SetNav(func() Nav { return Nav{Firing: 3} })
	render := func(page string, p *auth.Principal) string {
		t.Helper()
		r := httptest.NewRequest("GET", "/", nil)
		r = r.WithContext(auth.WithPrincipal(context.Background(), p))
		rec := httptest.NewRecorder()
		rd.Page(rec, r, 200, page, View{Path: "/"})
		if rec.Code != 200 {
			t.Fatalf("%s: status %d", page, rec.Code)
		}
		return rec.Body.String()
	}
	palette := []string{`data-cmd-src="/api/search"`, `data-pb-open="#cmd"`, `id="cmd"`, `class="pb-count"`}
	full := render("pages/loading", &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1"})
	for _, want := range palette {
		if !strings.Contains(full, want) {
			t.Errorf("full principal: no %s", want)
		}
	}
	for name, body := range map[string]string{
		"mfa pending":     render("pages/loading", &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1", MustEnrollMFA: true}),
		"password change": render("pages/loading", &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1", MustChangePassword: true}),
		"auth page":       render("core/notfound", &auth.Principal{Username: "ann", Role: auth.RoleReader, SessionID: "s1"}),
	} {
		for _, bad := range palette {
			if strings.Contains(body, bad) {
				t.Errorf("%s: has %s", name, bad)
			}
		}
	}
}
