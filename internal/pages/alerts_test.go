package pages_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/pages"
	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/prom"
	"github.com/Battleroid/lookout/internal/web"
)

type fakeAM struct {
	s   []alertmanager.Silence
	err error
}

func (f fakeAM) Silences(context.Context) ([]alertmanager.Silence, error) { return f.s, f.err }

type fakeRules struct {
	r   []prom.Rule
	err error
}

func (f fakeRules) Rules(context.Context) ([]prom.Rule, error) { return f.r, f.err }

func alertsRouter(t *testing.T, snap inventory.Snapshot, am pages.SilenceSource, pr pages.RuleSource) *web.Router {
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
	pages.New(pages.Deps{Render: rd, Errors: errs, Inv: inv, Silences: am, Rules: pr}).Register(rt)
	return rt
}

func eq(name, v string) alertmanager.Matcher {
	return alertmanager.Matcher{Name: name, Value: v, IsEqual: true}
}
func re(name, v string) alertmanager.Matcher {
	return alertmanager.Matcher{Name: name, Value: v, IsRegex: true, IsEqual: true}
}
func silence(id string, ms ...alertmanager.Matcher) alertmanager.Silence {
	return alertmanager.Silence{ID: id, State: "active", Matchers: ms, EndsAt: time.Now().Add(time.Hour)}
}

func stackOf(name string, containers ...string) inventory.Stack {
	st := inventory.Stack{Name: name}
	for _, c := range containers {
		st.Containers = append(st.Containers, inventory.Container{Name: c})
	}
	return st
}

func TestSilenceMatching(t *testing.T) {
	shop := stackOf("shop", "shop-api")
	wiki := stackOf("wiki", "wiki-web")
	matches := func(s alertmanager.Silence, st inventory.Stack) bool {
		return len(pages.StackAlerts(st, []alertmanager.Silence{s}, nil).Silences) == 1
	}
	for _, tc := range []struct {
		name       string
		s          alertmanager.Silence
		shop, wiki bool
	}{
		{"project", silence("a", eq("compose_project", "shop")), true, false},
		{"container", silence("b", eq("container", "shop-api")), true, false},
		{"name", silence("c", eq("name", "wiki-web")), false, true},
		{"regex project", silence("d", re("compose_project", "sh.*")), true, false},
		{"regex is anchored", silence("e", re("compose_project", "sho")), false, false},
		{"regex alternation anchored", silence("f", re("container", "x|shop-api")), true, false},
		{"match everything", silence("g", re("container", ".*")), true, true},
		{"bad regex ignored", silence("h", re("container", "(")), false, false},
		{"too long ignored", silence("i", re("container", strings.Repeat("a", 1001))), false, false},
		{"negative ignored", silence("j", alertmanager.Matcher{Name: "compose_project", Value: "shop"}), false, false},
		{"other label", silence("k", eq("job", "shop")), false, false},
		{"expired", alertmanager.Silence{ID: "l", State: "expired", Matchers: []alertmanager.Matcher{eq("compose_project", "shop")}}, false, false},
	} {
		if got := matches(tc.s, shop); got != tc.shop {
			t.Errorf("%s: shop = %v", tc.name, got)
		}
		if got := matches(tc.s, wiki); got != tc.wiki {
			t.Errorf("%s: wiki = %v", tc.name, got)
		}
	}
	// A match-everything silence is counted by /alerts: it names every stack.
	snap := inventory.Snapshot{Stacks: []inventory.Stack{shop, wiki}}
	v := pages.HostAlerts(snap, []alertmanager.Silence{silence("g", re("container", ".*")), silence("z", eq("job", "x"))}, nil)
	for _, r := range v.Silences {
		if r.ID == "g" && len(r.Stacks) != 2 {
			t.Errorf("match-all stacks = %v", r.Stacks)
		}
		if r.ID == "z" && len(r.Stacks) != 0 {
			t.Errorf("host silence stacks = %v", r.Stacks)
		}
	}
}

func TestRuleMatching(t *testing.T) {
	st := stackOf("shop", "shop-api")
	st.Targets = []inventory.MetricTarget{{Job: "shop-exporter"}}
	rules := []prom.Rule{
		{Name: "label", Labels: map[string]string{"compose_project": "shop"}},
		{Name: "project", Expr: `up{compose_project="shop"} == 0`},
		{Name: "container", Expr: `rate(x{container="shop-api"}[5m])`},
		{Name: "name", Expr: `x{name="shop-api"}`},
		{Name: "job", Expr: `up{job="shop-exporter"} == 0`},
		{Name: "near", Expr: `up{compose_project="shop2"} == 0`},
		{Name: "near container", Expr: `x{container="shop-api2"}`},
		{Name: "label near", Labels: map[string]string{"compose_project": "shop2"}},
		{Name: "unrelated", Expr: `up == 0`},
	}
	var got []string
	for _, r := range pages.StackAlerts(st, nil, rules).Rules {
		got = append(got, r.Name)
	}
	want := "container,job,label,name,project"
	if g := strings.Join(sortedCopy(got), ","); g != want {
		t.Errorf("rules = %s, want %s", g, want)
	}
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func alertSnap() inventory.Snapshot {
	hostile := `<img src=x onerror=alert(1)>`
	st := stackOf("shop", "shop-api")
	st.Alerts = []inventory.Alert{
		{Name: "Down", Severity: "critical", State: "active", Annotations: map[string]string{"summary": hostile}, StartsAt: time.Now()},
		{Name: "Quiet", State: "active", SilencedBy: []string{"s1"}},
		{Name: "Inh", State: "suppressed", InhibitedBy: []string{"x"}},
	}
	return inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{st},
		HostAlerts: []inventory.Alert{{Name: "DiskFull", State: "active", Severity: "warning"}}}
}

func TestAlertsHostileText(t *testing.T) {
	hostile := `<img src=x>`
	long := strings.Repeat("é", 1000)
	sil := silence("s1", eq("compose_project", "shop"))
	sil.CreatedBy, sil.Comment = hostile, hostile+strings.Repeat("c", 300)
	rt := alertsRouter(t, alertSnap(), fakeAM{s: []alertmanager.Silence{sil}},
		fakeRules{r: []prom.Rule{{Group: "g", Name: hostile, Expr: `compose_project="shop"` + long, Labels: nil}}})
	for _, path := range []string{"/stacks/shop", "/alerts"} {
		rec := get(rt, path)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		if strings.Contains(body, "<img") {
			t.Errorf("%s: unescaped markup", path)
		}
		if !strings.Contains(body, "&lt;img") {
			t.Errorf("%s: hostile text missing", path)
		}
		cut := `>compose_project=&#34;shop&#34;` + strings.Repeat("é", 400-len(`compose_project="shop"`)) + "…<"
		if !strings.Contains(body, cut) {
			t.Errorf("%s: expression not cut to 400 runes", path)
		}
		if !strings.Contains(body, `title="compose_project=&#34;shop&#34;`+long) {
			t.Errorf("%s: full expression not in title", path)
		}
		if !strings.Contains(body, `&gt;`+strings.Repeat("c", 200-len(hostile))+"…<") {
			t.Errorf("%s: comment not cut to 200 runes", path)
		}
	}
	v := pages.StackAlerts(stackOf("shop"), []alertmanager.Silence{sil}, []prom.Rule{{Labels: map[string]string{"compose_project": "shop"}, Expr: long}})
	if n := len([]rune(v.Rules[0].ExprShort)); n != 401 {
		t.Errorf("ExprShort runes = %d, want 400 plus the mark", n)
	}
	if n := len([]rune(v.Silences[0].Comment)); n != 201 {
		t.Errorf("Comment runes = %d", n)
	}
}

func TestAlertsDegraded(t *testing.T) {
	snap := alertSnap()
	for _, tc := range []struct {
		name string
		am   pages.SilenceSource
		pr   pages.RuleSource
	}{
		{"am down", fakeAM{err: errors.New("boom")}, fakeRules{}},
		{"prom down", fakeAM{}, fakeRules{err: errors.New("boom")}},
	} {
		rt := alertsRouter(t, snap, tc.am, tc.pr)
		for _, path := range []string{"/stacks/shop", "/alerts"} {
			rec := get(rt, path)
			if rec.Code != 200 {
				t.Fatalf("%s %s: %d", tc.name, path, rec.Code)
			}
			if n := strings.Count(rec.Body.String(), "Source unavailable"); n != 1 {
				t.Errorf("%s %s: %d notices, want 1", tc.name, path, n)
			}
		}
	}
	// Each section answers for its own source: the healthy, empty one keeps its EmptyState.
	body := get(alertsRouter(t, snap, fakeAM{}, fakeRules{err: errors.New("boom")}), "/alerts").Body.String()
	if !strings.Contains(body, "No active silences.") || !strings.Contains(body, "Prometheus is unavailable") || strings.Contains(body, "Prometheus has no rules.") {
		t.Errorf("prom down: silences EmptyState or rules notice missing")
	}
	body = get(alertsRouter(t, snap, fakeAM{err: errors.New("boom")}, fakeRules{}), "/alerts").Body.String()
	if !strings.Contains(body, "Prometheus has no rules.") || !strings.Contains(body, "Alertmanager is unavailable") || strings.Contains(body, "No active silences.") {
		t.Errorf("am down: rules EmptyState or silences notice missing")
	}
	// Unconfigured sources say so and give no notice.
	body = get(alertsRouter(t, snap, nil, nil), "/alerts").Body.String()
	if strings.Contains(body, "Source unavailable") || !strings.Contains(body, "Alertmanager isn&#39;t configured.") || !strings.Contains(body, "Prometheus isn&#39;t configured.") {
		t.Errorf("unconfigured sources not reported")
	}
}

func TestAlertsPages(t *testing.T) {
	rt := alertsRouter(t, alertSnap(), fakeAM{s: []alertmanager.Silence{silence("s1", eq("job", "x"))}}, fakeRules{})
	body := get(rt, "/alerts").Body.String()
	for _, want := range []string{"DiskFull", ">Down<", ">Quiet<", ">Inh<", `href="/stacks/shop"`, "host"} {
		if !strings.Contains(body, want) {
			t.Errorf("/alerts lacks %q", want)
		}
	}
	stack := get(rt, "/stacks/shop").Body.String()
	if !strings.Contains(stack, `id="tab-alerts"`) || !strings.Contains(stack, `id="panel-alerts"`) {
		t.Errorf("no Alerts tab")
	}
	if strings.Contains(get(rt, "/stacks/_unmanaged").Body.String(), "tab-alerts") {
		t.Errorf("_unmanaged has an Alerts tab")
	}
}

func TestAlertsNav(t *testing.T) {
	rt := alertsRouter(t, alertSnap(), nil, nil)
	// shop's Down and the host's DiskFull fire; the silenced and inhibited do not.
	if body := get(rt, "/"); !strings.Contains(body.Body.String(), `Alerts<span class="pb-count">2</span>`) {
		t.Errorf("nav lacks the count of 2")
	}
	quiet := inventory.Snapshot{BuiltAt: time.Now(), Stacks: []inventory.Stack{stackOf("shop")}}
	body := get(alertsRouter(t, quiet, nil, nil), "/").Body.String()
	if !strings.Contains(body, `href="/alerts"`) || strings.Contains(body, `Alerts<span class="pb-count">`) {
		t.Errorf("nav shows a count for zero firing")
	}
}

func TestSilenceWithoutIsEqualMatches(t *testing.T) {
	var m alertmanager.Matcher
	if err := json.Unmarshal([]byte(`{"name":"compose_project","value":"shop","isRegex":false}`), &m); err != nil || !m.IsEqual {
		t.Fatalf("decoded %+v, %v", m, err)
	}
	v := pages.StackAlerts(stackOf("shop"), []alertmanager.Silence{silence("old", m)}, nil)
	if len(v.Silences) != 1 || v.Silences[0].Matchers != `compose_project="shop"` {
		t.Errorf("silences = %+v", v.Silences)
	}
}
