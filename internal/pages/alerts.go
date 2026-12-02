package pages

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/sources/alertmanager"
	"github.com/Battleroid/lookout/internal/sources/prom"
	"github.com/Battleroid/lookout/internal/web"
)

// Limits on operator text and lists. Text over a limit is cut on a rune
// boundary and ends in "…"; the full text goes in the element's title.
const (
	maxExprRunes     = 400
	maxCommentRunes  = 200
	maxMatchersRunes = 400
	maxSilenceRegex  = 1000 // bytes; a longer regex never matches
	maxHostRules     = 200  // rules /alerts lists
	alertsCacheTTL   = 15 * time.Second
	alertsTimeout    = 5 * time.Second
)

// Fixed notice texts, one per failed source.
const (
	noticeSilencesDown = "Alertmanager is unavailable, so silences are not shown."
	noticeRulesDown    = "Prometheus is unavailable, so rules are not shown."
)

// SilenceSource lists Alertmanager silences. *alertmanager.Client is one.
type SilenceSource interface {
	Silences(ctx context.Context) ([]alertmanager.Silence, error)
}

// RuleSource lists Prometheus rules. *prom.Client is one.
type RuleSource interface {
	Rules(ctx context.Context) ([]prom.Rule, error)
}

// SilenceRow is one active silence. Comment is cut to 200 runes and
// CommentFull is the whole text, for a title. Stacks are the stacks it
// matches; none means it concerns the host.
type SilenceRow struct {
	ID, Matchers, CreatedBy string
	Comment, CommentFull    string
	// MatchersFull and CreatedByFull are the whole text, for a title.
	MatchersFull, CreatedByFull string
	EndsAt                      time.Time
	Stacks                      []string
}

// RuleRow is one Prometheus rule. ExprShort is Expr cut to 400 runes.
// Stacks are the stacks it references.
type RuleRow struct {
	Group, Name, State, Health string
	Expr, ExprShort            string
	Stacks                     []string
}

// AlertsView is the Alerts tab and the /alerts page.
type AlertsView struct {
	Firing, Silenced []AlertRow // Silenced: silenced or inhibited
	Silences         []SilenceRow
	Rules            []RuleRow
	RulesMore        int      // rules left out of Rules, on /alerts
	Notices          []string // fixed text per failed source
	// SilencesErr and RulesErr say that source failed; its section then
	// shows a Notice instead of its list or EmptyState.
	SilencesErr, RulesErr bool
	// AMOff and PromOff say Alertmanager or Prometheus is not configured:
	// the section then says so instead of "none".
	AMOff, PromOff bool
}

// alertsData is what a lookup of silences and rules gave. A nil source
// leaves its list empty and its Off flag set; a failed one sets its Err.
type alertsData struct {
	Silences              []alertmanager.Silence
	SilencesErr           error
	Rules                 []prom.Rule
	RulesErr              error
	SilencesOff, RulesOff bool
}

// StackAlerts is the Alerts tab of one stack.
func StackAlerts(st inventory.Stack, sil []alertmanager.Silence, rules []prom.Rule) AlertsView {
	v := AlertsView{Firing: firingOf(st.Name, st.Alerts), Silenced: silencedOf(st.Name, st.Alerts)}
	sortAlerts(v.Firing)
	sortAlerts(v.Silenced)
	m := newSilenceMatcher()
	for _, s := range sil {
		if s.State == "active" && m.matches(s, st) {
			v.Silences = append(v.Silences, silenceRow(s, nil))
		}
	}
	sortSilences(v.Silences)
	for _, r := range rules {
		if ruleRefs(r, st) {
			v.Rules = append(v.Rules, ruleRow(r, nil))
		}
	}
	sortRules(v.Rules)
	return v
}

// HostAlerts is the /alerts page: every stack's alerts and the host's, every
// active silence and rule, each tagged with the stacks it matches.
func HostAlerts(snap inventory.Snapshot, sil []alertmanager.Silence, rules []prom.Rule) AlertsView {
	v := AlertsView{Firing: firing(snap)}
	v.Silenced = silencedOf("", snap.HostAlerts)
	stacks := slices.Clone(snap.Stacks)
	if u, ok := snap.Stack(inventory.UnmanagedStack); ok {
		stacks = append(stacks, u)
	}
	for _, st := range stacks {
		v.Silenced = append(v.Silenced, silencedOf(st.Name, st.Alerts)...)
	}
	sortAlerts(v.Silenced)
	m := newSilenceMatcher()
	for _, s := range sil {
		if s.State != "active" {
			continue
		}
		var hit []string
		for _, st := range stacks {
			if m.matches(s, st) {
				hit = append(hit, st.Name)
			}
		}
		v.Silences = append(v.Silences, silenceRow(s, hit))
	}
	sortSilences(v.Silences)
	for _, r := range rules {
		var hit []string
		for _, st := range stacks {
			if ruleRefs(r, st) {
				hit = append(hit, st.Name)
			}
		}
		v.Rules = append(v.Rules, ruleRow(r, hit))
	}
	sortRules(v.Rules)
	if len(v.Rules) > maxHostRules {
		v.RulesMore = len(v.Rules) - maxHostRules
		v.Rules = v.Rules[:maxHostRules]
	}
	return v
}

// withSources adds the notices and Off flags for the lookup d.
func (v AlertsView) withSources(d alertsData) AlertsView {
	v.AMOff, v.PromOff = d.SilencesOff, d.RulesOff
	v.SilencesErr, v.RulesErr = d.SilencesErr != nil, d.RulesErr != nil
	if d.SilencesErr != nil {
		v.Notices = append(v.Notices, noticeSilencesDown)
	}
	if d.RulesErr != nil {
		v.Notices = append(v.Notices, noticeRulesDown)
	}
	return v
}

// FiringCount is how many alerts are firing on the host and every stack.
func FiringCount(s inventory.Snapshot) int { return len(firing(s)) }

// FiringCounter counts the firing alerts without copying the snapshot;
// *inventory.Inventory is one.
type FiringCounter interface{ FiringCount() int }

// NavFunc is the navigation's numbers from the inventory, for web.Renderer.SetNav.
func NavFunc(inv FiringCounter) func() web.Nav {
	return func() web.Nav { return web.Nav{Firing: inv.FiringCount()} }
}

// silencedOf lists the alerts among as that are silenced or inhibited,
// unsorted, tagged with stack.
func silencedOf(stack string, as []inventory.Alert) []AlertRow {
	var out []AlertRow
	for _, a := range as {
		var why string
		switch {
		case len(a.SilencedBy) > 0:
			why = "silenced"
		case len(a.InhibitedBy) > 0:
			why = "inhibited"
		default:
			continue
		}
		out = append(out, AlertRow{Name: a.Name, Severity: a.Severity, Stack: stack, Summary: a.Annotations["summary"], StartsAt: a.StartsAt, Why: why})
	}
	return out
}

// cutRunes cuts s to n runes on a rune boundary, ending in "…" when it cut.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func silenceRow(s alertmanager.Silence, stacks []string) SilenceRow {
	var b strings.Builder
	for i, m := range s.Matchers {
		if i > 0 {
			b.WriteString(", ")
		}
		op := "="
		switch {
		case m.IsRegex && m.IsEqual:
			op = "=~"
		case m.IsRegex:
			op = "!~"
		case !m.IsEqual:
			op = "!="
		}
		b.WriteString(m.Name + op + strconv.Quote(m.Value))
	}
	return SilenceRow{
		ID: s.ID, Matchers: cutRunes(b.String(), maxMatchersRunes), MatchersFull: b.String(),
		CreatedBy: cutRunes(s.CreatedBy, 100), CreatedByFull: s.CreatedBy,
		Comment: cutRunes(s.Comment, maxCommentRunes), CommentFull: s.Comment, EndsAt: s.EndsAt, Stacks: stacks,
	}
}

func ruleRow(r prom.Rule, stacks []string) RuleRow {
	return RuleRow{Group: r.Group, Name: r.Name, State: r.State, Health: r.Health, Expr: r.Expr, ExprShort: cutRunes(r.Expr, maxExprRunes), Stacks: stacks}
}

func sortSilences(rows []SilenceRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].EndsAt.Equal(rows[j].EndsAt) {
			return rows[i].EndsAt.Before(rows[j].EndsAt)
		}
		return rows[i].ID < rows[j].ID
	})
}

// sortRules lists firing rules first, then pending, then the rest by group and name.
func sortRules(rows []RuleRow) {
	rank := func(s string) int {
		switch s {
		case "firing":
			return 0
		case "pending":
			return 1
		}
		return 2
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ra, rb := rank(a.State), rank(b.State); ra != rb {
			return ra < rb
		}
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Name < b.Name
	})
}

// ruleRefs reports whether rule r references the stack: a compose_project
// label, or its expression names the stack, one of its containers or one of
// its scrape jobs in the exact quoted form. The expression is never parsed.
func ruleRefs(r prom.Rule, st inventory.Stack) bool {
	if r.Labels[inventory.MatchProject] == st.Name {
		return true
	}
	if strings.Contains(r.Expr, `compose_project=`+strconv.Quote(st.Name)) {
		return true
	}
	for _, c := range st.Containers {
		q := strconv.Quote(c.Name)
		if strings.Contains(r.Expr, `container=`+q) || strings.Contains(r.Expr, `name=`+q) {
			return true
		}
	}
	for _, t := range st.Targets {
		if t.Job != "" && strings.Contains(r.Expr, `job=`+strconv.Quote(t.Job)) {
			return true
		}
	}
	return false
}

// badRegexLogged holds the silence IDs whose bad regex was already logged,
// so each is logged once. It is cleared when it reaches maxBadRegexLogged.
var badRegexLogged = struct {
	sync.Mutex
	ids map[string]struct{}
}{ids: map[string]struct{}{}}

const maxBadRegexLogged = 1000

func logBadRegex(id, why string) {
	badRegexLogged.Lock()
	_, dup := badRegexLogged.ids[id]
	if !dup {
		if len(badRegexLogged.ids) >= maxBadRegexLogged {
			clear(badRegexLogged.ids)
		}
		badRegexLogged.ids[id] = struct{}{}
	}
	badRegexLogged.Unlock()
	if !dup {
		slog.Debug("pages: silence regex ignored", "silence", id, "reason", why)
	}
}

// silenceMatcher matches silences to stacks, compiling each regex once.
type silenceMatcher struct{ re map[string]*regexp.Regexp }

func newSilenceMatcher() *silenceMatcher { return &silenceMatcher{re: map[string]*regexp.Regexp{}} }

// regex compiles v anchored. A regex over the cap, or one that does not
// compile, gives nil: it matches nothing.
func (m *silenceMatcher) regex(id, v string) *regexp.Regexp {
	if re, ok := m.re[v]; ok {
		return re
	}
	var re *regexp.Regexp
	if len(v) > maxSilenceRegex {
		logBadRegex(id, "too long")
	} else if c, err := regexp.Compile(`^(?:` + v + `)$`); err != nil {
		logBadRegex(id, "does not compile")
	} else {
		re = c
	}
	m.re[v] = re
	return re
}

// matches reports whether silence s concerns stack st: an equality matcher on
// compose_project with its name, or on container or name with one of its
// containers, or a regex matcher on those labels that matches them.
func (m *silenceMatcher) matches(s alertmanager.Silence, st inventory.Stack) bool {
	for _, mt := range s.Matchers {
		if !mt.IsEqual {
			continue
		}
		var subjects []string
		switch mt.Name {
		case inventory.MatchProject:
			subjects = []string{st.Name}
		case inventory.MatchContainer, "name":
			for _, c := range st.Containers {
				subjects = append(subjects, c.Name)
			}
		default:
			continue
		}
		for _, sub := range subjects {
			if !mt.IsRegex && mt.Value == sub {
				return true
			}
			if mt.IsRegex {
				if re := m.regex(s.ID, mt.Value); re != nil && re.MatchString(sub) {
					return true
				}
			}
		}
	}
	return false
}

// alertFetcher looks up silences and rules, each cached for 15s with one
// shared query, failures included, like logs.Service.ErrorRate. A nil source
// is "off": no call is made.
type alertFetcher struct {
	sil   *flightCache[[]alertmanager.Silence]
	rules *flightCache[[]prom.Rule]
}

func newAlertFetcher(sil SilenceSource, rules RuleSource, now func() time.Time) *alertFetcher {
	f := &alertFetcher{}
	if sil != nil {
		f.sil = &flightCache[[]alertmanager.Silence]{fetch: sil.Silences, now: now}
	}
	if rules != nil {
		f.rules = &flightCache[[]prom.Rule]{fetch: rules.Rules, now: now}
	}
	return f
}

// get looks both up at once. It never returns an error: a failed source
// shows in the result.
func (f *alertFetcher) get(ctx context.Context) alertsData {
	var d alertsData
	var wg sync.WaitGroup
	if f.sil == nil {
		d.SilencesOff = true
	} else {
		wg.Go(func() { d.Silences, d.SilencesErr = f.sil.get(ctx) })
	}
	if f.rules == nil {
		d.RulesOff = true
	} else {
		wg.Go(func() { d.Rules, d.RulesErr = f.rules.get(ctx) })
	}
	wg.Wait()
	return d
}

// flightCache caches one fetch's result, failure included, for alertsCacheTTL.
// Concurrent callers share one fetch that no caller's context bounds; it has
// its own timeout.
type flightCache[T any] struct {
	fetch func(context.Context) (T, error)
	now   func() time.Time

	mu     sync.Mutex
	have   bool
	at     time.Time
	val    T
	err    error
	flight *flight[T]
}

type flight[T any] struct {
	done chan struct{}
	val  T
	err  error
}

func (c *flightCache[T]) get(ctx context.Context) (T, error) {
	c.mu.Lock()
	if c.have && c.now().Sub(c.at) < alertsCacheTTL {
		v, err := c.val, c.err
		c.mu.Unlock()
		return v, err
	}
	f := c.flight
	if f == nil {
		f = &flight[T]{done: make(chan struct{})}
		c.flight = f
		go c.run(context.WithoutCancel(ctx), f)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.val, f.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func (c *flightCache[T]) run(ctx context.Context, f *flight[T]) {
	ctx, cancel := context.WithTimeout(ctx, alertsTimeout)
	defer cancel()
	defer func() {
		// A panic here would end the process. It is a failed lookup.
		if recover() != nil {
			var zero T
			f.val, f.err = zero, errors.New("lookup panicked")
			slog.Error("pages: alerts lookup panicked")
		}
		c.mu.Lock()
		c.val, c.err, c.at, c.have, c.flight = f.val, f.err, c.now(), true, nil
		c.mu.Unlock()
		close(f.done)
	}()
	f.val, f.err = c.fetch(ctx)
}
