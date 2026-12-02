package pages

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/history"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/web"
)

const (
	historyTimeout  = 3 * time.Second
	lastChangeLimit = 2 * time.Second
	// msgBadFilter is the fixed text of the 400 page for a bad parameter.
	msgBadFilter       = "That filter isn't valid."
	noticeHistoryTitle = "History isn't available"
	noticeHistoryOff   = "The change history is not enabled on this server."
	noticeHistoryDown  = "The change history could not be read. Try again in a moment."
)

// EventRow is one change as the Timeline shows it. The title is Lead, then
// Bold in bold, then Rest, all text; Href, when set, makes Bold a link.
type EventRow struct {
	Status     string // "", ok, warn, down or info
	Icon       string // the pb-icon modifier
	Lead, Bold string
	Rest       string
	BoldHref   string
	InStack    string // the stack to name after the title ("" for none)
	// InStackHref links InStack to its page; "" for a stack that is gone,
	// whose name is then bold text.
	InStackHref string
	Detail      string
	At          time.Time
	Clock       string // "15:04 UTC", the fallback text
}

// DayGroup is the events of one UTC day under a heading.
type DayGroup struct {
	Label  string
	Events []EventRow
}

// HistoryView is the Timeline, on the History tab and on /changes.
type HistoryView struct {
	Days []DayGroup
	// OlderHref is the "Older changes" link, "" on the last page.
	OlderHref string
	// Notice is shown instead of the Timeline; nil when History works.
	Notice *Notice
	// Filtered says filters were applied: the empty state then says so.
	Filtered bool
	// Host adds the stack link to each event (the /changes page).
	Host bool
}

// changesView is the /changes page.
type changesView struct {
	HistoryView
	Kinds []kindChoice
	Stack string // the ?stack= filter, "" for none
	// StackLive says Stack is in the snapshot, so its name links to its page.
	StackLive bool
}

type kindChoice struct {
	Value   string
	Label   string
	Checked bool
}

// eventStatus is the colour of a change.
func eventStatus(c history.Change) string {
	switch c.Kind {
	case history.OOMKilled, history.ContainerRemoved, history.StackDisappeared:
		return "down"
	case history.Restarted:
		return "warn"
	case history.HealthChanged:
		_, to, _ := strings.Cut(c.Detail, " → ")
		switch to {
		case "degraded", "unhealthy", "down", "exited", "restarting":
			return "warn"
		case "healthy", "ok", "running":
			return "ok"
		}
	}
	return "info"
}

// eventTitle builds the title from the Kind, with fixed English templates:
// stored text only ever fills the bold name.
func eventTitle(c history.Change) (lead, bold, rest string) {
	s, k := c.Subject, c.Stack
	switch c.Kind {
	case history.StackAppeared:
		return "Stack ", k, " appeared"
	case history.StackDisappeared:
		return "Stack ", k, " disappeared"
	case history.ContainerCreated:
		return "", s, " was created"
	case history.ContainerRemoved:
		return "", s, " was removed"
	case history.ContainerRecreated:
		return "", s, " was recreated"
	case history.ImageChanged:
		return "", s, " image changed"
	case history.Restarted:
		return "", s, " restarted"
	case history.OOMKilled:
		return "", s, " was killed for running out of memory"
	case history.HealthChanged:
		if s == "" {
			return "Stack ", k, " health changed"
		}
		return "", s, " health changed"
	case history.RouteAdded:
		return "Route ", s, " added"
	case history.RouteRemoved:
		return "Route ", s, " removed"
	case history.VolumeAdded:
		return "Volume ", s, " added"
	case history.VolumeRemoved:
		return "Volume ", s, " removed"
	case history.Suppressed:
		return "Changes to ", k, " were suppressed"
	}
	return "Change in ", k, ""
}

// eventIcon is the mark's icon, by status.
func eventIcon(status string) string {
	if status == "" {
		return "status-info"
	}
	return "status-" + status
}

// stackLevel says the title names the stack itself, not a subject in it.
func stackLevel(c history.Change) bool {
	_, bold, _ := eventTitle(c)
	return bold == c.Stack && (c.Subject == "" || c.Subject == c.Stack)
}

// historyDays groups changes (newest first) by UTC date. now sets "Today"
// and "Yesterday". host names each event's stack (on /changes), linked to
// its page only when live holds it: a stack that is gone has no page.
func historyDays(cs []history.Change, now time.Time, host bool, live map[string]bool) []DayGroup {
	var out []DayGroup
	var cur string
	today := now.UTC().Truncate(24 * time.Hour)
	for _, c := range cs {
		at := c.At.UTC()
		day := at.Format("2006-01-02")
		if day != cur || len(out) == 0 {
			cur = day
			label := at.Format("Mon 2 Jan 2006")
			switch at.Truncate(24 * time.Hour) {
			case today:
				label = "Today"
			case today.AddDate(0, 0, -1):
				label = "Yesterday"
			}
			out = append(out, DayGroup{Label: label})
		}
		st := eventStatus(c)
		lead, bold, rest := eventTitle(c)
		row := EventRow{Status: st, Icon: eventIcon(st), Lead: lead, Bold: bold, Rest: rest,
			Detail: c.Detail, At: at, Clock: at.Format("15:04 UTC")}
		if host && inventory.ValidStackName(c.Stack) {
			href := ""
			if live[c.Stack] {
				href = "/stacks/" + url.PathEscape(c.Stack)
			}
			if stackLevel(c) {
				row.BoldHref = href
			} else {
				row.InStack, row.InStackHref = c.Stack, href
			}
		}
		g := &out[len(out)-1]
		g.Events = append(g.Events, row)
	}
	return out
}

// olderHref is the link to the page after next, keeping the filters.
func olderHref(stack string, kinds []history.Kind, next *history.Cursor) string {
	if next == nil {
		return ""
	}
	v := url.Values{}
	if stack != "" {
		v.Set("stack", stack)
	}
	for _, k := range kinds {
		v.Add("kind", string(k))
	}
	v.Set("before", next.String())
	return "/changes?" + v.Encode()
}

// historyList reads one page and builds its view; a nil store or a failed
// read gives a Notice view and no 500. host and live are historyDays'.
func (p *Pages) historyList(ctx context.Context, q history.ListQuery, host bool, live map[string]bool) HistoryView {
	v := HistoryView{Host: host, Filtered: len(q.Kinds) > 0 || q.Before != nil || (host && q.Stack != "")}
	if p.d.History == nil {
		v.Notice = &Notice{Title: noticeHistoryTitle, Body: noticeHistoryOff}
		return v
	}
	ctx, cancel := context.WithTimeout(ctx, historyTimeout)
	defer cancel()
	cs, next, err := p.d.History.List(ctx, q)
	if err != nil {
		slog.Warn("pages: history list failed", "err", err)
		v.Notice = &Notice{Title: noticeHistoryTitle, Body: noticeHistoryDown}
		return v
	}
	v.Days = historyDays(cs, p.now(), host, live)
	v.OlderHref = olderHref(q.Stack, q.Kinds, next)
	return v
}

// stackHistory is the History tab of one stack: its newest changes.
func (p *Pages) stackHistory(ctx context.Context, stack string) HistoryView {
	return p.historyList(ctx, history.ListQuery{Stack: stack}, false, nil)
}

// parseChangesQuery reads ?stack=, ?kind= (repeatable) and ?before=. Any
// value that does not validate is an error.
func parseChangesQuery(q url.Values) (history.ListQuery, bool) {
	var out history.ListQuery
	if vs, ok := q["stack"]; ok {
		if len(vs) != 1 || !inventory.ValidStackName(vs[0]) {
			return out, false
		}
		out.Stack = vs[0]
	}
	known := history.Kinds()
	for _, k := range q["kind"] {
		kind := history.Kind(k)
		if !slices.Contains(known, kind) {
			return out, false
		}
		if !slices.Contains(out.Kinds, kind) {
			out.Kinds = append(out.Kinds, kind)
		}
	}
	if vs, ok := q["before"]; ok {
		if len(vs) != 1 {
			return out, false
		}
		c, err := history.ParseCursor(vs[0])
		if err != nil {
			return out, false
		}
		out.Before = c
	}
	return out, true
}

// changesPage is /changes: every stack's changes, newest first.
func (p *Pages) changesPage(w http.ResponseWriter, r *http.Request) {
	q, ok := parseChangesQuery(r.URL.Query())
	if !ok {
		p.d.Errors.BadRequest(w, r, msgBadFilter)
		return
	}
	live := map[string]bool{}
	for _, st := range p.d.Inv.Snapshot().Stacks {
		live[st.Name] = true
	}
	cv := changesView{HistoryView: p.historyList(r.Context(), q, true, live), Stack: q.Stack, StackLive: live[q.Stack]}
	for _, k := range history.Kinds() {
		cv.Kinds = append(cv.Kinds, kindChoice{Value: string(k), Label: strings.ReplaceAll(string(k), "_", " "), Checked: slices.Contains(q.Kinds, k)})
	}
	p.d.Render.Page(w, r, http.StatusOK, "pages/changes", web.View{Title: "Changes", Path: r.URL.Path, Data: cv})
}

// lastChanges looks up the newest change time of each of the snapshot's
// stacks, nil when History is off or the query fails or times out. Every cell
// then shows a dash.
func (p *Pages) lastChanges(ctx context.Context, snap inventory.Snapshot) map[string]time.Time {
	if p.d.History == nil {
		return nil
	}
	names := make([]string, len(snap.Stacks))
	for i, st := range snap.Stacks {
		names[i] = st.Name
	}
	ctx, cancel := context.WithTimeout(ctx, lastChangeLimit)
	defer cancel()
	m, err := p.d.History.LastChange(ctx, names)
	if err != nil {
		slog.Warn("pages: last change lookup failed", "err", err)
		return nil
	}
	return m
}
