package pages

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/inventory"
	"github.com/Battleroid/lookout/internal/logs"
	"github.com/Battleroid/lookout/internal/readings"
	"github.com/Battleroid/lookout/internal/web"
)

const (
	maxTailsPerSession = 3
	maxTailsPerUser    = 6 // a user may hold several sessions
	maxTails           = 32
	maxFetches         = 4 // concurrent fetches; each may buffer a 16 MiB Loki answer

	tailStart        = 10 * time.Second // how far back a tail without Last-Event-ID starts
	tailDelay        = 3 * time.Second  // each poll reads up to now-3s, so late-ingested lines aren't skipped
	tailBackoffMax   = 10 * time.Second
	tailWriteTimeout = 10 * time.Second // per write, so a client that stops reading can't pin a slot
	tailRetry        = "retry: 3000\n\n"
	tailPing         = ": ping\n\n"
)

// Fixed API error messages: nothing from the request or from Loki is echoed.
const (
	msgNoStack      = "No such stack."
	msgBadContainer = "That container is not in this stack."
	msgBadLine      = "The search must be at most 200 characters, with no control characters."
	msgBadWindow    = "The time range is not valid."
	msgLogsDown     = "Logs are unavailable."
	msgTooManyTails = "Too many live tails are open. Close one and try again."
	msgLogsBusy     = "Logs are busy. Try again in a moment."
	msgLogsOff      = "Logs aren't configured."
)

// tailOptions are the tail's timings and clock; tests replace them.
type tailOptions struct {
	poll, ping, life time.Duration
	now              func() time.Time
	after            func(time.Duration) <-chan time.Time
}

func defaultTailOptions() tailOptions {
	return tailOptions{poll: 2 * time.Second, ping: 15 * time.Second, life: 5 * time.Minute, now: time.Now, after: time.After}
}

// tailLimiter caps open tails per session, per user and overall.
type tailLimiter struct {
	total atomic.Int32
	mu    sync.Mutex
	per   map[string]int // by tailKey
	users map[string]int // by user id
}

func newTailLimiter() *tailLimiter {
	return &tailLimiter{per: map[string]int{}, users: map[string]int{}}
}

func (l *tailLimiter) acquire(key, user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per[key] >= maxTailsPerSession || l.users[user] >= maxTailsPerUser {
		return false
	}
	if l.total.Add(1) > maxTails {
		l.total.Add(-1)
		return false
	}
	l.per[key]++
	l.users[user]++
	return true
}

func (l *tailLimiter) release(key, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per[key]--; l.per[key] <= 0 {
		delete(l.per, key)
	}
	if l.users[user]--; l.users[user] <= 0 {
		delete(l.users, user)
	}
	l.total.Add(-1)
}

// tailKey is the principal's session id, or its user id when it has none.
func tailKey(p *auth.Principal) string {
	switch {
	case p == nil:
		return ""
	case p.SessionID != "":
		return "session:" + p.SessionID
	default:
		return "user:" + p.UserID
	}
}

// tailUser is the principal's user id, "" for none.
func tailUser(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	return p.UserID
}

type logsResponse struct {
	Lines     []logs.Line `json:"lines"`
	Truncated bool        `json:"truncated"`
	Limit     int         `json:"limit"` // the limit actually queried, for the truncated note
}

type tailStatus struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// logsQuery reads the stack, its containers and the line filter. It answers
// 404 for an invalid or unknown stack (and _unmanaged, which has no
// compose_project to select) and 400 for a container outside the stack; the
// line filter is checked by logQL.
func (p *Pages) logsQuery(w http.ResponseWriter, r *http.Request) (logs.Query, bool) {
	name := r.PathValue("name")
	var st inventory.Stack
	found := false
	if inventory.ValidStackName(name) {
		st, found = p.d.Inv.Snapshot().Stack(name)
	}
	if !found {
		web.APIError(w, http.StatusNotFound, "not_found", msgNoStack)
		return logs.Query{}, false
	}
	in := make(map[string]bool, len(st.Containers))
	for _, c := range st.Containers {
		in[c.Name] = true
	}
	vals := r.URL.Query()
	q := logs.Query{Stack: name, Line: vals.Get("q")}
	seen := map[string]bool{}
	for _, c := range vals["container"] {
		if !in[c] {
			web.APIError(w, http.StatusBadRequest, "bad_container", msgBadContainer)
			return logs.Query{}, false
		}
		if !seen[c] {
			seen[c] = true
			q.Containers = append(q.Containers, c)
		}
	}
	return q, true
}

// logQL builds q's LogQL, answering 503 when Loki is not configured and 400
// for a bad line filter.
func (p *Pages) logQL(w http.ResponseWriter, q logs.Query) (string, bool) {
	logql, err := p.d.Logs.LogQL(q)
	switch {
	case err == nil:
		return logql, true
	case errors.Is(err, logs.ErrBadLine):
		web.APIError(w, http.StatusBadRequest, "bad_line", msgBadLine)
	case errors.Is(err, logs.ErrBadContainer):
		web.APIError(w, http.StatusBadRequest, "bad_container", msgBadContainer)
	default: // disabled
		web.APIError(w, http.StatusServiceUnavailable, "logs_unavailable", msgLogsDown)
	}
	return "", false
}

// logsFetch answers GET /api/stacks/{name}/logs: the newest 1000 lines in the
// window (fewer after a too-large retry), whether older ones may be missing,
// and the limit used. At most maxFetches run at once; past that it answers
// 429 busy.
func (p *Pages) logsFetch(w http.ResponseWriter, r *http.Request) {
	q, ok := p.logsQuery(w, r)
	if !ok {
		return
	}
	win, err := readings.ParseWindow(r.URL.Query().Get("from"), r.URL.Query().Get("to"), p.tail.now())
	if err != nil {
		web.APIError(w, http.StatusBadRequest, "bad_window", msgBadWindow)
		return
	}
	if _, ok := p.logQL(w, q); !ok {
		return
	}
	select {
	case p.fetches <- struct{}{}:
		defer func() { <-p.fetches }()
	default:
		p.d.LogsObs.LogsBusy()
		web.APIError(w, http.StatusTooManyRequests, "busy", msgLogsBusy)
		return
	}
	q.From, q.To, q.Limit = win.From, win.To, logs.MaxFetch
	res, err := p.d.Logs.Fetch(r.Context(), q)
	if err != nil {
		web.APIError(w, http.StatusServiceUnavailable, "logs_unavailable", msgLogsDown)
		return
	}
	lines := res.Lines
	if lines == nil {
		lines = []logs.Line{}
	}
	web.JSON(w, http.StatusOK, logsResponse{Lines: lines, Truncated: res.Truncated, Limit: res.Limit})
}

// parseLastEventID reads a tail cursor: 1 to 19 decimal digits that fit an
// int64. Anything else is absent (0); logs.Service.Since clamps the rest.
func parseLastEventID(s string) int64 {
	if s == "" || len(s) > 19 {
		return 0
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// logsTail answers GET /api/stacks/{name}/logs/tail: an event stream of new
// lines, polled from Loki, until the client leaves, the lifetime ends or the
// server shuts down. EventSource then reconnects with Last-Event-ID, passing
// auth again.
//
// Each poll reads lines strictly after the newest one sent, up to now - 3s.
// Loki makes each stream's lines queryable on its own schedule, so a line
// from one container can appear after a newer line from another has been
// sent; the 3s delay lets it arrive before the cursor passes it. Lines show
// up about 3s late in exchange.
func (p *Pages) logsTail(w http.ResponseWriter, r *http.Request) {
	q, ok := p.logsQuery(w, r)
	if !ok {
		return
	}
	if _, ok := p.logQL(w, q); !ok {
		return
	}
	pr := auth.FromContext(r.Context())
	key, user := tailKey(pr), tailUser(pr)
	if !p.tails.acquire(key, user) {
		web.APIError(w, http.StatusTooManyRequests, "too_many_tails", msgTooManyTails)
		return
	}
	defer p.tails.release(key, user)
	p.d.LogsObs.TailOpened()
	defer p.d.LogsObs.TailClosed()

	o := p.tail
	start := o.now()
	cursor := parseLastEventID(r.Header.Get("Last-Event-ID"))
	if cursor <= 0 || cursor > start.UnixNano() { // absent, or a future id that would hide every line
		cursor = start.Add(-tailStart).UnixNano()
	}
	ctx := r.Context()
	if p.d.Shutdown != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		defer context.AfterFunc(p.d.Shutdown, cancel)()
	}
	rc := http.NewResponseController(w)
	// net/http writes the stream's final chunk after the handler returns:
	// bound it like any other send. This deadline outlives the request on a
	// kept-alive connection; it is harmless only because the server sets a
	// WriteTimeout (cmd/lookout/serve.go), so net/http resets the deadline
	// for the next request on the connection. Keep that in mind before
	// removing it.
	defer func() { _ = rc.SetWriteDeadline(time.Now().Add(tailWriteTimeout)) }()
	// The server's WriteTimeout would cut the stream at 60s, so lift it; each
	// send sets its own short deadline instead. The read deadline is lifted
	// too, so it can never be what ends a stream (nothing reads the body).
	// Errors mean the writer can't take deadlines (recorders in tests).
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	sse := sseWriter{w: w, rc: rc}
	if !sse.send(tailRetry) {
		return
	}

	end := start.Add(o.life)
	nextPoll, nextPing := start, start.Add(o.ping)
	var backoff time.Duration
	down := false
	for {
		now := o.now()
		if !now.Before(end) {
			return
		}
		if !now.Before(nextPoll) {
			q.To = o.now().Add(-tailDelay)
			lines, err := p.d.Logs.Since(ctx, q, cursor)
			if ctx.Err() != nil {
				return
			}
			var out []string
			if err != nil {
				backoff = min(max(2*backoff, o.poll), tailBackoffMax)
				if !down {
					down = true
					out = append(out, statusEvent("down", "logs unavailable"))
				}
			} else {
				backoff = 0
				if down {
					down = false
					out = append(out, statusEvent("ok", ""))
				}
				if ev, last := linesEvent(lines, cursor); ev != "" {
					out = append(out, ev)
					cursor = last
				}
			}
			if len(out) > 0 && !sse.send(out...) {
				return
			}
			nextPoll = o.now().Add(max(backoff, o.poll))
		}
		if !now.Before(nextPing) {
			if !sse.send(tailPing) {
				return
			}
			nextPing = now.Add(o.ping)
		}
		cur := o.now()
		wait := min(nextPoll.Sub(cur), nextPing.Sub(cur), end.Sub(cur))
		select {
		case <-ctx.Done():
			return
		case <-o.after(wait):
		}
	}
}

// linesEvent frames the lines after cursor as one event whose id is the
// newest line's ns, and returns that ns. It returns "" when none are new.
func linesEvent(lines []logs.Line, cursor int64) (string, int64) {
	fresh := lines[:0:0]
	last := cursor
	for _, l := range lines {
		// Since already returns lines after the cursor; this keeps ids
		// increasing even if it ever clamps the cursor back. Lines sharing
		// a timestamp all pass: each is compared with the batch's cursor.
		// Since is strictly after, so if its line cap splits a group that
		// shares one timestamp, the rest of that group is never sent.
		if ns, err := strconv.ParseInt(l.NS, 10, 64); err == nil && ns > cursor {
			fresh = append(fresh, l)
			last = max(last, ns)
		}
	}
	if len(fresh) == 0 {
		return "", cursor
	}
	data, err := json.Marshal(fresh) // one line: JSON escapes CR and LF
	if err != nil {
		return "", cursor
	}
	return "id: " + strconv.FormatInt(last, 10) + "\nevent: lines\ndata: " + string(data) + "\n\n", last
}

func statusEvent(state, reason string) string {
	data, _ := json.Marshal(tailStatus{State: state, Reason: reason}) // fixed strings: cannot fail
	return "event: status\ndata: " + string(data) + "\n\n"
}

// sseWriter writes and flushes event-stream chunks, each send bounded by its
// own deadline.
type sseWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

// send writes the chunks and flushes them, reporting false once the stream
// is broken.
func (s sseWriter) send(chunks ...string) bool {
	_ = s.rc.SetWriteDeadline(time.Now().Add(tailWriteTimeout))
	for _, c := range chunks {
		if _, err := io.WriteString(s.w, c); err != nil {
			return false
		}
	}
	ok := s.rc.Flush() == nil
	// Lifted again between sends, so a stale deadline can't break the next
	// write or the stream's final chunk.
	_ = s.rc.SetWriteDeadline(time.Time{})
	return ok
}
