package history

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/inventory"
)

// Limits on what is stored.
const (
	Retention   = 180 * 24 * time.Hour // changes older than this are pruned
	perApplyCap = 50                   // events one stack may write per Apply
	perHourCap  = 200                  // events one stack may write per rolling hour
	capWindow   = time.Hour
	maxLimit    = 100 // List page size cap
)

// ErrBadCursor is any cursor text other than "<at>-<id>".
var ErrBadCursor = errors.New("history: bad cursor")

// Change is one stored event.
type Change struct {
	ID              int64
	At              time.Time
	Stack           string
	Kind            Kind
	Subject, Detail string
}

// Cursor is the (at, id) of the last change on a page; the next page starts
// strictly after it.
type Cursor struct {
	At int64 // unix ms
	ID int64
}

// String is the cursor's URL form, "<at>-<id>".
func (c Cursor) String() string {
	return strconv.FormatInt(c.At, 10) + "-" + strconv.FormatInt(c.ID, 10)
}

// ParseCursor reads the form String writes: two unsigned decimal int64s
// without leading zeros, joined by "-". Anything else is ErrBadCursor.
func ParseCursor(s string) (*Cursor, error) {
	a, b, ok := strings.Cut(s, "-")
	if !ok {
		return nil, ErrBadCursor
	}
	at, okA := parseDecimal(a)
	id, okB := parseDecimal(b)
	c := Cursor{At: at, ID: id}
	if !okA || !okB || c.String() != s {
		return nil, ErrBadCursor
	}
	return &c, nil
}

func parseDecimal(s string) (int64, bool) {
	if s == "" || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// ListQuery selects a page of changes, newest first.
type ListQuery struct {
	Stack  string // "" = all stacks
	Kinds  []Kind // empty = all kinds
	Before *Cursor
	Limit  int // clamped to 1..100; 0 means 100
}

// Observer is told what Apply wrote. internal/metrics satisfies it; it is
// declared here so history does not import it. Calls come after a successful
// commit, from the goroutine that called Apply.
type Observer interface {
	HistoryEvents(kind string, n int) // n events of kind written
	HistorySuppressed(n int)          // n events dropped by the caps
	HistoryApplyError()               // Apply failed (not for a cancelled context)
}

// tally counts one Apply's writes by kind, to report after the commit.
type tally struct {
	kinds   map[Kind]int
	dropped int
}

// Store keeps stack fingerprints and the changes found between builds.
type Store struct {
	d      *db.DB
	now    func() time.Time
	log    *slog.Logger
	paused atomic.Bool // the last gated build was skipped for uninspected containers
	obs    Observer    // nil: nothing is reported
}

// SetObserver sets the Observer. Call it before the store is used.
func (s *Store) SetObserver(o Observer) { s.obs = o }

// NewStore returns a Store on d that timestamps changes with now (nil:
// time.Now) and logs to log (nil: slog.Default()).
func NewStore(d *db.DB, now func() time.Time, log *slog.Logger) *Store {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Store{d: d, now: now, log: log}
}

// sourceOK reports whether the named source is ok or disabled; a source
// missing from the build counts as disabled.
func sourceOK(snap inventory.Snapshot, name string) bool {
	for _, st := range snap.Sources {
		if st.Name == name {
			return st.State == inventory.StateOK || st.State == inventory.StateDisabled
		}
	}
	return true
}

// gate reports whether snap is a complete build worth diffing: it was built,
// and Docker answered fully (ok, with every container inspected). Anything
// less would read as stacks disappearing or containers changing. Skipping
// because some containers were not inspected pauses history for the whole
// host, so the start and the end of such a pause are logged, once each.
func (s *Store) gate(snap inventory.Snapshot) bool {
	if snap.BuiltAt.IsZero() {
		return false
	}
	for _, st := range snap.Sources {
		if st.Name != inventory.NameDocker {
			continue
		}
		if st.State != inventory.StateOK {
			return false
		}
		if st.Detail != "" {
			if !s.paused.Swap(true) {
				s.log.Warn("history: build skipped; some containers were not inspected")
			}
			return false
		}
		if s.paused.Swap(false) {
			s.log.Info("history resumed")
		}
		return true
	}
	return false
}

// Apply diffs snap's managed stacks against the stored fingerprints, then
// writes the events and the new fingerprints in one transaction. It returns
// the number of events written. A snapshot that fails the gate records
// nothing. The first build on a database with no fingerprints and no changes
// (history has never run) is a silent baseline. What a down source feeds is
// carried from the stored fingerprint, not diffed: routes (Caddyfile and
// manifests), volumes (manifests) and stack health (Prometheus). A stored
// stack with no containers that is missing while the manifests are down is
// left as it is, since only its manifest made it a stack.
func (s *Store) Apply(ctx context.Context, snap inventory.Snapshot) (int, error) {
	if !s.gate(snap) {
		return 0, nil
	}
	// Routes come from the Caddyfile and are matched to stacks through the
	// manifests; volumes come from the manifests.
	manifestsOK := sourceOK(snap, inventory.NameManifests)
	src := carried{
		routes:  !sourceOK(snap, inventory.NameCaddyfile) || !manifestsOK,
		volumes: !manifestsOK,
		health:  !sourceOK(snap, inventory.NamePrometheus),
	}
	cur := map[string]*StackFP{}
	for _, st := range snap.Stacks {
		if st.Name == inventory.UnmanagedStack {
			continue
		}
		fp := Fingerprint(st)
		cur[st.Name] = &fp
	}
	at := db.Millis(s.now())
	written := 0
	var tl tally
	err := s.d.Tx(ctx, func(tx *sql.Tx) error {
		written = 0
		tl = tally{kinds: map[Kind]int{}}
		stored, err := storedFingerprints(ctx, tx)
		if err != nil {
			return err
		}
		baseline := false
		if len(stored) == 0 {
			var seen bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM changes)`).Scan(&seen); err != nil {
				return fmt.Errorf("history: check changes: %w", err)
			}
			baseline = !seen
		}
		names := make([]string, 0, len(stored)+len(cur))
		for n := range stored {
			names = append(names, n)
		}
		for n := range cur {
			if _, ok := stored[n]; !ok {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			raw, had := stored[name]
			var old *StackFP
			if had {
				var fp StackFP
				if err := json.Unmarshal([]byte(raw), &fp); err != nil {
					s.log.Warn("history: stored fingerprint unreadable; treating the stack as new", "stack", name)
				} else {
					old = &fp
				}
			}
			next := cur[name]
			if next == nil && !manifestsOK && old != nil && len(old.Containers) == 0 {
				continue // a manifest-only stack, hidden by the manifests being down
			}
			if next != nil {
				src.apply(next, old)
			}
			if !baseline {
				n, err := writeEvents(ctx, tx, name, at, Diff(name, old, next), &tl)
				if err != nil {
					return err
				}
				written += n
			}
			if next == nil {
				_, err = tx.ExecContext(ctx, `DELETE FROM stack_fingerprints WHERE stack = ?`, name)
			} else {
				err = upsertFingerprint(ctx, tx, name, next, raw, had, at)
			}
			if err != nil {
				return fmt.Errorf("history: fingerprint %s: %w", name, err)
			}
		}
		return nil
	})
	if err != nil {
		if s.obs != nil && ctx.Err() == nil {
			s.obs.HistoryApplyError()
		}
		return 0, err
	}
	if s.obs != nil {
		for _, k := range Kinds() {
			if n := tl.kinds[k]; n > 0 {
				s.obs.HistoryEvents(string(k), n)
			}
		}
		if tl.dropped > 0 {
			s.obs.HistorySuppressed(tl.dropped)
		}
	}
	return written, nil
}

// carried names the parts of a fingerprint whose source is down.
type carried struct{ routes, volumes, health bool }

// apply copies those parts from old into cur, so a down source reads as "no
// change". Routes and volumes keep old's Known flag; with no old fingerprint
// they are empty and unknown, and the first known lists are adopted later
// without events. Health stays as built when there is no old fingerprint.
func (c carried) apply(cur, old *StackFP) {
	if c.routes {
		cur.Routes, cur.RoutesKnown = []string{}, false
		if old != nil {
			cur.RoutesKnown = old.RoutesKnown
			if old.Routes != nil {
				cur.Routes = slices.Clone(old.Routes)
			}
		}
	}
	if c.volumes {
		cur.Volumes, cur.VolumesKnown = []string{}, false
		if old != nil {
			cur.VolumesKnown = old.VolumesKnown
			if old.Volumes != nil {
				cur.Volumes = slices.Clone(old.Volumes)
			}
		}
	}
	if c.health && old != nil {
		cur.Health = old.Health
	}
}

// upsertFingerprint stores fp for stack unless it equals the stored JSON.
func upsertFingerprint(ctx context.Context, tx *sql.Tx, stack string, fp *StackFP, raw string, had bool, at int64) error {
	b, err := json.Marshal(fp)
	if err != nil {
		return err
	}
	if had && raw == string(b) {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO stack_fingerprints (stack, fp, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (stack) DO UPDATE SET fp = excluded.fp, updated_at = excluded.updated_at`, stack, string(b), at)
	return err
}

func storedFingerprints(ctx context.Context, tx *sql.Tx) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT stack, fp FROM stack_fingerprints`)
	if err != nil {
		return nil, fmt.Errorf("history: read fingerprints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var stack, fp string
		if err := rows.Scan(&stack, &fp); err != nil {
			return nil, fmt.Errorf("history: read fingerprints: %w", err)
		}
		out[stack] = fp
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("history: read fingerprints: %w", err)
	}
	return out, nil
}

// capExempt kinds are always written and never counted against the caps.
func capExempt(k Kind) bool { return k == StackAppeared || k == StackDisappeared }

// writeEvents writes evs for one stack, in order, within the caps: at most
// perApplyCap now, and at most perHourCap over the rolling hour (at-1h, at],
// not counting Suppressed or stack appeared/disappeared events. What is
// dropped is counted in the stack's Suppressed event for the hour: a new one,
// or the one already in the window, whose count grows. It returns the rows
// inserted, and adds them to tl.
func writeEvents(ctx context.Context, tx *sql.Tx, stack string, at int64, evs []Event, tl *tally) (int, error) {
	capped := 0
	for _, e := range evs {
		if !capExempt(e.Kind) {
			capped++
		}
	}
	since := at - capWindow.Milliseconds()
	allowed := 0
	if capped > 0 {
		var recent int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM changes WHERE stack = ? AND at > ? AND kind NOT IN (?, ?, ?)`,
			stack, since, string(Suppressed), string(StackAppeared), string(StackDisappeared)).Scan(&recent); err != nil {
			return 0, fmt.Errorf("history: count recent: %w", err)
		}
		allowed = max(0, min(perApplyCap, perHourCap-recent))
	}
	insert := func(k Kind, subject, detail string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO changes (at, stack, kind, subject, detail) VALUES (?, ?, ?, ?, ?)`,
			at, stack, string(k), subject, detail)
		if err != nil {
			return fmt.Errorf("history: write change: %w", err)
		}
		tl.kinds[k]++
		return nil
	}
	written, used, dropped := 0, 0, 0
	for _, e := range evs {
		if !capExempt(e.Kind) {
			if used == allowed {
				dropped++
				continue
			}
			used++
		}
		if err := insert(e.Kind, e.Subject, e.Detail); err != nil {
			return 0, err
		}
		written++
	}
	tl.dropped += dropped
	if dropped == 0 {
		return written, nil
	}
	var id int64
	var detail string
	err := tx.QueryRowContext(ctx, `SELECT id, detail FROM changes WHERE stack = ? AND at > ? AND kind = ?
		ORDER BY at DESC, id DESC LIMIT 1`, stack, since, string(Suppressed)).Scan(&id, &detail)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := insert(Suppressed, "", suppressedDetail(dropped)); err != nil {
			return 0, err
		}
		return written + 1, nil
	case err != nil:
		return 0, fmt.Errorf("history: find suppressed: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE changes SET detail = ? WHERE id = ?`,
		suppressedDetail(suppressedCount(detail)+dropped), id); err != nil {
		return 0, fmt.Errorf("history: update suppressed: %w", err)
	}
	return written, nil
}

func suppressedDetail(n int) string { return fmt.Sprintf("%d more changes suppressed", n) }

// suppressedCount reads the N back from suppressedDetail's text; 0 if it
// can't.
func suppressedCount(detail string) int {
	num, _, _ := strings.Cut(detail, " ")
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func clampLimit(n int) int {
	switch {
	case n == 0 || n > maxLimit:
		return maxLimit
	case n < 1:
		return 1
	}
	return n
}

// listSQL builds List's query: it reads limit+1 rows, so List can tell
// whether another page follows. The (at, id) row value keeps the cursor on
// the index. Several kinds without a stack are one SELECT per kind, merged:
// each reads changes_kind_at in order, where one SELECT with kind IN (...)
// would sort every row of those kinds.
func listSQL(q ListQuery, limit int) (string, []any) {
	const cols = "SELECT id, at, stack, kind, subject, detail FROM changes"
	const order = " ORDER BY at DESC, id DESC LIMIT ?"
	kinds := slices.Clone(q.Kinds)
	slices.Sort(kinds)
	kinds = slices.Compact(kinds)
	var where []string
	var args []any
	if q.Before != nil {
		where = append(where, "(at, id) < (?, ?)")
		args = append(args, q.Before.At, q.Before.ID)
	}
	if q.Stack == "" && len(kinds) > 1 {
		arms := make([]string, len(kinds))
		var all []any
		for i, k := range kinds {
			arms[i] = cols + " WHERE " + strings.Join(append([]string{"kind = ?"}, where...), " AND ")
			all = append(append(all, string(k)), args...)
		}
		return strings.Join(arms, " UNION ALL ") + order, append(all, limit+1)
	}
	var filter []string
	var fargs []any
	if q.Stack != "" {
		filter = append(filter, "stack = ?")
		fargs = append(fargs, q.Stack)
	}
	if len(kinds) > 0 {
		filter = append(filter, "kind IN (?"+strings.Repeat(", ?", len(kinds)-1)+")")
		for _, k := range kinds {
			fargs = append(fargs, string(k))
		}
	}
	filter, fargs = append(filter, where...), append(fargs, args...)
	query := cols
	if len(filter) > 0 {
		query += " WHERE " + strings.Join(filter, " AND ")
	}
	return query + order, append(fargs, limit+1)
}

// List returns one page of changes, newest first, and the cursor for the
// next page (nil on the last).
func (s *Store) List(ctx context.Context, q ListQuery) ([]Change, *Cursor, error) {
	limit := clampLimit(q.Limit)
	query, args := listSQL(q, limit)
	rows, err := s.d.R.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("history: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Change
	var ats []int64
	for rows.Next() {
		var c Change
		var at int64
		var kind string
		if err := rows.Scan(&c.ID, &at, &c.Stack, &kind, &c.Subject, &c.Detail); err != nil {
			return nil, nil, fmt.Errorf("history: list: %w", err)
		}
		c.At, c.Kind = db.Time(at), Kind(kind)
		out = append(out, c)
		ats = append(ats, at)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("history: list: %w", err)
	}
	if len(out) <= limit {
		return out, nil, nil
	}
	out = out[:limit]
	return out, &Cursor{At: ats[limit-1], ID: out[limit-1].ID}, nil
}

// lastChangeSQL is LastChange's query: one indexed max(at) per stack named,
// so its cost follows the number of stacks, not of changes.
func lastChangeSQL(stacks []string) (string, []any) {
	if stacks == nil {
		stacks = []string{}
	}
	names, _ := json.Marshal(stacks) // a []string always marshals
	return `SELECT s.value, (SELECT max(at) FROM changes WHERE stack = s.value) FROM json_each(?) AS s`, []any{string(names)}
}

// LastChange returns the time of the newest change of each of stacks; a
// stack without one is left out.
func (s *Store) LastChange(ctx context.Context, stacks []string) (map[string]time.Time, error) {
	query, args := lastChangeSQL(stacks)
	rows, err := s.d.R.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("history: last change: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var stack string
		var at sql.NullInt64
		if err := rows.Scan(&stack, &at); err != nil {
			return nil, fmt.Errorf("history: last change: %w", err)
		}
		if at.Valid {
			out[stack] = db.Time(at.Int64)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("history: last change: %w", err)
	}
	return out, nil
}

// Prune deletes changes older than Retention and returns how many it
// deleted. Fingerprints are kept.
func (s *Store) Prune(ctx context.Context) (int64, error) {
	cutoff := db.Millis(s.now().Add(-Retention))
	var n int64
	err := s.d.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM changes WHERE at < ?`, cutoff)
		if err != nil {
			return fmt.Errorf("history: prune: %w", err)
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}
