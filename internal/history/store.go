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

// Store keeps stack fingerprints and the changes found between builds.
type Store struct {
	d   *db.DB
	now func() time.Time
	log *slog.Logger
}

// NewStore returns a Store on d that timestamps changes with now. It logs to
// slog.Default() until NewRunner gives it the runner's logger.
func NewStore(d *db.DB, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{d: d, now: now, log: slog.Default()}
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
// less would read as stacks disappearing or containers changing. A build
// skipped only because some containers were not inspected is logged, so a
// host-wide pause in history is visible.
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
			s.log.Warn("history: build skipped; some containers were not inspected")
			return false
		}
		return true
	}
	return false
}

// Apply diffs snap's managed stacks against the stored fingerprints, then
// writes the events and the new fingerprints in one transaction. It returns
// the number of events written. A snapshot that fails the gate records
// nothing. The first build on a database with no fingerprints and no changes
// (history has never run) is a silent baseline. Routes, and volumes, whose
// source is down are carried from the stored fingerprint, not diffed.
func (s *Store) Apply(ctx context.Context, snap inventory.Snapshot) (int, error) {
	if !s.gate(snap) {
		return 0, nil
	}
	// Routes come from the Caddyfile and are matched to stacks through the
	// manifests; volumes come from the manifests.
	carryRoutes := !sourceOK(snap, inventory.NameCaddyfile) || !sourceOK(snap, inventory.NameManifests)
	carryVolumes := !sourceOK(snap, inventory.NameManifests)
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
	err := s.d.Tx(ctx, func(tx *sql.Tx) error {
		written = 0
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
			if next != nil {
				carry(next, old, carryRoutes, carryVolumes)
			}
			if !baseline {
				n, err := writeEvents(ctx, tx, name, at, Diff(name, old, next))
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
		return 0, err
	}
	return written, nil
}

// carry copies routes and/or volumes from old into cur (or empties them when
// there is no old fingerprint), so a down source reads as "no change".
func carry(cur, old *StackFP, routes, volumes bool) {
	if routes {
		cur.Routes = []string{}
		if old != nil && old.Routes != nil {
			cur.Routes = slices.Clone(old.Routes)
		}
	}
	if volumes {
		cur.Volumes = []string{}
		if old != nil && old.Volumes != nil {
			cur.Volumes = slices.Clone(old.Volumes)
		}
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

// writeEvents writes evs for one stack, in order, within the caps: at most
// perApplyCap now, and at most perHourCap over the rolling hour, not counting
// Suppressed events. What is dropped becomes one Suppressed event, unless the
// stack already has one in the last hour. It returns the rows written.
func writeEvents(ctx context.Context, tx *sql.Tx, stack string, at int64, evs []Event) (int, error) {
	if len(evs) == 0 {
		return 0, nil
	}
	since := at - capWindow.Milliseconds()
	var recent int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM changes WHERE stack = ? AND at > ? AND kind != ?`,
		stack, since, string(Suppressed)).Scan(&recent); err != nil {
		return 0, fmt.Errorf("history: count recent: %w", err)
	}
	allowed := max(0, min(perApplyCap, perHourCap-recent, len(evs)))
	insert := func(k Kind, subject, detail string) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO changes (at, stack, kind, subject, detail) VALUES (?, ?, ?, ?, ?)`,
			at, stack, string(k), subject, detail)
		if err != nil {
			return fmt.Errorf("history: write change: %w", err)
		}
		return nil
	}
	for _, e := range evs[:allowed] {
		if err := insert(e.Kind, e.Subject, e.Detail); err != nil {
			return 0, err
		}
	}
	dropped := len(evs) - allowed
	if dropped == 0 {
		return allowed, nil
	}
	var already bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM changes WHERE stack = ? AND at > ? AND kind = ?)`,
		stack, since, string(Suppressed)).Scan(&already); err != nil {
		return 0, fmt.Errorf("history: check suppressed: %w", err)
	}
	if already {
		return allowed, nil
	}
	if err := insert(Suppressed, "", fmt.Sprintf("%d more changes suppressed", dropped)); err != nil {
		return 0, err
	}
	return allowed + 1, nil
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
// the index.
func listSQL(q ListQuery, limit int) (string, []any) {
	var where []string
	var args []any
	if q.Stack != "" {
		where = append(where, "stack = ?")
		args = append(args, q.Stack)
	}
	if len(q.Kinds) > 0 {
		where = append(where, "kind IN (?"+strings.Repeat(", ?", len(q.Kinds)-1)+")")
		for _, k := range q.Kinds {
			args = append(args, string(k))
		}
	}
	if q.Before != nil {
		where = append(where, "(at, id) < (?, ?)")
		args = append(args, q.Before.At, q.Before.ID)
	}
	query := "SELECT id, at, stack, kind, subject, detail FROM changes"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	return query + " ORDER BY at DESC, id DESC LIMIT ?", append(args, limit+1)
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

// LastChange returns the time of each stack's newest change.
func (s *Store) LastChange(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.d.R.QueryContext(ctx, `SELECT stack, max(at) FROM changes GROUP BY stack`)
	if err != nil {
		return nil, fmt.Errorf("history: last change: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var stack string
		var at int64
		if err := rows.Scan(&stack, &at); err != nil {
			return nil, fmt.Errorf("history: last change: %w", err)
		}
		out[stack] = db.Time(at)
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
