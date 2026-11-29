package accounts

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
)

// Session lifetimes. Shorter than a typical app's: Lookout shows
// infrastructure detail.
const (
	SessionIdle     = 7 * 24 * time.Hour  // unused this long: signed out
	SessionAbsolute = 30 * 24 * time.Hour // signed out this long after sign-in regardless of use
	seenThrottle    = 5 * time.Minute     // last_seen moves at most this often per session
)

// Sessions stores browser sessions. last_seen updates are kept in memory and
// written in batches by Flush, so a request never causes a write.
type Sessions struct {
	db  *db.DB
	now func() time.Time

	mu      sync.Mutex
	pending map[string]int64 // hash (raw bytes as string) -> last seen, unix ms
}

// NewSessions returns a session store on d. A nil now means time.Now.
func NewSessions(d *db.DB, now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	return &Sessions{db: d, now: now, pending: map[string]int64{}}
}

// Create starts a session for uid inside tx and returns the cookie value.
// Each sign-in gets a new id, so a session id planted before sign-in is never
// promoted. method is auth.MethodPassword, MethodPasskey or MethodSSO.
func (m *Sessions) Create(ctx context.Context, tx *sql.Tx, uid, ip, ua, method string) (string, error) {
	raw, hash := newSecret()
	now := m.now()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at, ip, user_agent, method)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, hash, uid, db.Millis(now), db.Millis(now), db.Millis(now.Add(SessionAbsolute)),
		nullStr(ip), nullStr(ua), method)
	return raw, err
}

// Principal resolves a cookie value. It returns ErrNotFound when the session
// does not exist, has expired or idled out, or belongs to a user who is not
// active or whose role is unknown. It only reads; the last-seen time is
// batched in memory.
func (m *Sessions) Principal(ctx context.Context, raw string) (*auth.Principal, error) {
	p, _, err := m.lookup(ctx, raw)
	return p, err
}

// lookup is Principal that also reports whether the user has a second factor
// (an authenticator app or a passkey), read in the same query.
func (m *Sessions) lookup(ctx context.Context, raw string) (*auth.Principal, bool, error) {
	if !validSecretShape(raw) {
		return nil, false, ErrNotFound
	}
	hash := hashSecret(raw)
	var (
		uid, username, role, status, method string
		seen, exp                           int64
		must, hasFactor                     bool
	)
	err := m.db.R.QueryRowContext(ctx, `SELECT s.user_id, s.last_seen_at, s.expires_at, s.method,
		u.username, u.role, u.status, u.must_change_password,
		EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id) OR EXISTS (SELECT 1 FROM webauthn_credentials c WHERE c.user_id = u.id)
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, hash).Scan(&uid, &seen, &exp, &method,
		&username, &role, &status, &must, &hasFactor)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	nowMs := db.Millis(m.now())
	key := string(hash)
	m.mu.Lock()
	if p, ok := m.pending[key]; ok && p > seen {
		seen = p
	}
	m.mu.Unlock()
	if nowMs >= exp || nowMs-seen >= SessionIdle.Milliseconds() || status != StatusActive || !validRole(role) {
		return nil, false, ErrNotFound
	}
	if nowMs-seen >= seenThrottle.Milliseconds() {
		m.mu.Lock()
		m.pending[key] = nowMs
		m.mu.Unlock()
	}
	return &auth.Principal{UserID: uid, Username: username, Role: role, SessionID: hex.EncodeToString(hash), Method: method, MustChangePassword: must}, hasFactor, nil
}

// CreatedAt is when the session with id (hex, as in Principal.SessionID) was
// made; the zero time when it is gone.
func (m *Sessions) CreatedAt(ctx context.Context, id string) time.Time {
	hash, err := hex.DecodeString(id)
	if err != nil || len(hash) != 32 {
		return time.Time{}
	}
	var at int64
	if err := m.db.R.QueryRowContext(ctx, `SELECT created_at FROM sessions WHERE id = ?`, hash).Scan(&at); err != nil {
		return time.Time{}
	}
	return db.Time(at)
}

// revokeOthersTx ends uid's sessions except keepID (hex, as in
// Principal.SessionID), inside tx.
func (m *Sessions) revokeOthersTx(ctx context.Context, tx *sql.Tx, uid, keepID string) error {
	keep, err := hex.DecodeString(keepID)
	if err != nil || len(keep) != 32 { // not a session id: keep nothing
		_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, uid)
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id != ?`, uid, keep)
	return err
}

// Flush writes batched last_seen updates.
func (m *Sessions) Flush(ctx context.Context) error {
	m.mu.Lock()
	batch := make(map[string]int64, len(m.pending))
	for k, v := range m.pending {
		batch[k] = v
	}
	m.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `UPDATE sessions SET last_seen_at = max(last_seen_at, ?) WHERE id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		for k, seen := range batch {
			if _, err := stmt.ExecContext(ctx, seen, []byte(k)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err // pending is untouched, so a transient failure loses nothing
	}
	// Forget only what was written; a session seen again meanwhile stays.
	m.mu.Lock()
	for k, v := range batch {
		if m.pending[k] == v {
			delete(m.pending, k)
		}
	}
	m.mu.Unlock()
	return nil
}

// Delete ends one session by cookie value.
func (m *Sessions) Delete(ctx context.Context, raw string) error {
	if !validSecretShape(raw) {
		return nil
	}
	return m.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, hashSecret(raw))
		return err
	})
}

// DeleteByID ends one session by its id (hex, as in Principal.SessionID).
func (m *Sessions) DeleteByID(ctx context.Context, id string) error {
	hash, err := hex.DecodeString(id)
	if err != nil || len(hash) != 32 {
		return nil //nolint:nilerr // not a session id: nothing to end
	}
	return m.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, hash)
		return err
	})
}

// Sweep deletes expired and idle sessions.
func (m *Sessions) Sweep(ctx context.Context) error {
	now := db.Millis(m.now())
	return m.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR last_seen_at <= ?`, now, now-SessionIdle.Milliseconds())
		return err
	})
}

// SessionInfo is one live session as the account page lists it.
type SessionInfo struct {
	ID         string    `json:"id"` // hex, as in Principal.SessionID
	Current    bool      `json:"current"`
	Method     string    `json:"method"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"userAgent"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
}

// List returns uid's live sessions, newest first; current is the id of the
// caller's own session.
func (m *Sessions) List(ctx context.Context, uid, current string) ([]SessionInfo, error) {
	now := db.Millis(m.now())
	rows, err := m.db.R.QueryContext(ctx, `SELECT id, created_at, last_seen_at, coalesce(ip, ''), coalesce(user_agent, ''), method
		FROM sessions WHERE user_id = ? AND expires_at > ? AND last_seen_at > ? ORDER BY created_at DESC, id`,
		uid, now, now-SessionIdle.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []SessionInfo{}
	for rows.Next() {
		var (
			id            []byte
			created, seen int64
			si            SessionInfo
		)
		if err := rows.Scan(&id, &created, &seen, &si.IP, &si.UserAgent, &si.Method); err != nil {
			return nil, err
		}
		m.mu.Lock()
		if p, ok := m.pending[string(id)]; ok && p > seen {
			seen = p
		}
		m.mu.Unlock()
		si.ID = hex.EncodeToString(id)
		si.Current = si.ID == current
		si.CreatedAt, si.LastSeenAt = db.Time(created), db.Time(seen)
		out = append(out, si)
	}
	return out, rows.Err()
}

// RevokeOwned ends session id (hex) when it belongs to uid; ErrNotFound
// otherwise, so one user can't end another's.
func (m *Sessions) RevokeOwned(ctx context.Context, uid, id string) error {
	hash, err := hex.DecodeString(id)
	if err != nil || len(hash) != 32 {
		return ErrNotFound
	}
	return m.db.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ? AND user_id = ?`, hash, uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// RevokeOthers ends every session of uid except keepID (hex) and returns how many.
func (m *Sessions) RevokeOthers(ctx context.Context, uid, keepID string) (int, error) {
	n := 0
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		keep, err := hex.DecodeString(keepID)
		if err != nil || len(keep) != 32 {
			return errors.New("accounts: not a session id") // never delete everything on a bad id
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id != ?`, uid, keep)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		n = int(c)
		return nil
	})
	return n, err
}
