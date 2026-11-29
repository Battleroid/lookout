// Package invites implements site invites: an admin invites an email address
// with a role, and the one-time link opens a page where its owner picks a
// username and password, or continues with SSO, and gets an account. This
// package owns the store, the admin API and the public redeem page at
// /invite/{token}.
package invites

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"

	"github.com/Battleroid/lookout/internal/accounts"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/ids"
)

// Expiry is how long an invite works.
const Expiry = 7 * 24 * time.Hour

// States an invite is in, as the admin list shows it.
const (
	StatePending = "pending"
	StateUsed    = "used"
	StateRevoked = "revoked"
	StateExpired = "expired"
)

// Errors callers branch on.
var (
	ErrNotFound   = errors.New("invites: not found")
	ErrNotPending = errors.New("invites: already used or revoked")
)

// Invite is one invites row with the names it points at. The token is never
// part of it.
type Invite struct {
	ID            string     `json:"id"`
	Email         string     `json:"email"`
	Role          string     `json:"role"`
	CreatedBy     string     `json:"createdBy"`
	CreatedByName string     `json:"createdByName"`
	CreatedAt     time.Time  `json:"createdAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	SentAt        *time.Time `json:"sentAt"`
	UsedAt        *time.Time `json:"usedAt"`
	UsedBy        string     `json:"usedBy"`
	UsedByName    string     `json:"usedByName"`
	RevokedAt     *time.Time `json:"revokedAt"`
	State         string     `json:"state"`
}

// Pending reports whether the invite can still be redeemed.
func (i *Invite) Pending() bool { return i.State == StatePending }

// Store reads and writes invites. It implements accounts.Invites.
type Store struct {
	db  *db.DB
	acc *accounts.Store // audit entries go through it
	now func() time.Time
}

// NewStore returns a store on d. now is the clock (nil: time.Now).
func NewStore(d *db.DB, acc *accounts.Store, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{db: d, acc: acc, now: now}
}

var _ accounts.Invites = (*Store)(nil)

const cols = `i.id, i.email, i.role, coalesce(i.created_by, ''), coalesce(c.username, ''),
	i.created_at, i.expires_at, i.sent_at, i.used_at, coalesce(i.used_by, ''), coalesce(u.username, ''), i.revoked_at
	FROM invites i LEFT JOIN users c ON c.id = i.created_by LEFT JOIN users u ON u.id = i.used_by`

type scanner interface{ Scan(dest ...any) error }

func nullTime(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := db.Time(n.Int64)
	return &t
}

func (s *Store) scan(row scanner) (*Invite, error) {
	var (
		in                    Invite
		created, expires      int64
		sent, used, revokedAt sql.NullInt64
	)
	err := row.Scan(&in.ID, &in.Email, &in.Role, &in.CreatedBy, &in.CreatedByName,
		&created, &expires, &sent, &used, &in.UsedBy, &in.UsedByName, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	in.CreatedAt, in.ExpiresAt = db.Time(created), db.Time(expires)
	in.SentAt, in.UsedAt, in.RevokedAt = nullTime(sent), nullTime(used), nullTime(revokedAt)
	switch {
	case in.UsedAt != nil:
		in.State = StateUsed
	case in.RevokedAt != nil:
		in.State = StateRevoked
	case !s.now().Before(in.ExpiresAt):
		in.State = StateExpired
	default:
		in.State = StatePending
	}
	return &in, nil
}

// Create makes an invite for email (normalised) with role and audits it
// (invite.create). The raw token is returned once and never stored.
func (s *Store) Create(ctx context.Context, email, role string, actor accounts.Actor) (*Invite, string, error) {
	id := ids.New()
	raw, hash := newToken()
	now := s.now()
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		var by any
		if actor.UserID != "" {
			by = actor.UserID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO invites (id, token_hash, kind, email, role, created_by, created_at, expires_at)
			VALUES (?, ?, 'email', ?, ?, ?, ?, ?)`, id, hash, email, role, by, db.Millis(now), db.Millis(now.Add(Expiry))); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "invite.create", id, map[string]any{"email": email, "role": role})
	})
	if err != nil {
		return nil, "", err
	}
	in, err := s.Get(ctx, id)
	return in, raw, err
}

func (s *Store) audit(ctx context.Context, tx *sql.Tx, actor accounts.Actor, action, id string, details map[string]any) error {
	return s.acc.AuditTx(ctx, tx, actor, action, "invite:"+id, details)
}

// Get returns one invite.
func (s *Store) Get(ctx context.Context, id string) (*Invite, error) {
	return s.scan(s.db.R.QueryRowContext(ctx, `SELECT `+cols+` WHERE i.id = ?`, id)) // #nosec G202 -- cols is a constant
}

// List returns every invite, newest first.
func (s *Store) List(ctx context.Context) ([]Invite, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT `+cols+` ORDER BY i.created_at DESC, i.id`) // #nosec G202 -- cols is a constant
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Invite{}
	for rows.Next() {
		in, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *in)
	}
	return out, rows.Err()
}

// Lookup returns the pending invite for a raw token, or
// accounts.ErrInviteInvalid for anything else.
func (s *Store) Lookup(ctx context.Context, token string) (*Invite, error) {
	if !validShape(token) {
		return nil, accounts.ErrInviteInvalid
	}
	in, err := s.scan(s.db.R.QueryRowContext(ctx, `SELECT `+cols+` WHERE i.token_hash = ?`, hashToken(token))) // #nosec G202 -- cols is a constant
	if errors.Is(err, ErrNotFound) || (err == nil && !in.Pending()) {
		return nil, accounts.ErrInviteInvalid
	}
	return in, err
}

// Revoke ends a pending invite and audits it (invite.revoke).
func (s *Store) Revoke(ctx context.Context, id string, actor accounts.Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		var by any
		if actor.UserID != "" {
			by = actor.UserID
		}
		res, err := tx.ExecContext(ctx, `UPDATE invites SET revoked_at = ?, revoked_by = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`,
			db.Millis(s.now()), by, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM invites WHERE id = ?)`, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			return ErrNotPending
		}
		return s.audit(ctx, tx, actor, "invite.revoke", id, nil)
	})
}

// Delete removes an invite whose mail was refused. Only an unsent, unused
// row goes.
func (s *Store) Delete(ctx context.Context, id string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM invites WHERE id = ? AND used_at IS NULL AND sent_at IS NULL`, id)
		return err
	})
}

// MarkSent records that the invite's mail was handed to the sender and
// audits it (invite.send).
func (s *Store) MarkSent(ctx context.Context, id string, actor accounts.Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE invites SET sent_at = ? WHERE id = ?`, db.Millis(s.now()), id); err != nil {
			return err
		}
		return s.audit(ctx, tx, actor, "invite.send", id, nil)
	})
}

// ClaimTx implements accounts.Invites: one conditional UPDATE, so two
// redemptions of the same token can't both win.
func (s *Store) ClaimTx(ctx context.Context, tx *sql.Tx, token string, now time.Time) (*accounts.InviteClaim, error) {
	if !validShape(token) {
		return nil, accounts.ErrInviteInvalid
	}
	ms := db.Millis(now)
	c := accounts.InviteClaim{Kind: "email"}
	err := tx.QueryRowContext(ctx, `UPDATE invites SET used_at = ?
		WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?
		RETURNING id, email, role`, ms, hashToken(token), ms).Scan(&c.ID, &c.Email, &c.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, accounts.ErrInviteInvalid
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UsedByTx implements accounts.Invites.
func (s *Store) UsedByTx(ctx context.Context, tx *sql.Tx, inviteID, uid string) error {
	_, err := tx.ExecContext(ctx, `UPDATE invites SET used_by = ? WHERE id = ?`, uid, inviteID)
	return err
}

// Tokens are 256-bit random values, URL-safe base64 (43 characters); only
// their SHA-256 is stored.
func newToken() (raw string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashToken(raw)
}

func hashToken(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// validShape rejects malformed tokens before any lookup.
func validShape(raw string) bool {
	if len(raw) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil
}
