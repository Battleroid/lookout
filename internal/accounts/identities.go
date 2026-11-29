package accounts

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/db"
)

// Identity is an SSO account linked to a user.
type Identity struct {
	ID            int64
	UserID        string
	Provider      string // issuer URL
	Subject       string
	Username      string
	Email         string
	EmailVerified bool
	ViaInvite     bool // provisioned by an invite: allowed without the allowlist
	CreatedAt     time.Time
	LastLoginAt   *time.Time
}

// ErrIdentityTaken means the SSO account is already linked to a user.
var ErrIdentityTaken = errors.New("identity is already linked")

// ErrUserLinked means the user already has an identity from that provider.
var ErrUserLinked = errors.New("user already has an identity from that provider")

const identityCols = `id, user_id, provider, subject, coalesce(username, ''), coalesce(email, ''), email_verified, via_invite, created_at, last_login_at`

func scanIdentity(row scanner) (*Identity, error) {
	var (
		id       Identity
		verified int
		invited  int
		created  int64
		last     sql.NullInt64
	)
	if err := row.Scan(&id.ID, &id.UserID, &id.Provider, &id.Subject, &id.Username, &id.Email, &verified, &invited, &created, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	id.EmailVerified, id.ViaInvite = verified == 1, invited == 1
	id.CreatedAt, id.LastLoginAt = db.Time(created), nullTime(last)
	return &id, nil
}

// IdentityBySubject finds the identity for (provider, subject).
func (s *Store) IdentityBySubject(ctx context.Context, provider, subject string) (*Identity, error) {
	return scanIdentity(s.db.R.QueryRowContext(ctx, `SELECT `+identityCols+` FROM user_identities WHERE provider = ? AND subject = ?`, provider, subject))
}

// Identities lists a user's linked SSO accounts.
func (s *Store) Identities(ctx context.Context, uid string) ([]Identity, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT `+identityCols+` FROM user_identities WHERE user_id = ? ORDER BY created_at`, uid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Identity
	for rows.Next() {
		id, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *id)
	}
	return out, rows.Err()
}

// ssoProfile is what the provider told us at sign-in.
type ssoProfile struct {
	Provider      string
	Subject       string
	Username      string // raw preferred_username
	Email         string
	EmailVerified bool
}

func linkIdentityTx(ctx context.Context, tx *sql.Tx, uid string, p ssoProfile, viaInvite bool, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_identities (user_id, provider, subject, username, email, email_verified, via_invite, created_at, last_login_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, uid, p.Provider, p.Subject, nullStr(p.Username), nullStr(p.Email), boolInt(p.EmailVerified), boolInt(viaInvite),
		db.Millis(now), db.Millis(now))
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "UNIQUE constraint failed: user_identities.provider, user_identities.subject"):
			return ErrIdentityTaken
		case strings.Contains(msg, "UNIQUE constraint failed: user_identities.user_id, user_identities.provider"):
			return ErrUserLinked
		}
	}
	return err
}

func updateIdentityTx(ctx context.Context, tx *sql.Tx, id int64, p ssoProfile, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE user_identities SET username = ?, email = ?, email_verified = ?, last_login_at = ? WHERE id = ?`,
		nullStr(p.Username), nullStr(p.Email), boolInt(p.EmailVerified), db.Millis(now), id)
	return err
}

// errNameBound: another subject already holds the name.
var errNameBound = errors.New("name is bound to another subject")

// bindNameTx binds a plain allowlist name to the subject that uses it. The
// first subject keeps it (names compare without regard to case); another
// subject gets errNameBound. Bindings are never deleted.
func bindNameTx(ctx context.Context, tx *sql.Tx, provider, name, subject string, now time.Time) error {
	var holder string
	err := tx.QueryRowContext(ctx, `SELECT subject FROM sso_name_bindings WHERE provider = ? AND username = ?`, provider, name).Scan(&holder)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = tx.ExecContext(ctx, `INSERT INTO sso_name_bindings (provider, username, subject, created_at) VALUES (?, ?, ?, ?)`,
			provider, name, subject, db.Millis(now))
		return err
	case err != nil:
		return err
	case holder != subject:
		return errNameBound
	}
	return nil
}
