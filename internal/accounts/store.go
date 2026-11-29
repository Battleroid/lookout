package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Battleroid/lookout/internal/auth"
	"github.com/Battleroid/lookout/internal/db"
	"github.com/Battleroid/lookout/internal/ids"
)

// Store errors callers branch on.
var (
	ErrNotFound      = errors.New("not found")
	ErrUsernameTaken = errors.New("username is taken")
	ErrEmailTaken    = errors.New("email address is in use")
	ErrBadUsername   = errors.New("username must be 1-32 letters, digits, '.', '_' or '-', starting with a letter or digit")
	ErrBadEmail      = errors.New("email address is not valid")
	ErrBadRole       = errors.New("role must be admin or reader")
	ErrHasUsers      = errors.New("an account already exists")
	// ErrLastAdmin: the change would leave no active admin.
	ErrLastAdmin = errors.New("that is the last admin: promote another account first")
)

// User statuses.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// User is an account.
type User struct {
	ID                 string
	Username           string
	Email              string // "" when the account has none
	EmailVerifiedAt    *time.Time
	PasswordHash       string // "" for SSO-only accounts; never shown
	Role               string // auth.RoleAdmin or auth.RoleReader
	Status             string
	MustChangePassword bool
	CreatedAt          time.Time
	LastLoginAt        *time.Time
}

// HasPassword reports whether the account can sign in with a password.
func (u User) HasPassword() bool { return u.PasswordHash != "" }

// Active reports whether the account may sign in.
func (u User) Active() bool { return u.Status == StatusActive }

// Store reads and writes accounts. Every write is one db.Tx; passwords are
// hashed before the transaction starts.
type Store struct {
	db  *db.DB
	now func() time.Time
}

// NewStore returns a store on d. A nil now means time.Now.
func NewStore(d *db.DB, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{db: d, now: now}
}

const userCols = `id, username, email, email_verified_at, password_hash, role, status, must_change_password, created_at, last_login_at`

type scanner interface{ Scan(dest ...any) error }

func nullTime(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := db.Time(n.Int64)
	return &t
}

func scanUser(row scanner) (User, error) {
	var (
		u              User
		email, hash    sql.NullString
		verified, last sql.NullInt64
		created        int64
		must           int
	)
	if err := row.Scan(&u.ID, &u.Username, &email, &verified, &hash, &u.Role, &u.Status, &must, &created, &last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, ErrNotFound
		}
		return User{}, err
	}
	u.Email, u.PasswordHash, u.MustChangePassword = email.String, hash.String, must != 0
	u.EmailVerifiedAt, u.LastLoginAt, u.CreatedAt = nullTime(verified), nullTime(last), db.Time(created)
	return u, nil
}

func (s *Store) userWhere(ctx context.Context, where string, args ...any) (User, error) {
	return scanUser(s.db.R.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE `+where, args...)) // #nosec G202 -- where is a constant from this package
}

// UserByID returns the user with id.
func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return s.userWhere(ctx, `id = ?`, id)
}

// UserByUsername finds a user by name (case-insensitive).
func (s *Store) UserByUsername(ctx context.Context, name string) (User, error) {
	return s.userWhere(ctx, `username = ?`, name)
}

// UserByEmail finds a user by email (case-insensitive).
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	if email == "" {
		return User{}, ErrNotFound
	}
	return s.userWhere(ctx, `email = ?`, email)
}

// UserByLogin finds a user by username, or by email when login contains '@'.
func (s *Store) UserByLogin(ctx context.Context, login string) (User, error) {
	if strings.Contains(login, "@") {
		return s.UserByEmail(ctx, login)
	}
	return s.UserByUsername(ctx, login)
}

// ListUsers returns every account, by username.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of accounts.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.R.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

// ValidUsername checks the username rules.
func ValidUsername(name string) error {
	if !usernameRE.MatchString(name) {
		return ErrBadUsername
	}
	return nil
}

// NormalizeEmail trims and checks an address (the common local@domain shape).
func NormalizeEmail(email string) (string, error) {
	email = strings.TrimSpace(email)
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || domain == "" || len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>,;\"") ||
		strings.Contains(domain, "@") || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", ErrBadEmail
	}
	return email, nil
}

// NewUser describes an account to create.
type NewUser struct {
	Username      string
	Email         string // optional
	EmailVerified bool
	Password      string // plain text; "" makes an SSO-only account
	Role          string // "" means reader
	// MustChangePassword makes the first sign-in change the password (a
	// temporary one an admin handed over). Ignored without a password.
	MustChangePassword bool
}

func validRole(r string) bool { return r == auth.RoleAdmin || r == auth.RoleReader }

// prepared is a NewUser that passed validation, with its password hashed.
type prepared struct {
	NewUser
	hash string
}

// prepare validates nu and hashes its password. It runs before any
// transaction: Argon2id is slow, and the write connection is single.
func prepare(ctx context.Context, nu NewUser) (prepared, error) {
	if err := ValidUsername(nu.Username); err != nil {
		return prepared{}, err
	}
	if nu.Email != "" {
		e, err := NormalizeEmail(nu.Email)
		if err != nil {
			return prepared{}, err
		}
		nu.Email = e
	}
	if nu.Role == "" {
		nu.Role = auth.RoleReader
	}
	if !validRole(nu.Role) {
		return prepared{}, ErrBadRole
	}
	p := prepared{NewUser: nu}
	if nu.Password != "" {
		if err := auth.CheckPassword(nu.Password); err != nil {
			return prepared{}, err
		}
		h, err := auth.HashPassword(ctx, nu.Password)
		if err != nil {
			return prepared{}, err
		}
		p.hash = h
	}
	return p, nil
}

func mapConstraint(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed: users.username"):
		return ErrUsernameTaken
	case strings.Contains(msg, "UNIQUE constraint failed: users.email"):
		return ErrEmailTaken
	}
	return err
}

func createUserTx(ctx context.Context, tx *sql.Tx, p prepared, now time.Time) (string, error) {
	var email, hash, verified any
	if p.Email != "" {
		email = p.Email
		if p.EmailVerified {
			verified = db.Millis(now)
		}
	}
	must := 0
	if p.hash != "" {
		hash = p.hash
		if p.MustChangePassword {
			must = 1
		}
	}
	id := ids.New()
	_, err := tx.ExecContext(ctx, `INSERT INTO users (id, username, email, email_verified_at, password_hash, role, must_change_password, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, p.Username, email, verified, hash, p.Role, must, db.Millis(now), db.Millis(now))
	if err != nil {
		return "", mapConstraint(err)
	}
	return id, nil
}

// CreateUser creates an account.
func (s *Store) CreateUser(ctx context.Context, nu NewUser, actor Actor) (User, error) {
	p, err := prepare(ctx, nu)
	if err != nil {
		return User{}, err
	}
	var id string
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if id, err = createUserTx(ctx, tx, p, s.now()); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.create", userTarget(id), map[string]any{"username": p.Username, "role": p.Role}, s.now())
	})
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// RevokeResetChallengesTx deletes the pending password-reset links of uid.
// A change of the account's email address calls it in its transaction, so a
// link mailed to the old address can't be used afterwards.
func (s *Store) RevokeResetChallengesTx(ctx context.Context, tx *sql.Tx, uid string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = ? AND kind = ?`, uid, ChallengePasswordReset)
	return err
}

// PreparedUser is a NewUser that passed validation, with its password hashed.
type PreparedUser struct{ p prepared }

// PrepareUser validates nu and hashes its password. Call it before the
// transaction that CreateUserTx runs in: Argon2id is slow.
func PrepareUser(ctx context.Context, nu NewUser) (PreparedUser, error) {
	p, err := prepare(ctx, nu)
	return PreparedUser{p}, err
}

// ForInvite sets the address (proven, so verified) and role of a claimed
// invite on the prepared user.
func (pu PreparedUser) ForInvite(email, role string) PreparedUser {
	pu.p.Email, pu.p.EmailVerified, pu.p.Role = email, true, role
	return pu
}

// CreateUserTx creates the account inside tx and returns its id. The caller
// audits it. ErrUsernameTaken and ErrEmailTaken are returned as such.
func (s *Store) CreateUserTx(ctx context.Context, tx *sql.Tx, pu PreparedUser) (string, error) {
	if !validRole(pu.p.Role) {
		return "", ErrBadRole
	}
	return createUserTx(ctx, tx, pu.p, s.now())
}

// AuditTx writes an audit entry inside tx.
func (s *Store) AuditTx(ctx context.Context, tx *sql.Tx, a Actor, action, target string, details map[string]any) error {
	return auditTx(ctx, tx, a, action, target, details, s.now())
}

// CreateFirstAdmin creates an admin account only while no account exists: the
// check and the insert are one write transaction, so two setup submissions
// can't both succeed. It returns ErrHasUsers otherwise.
func (s *Store) CreateFirstAdmin(ctx context.Context, nu NewUser) (User, error) {
	nu.Role = auth.RoleAdmin
	p, err := prepare(ctx, nu)
	if err != nil {
		return User{}, err
	}
	var id string
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrHasUsers
		}
		var err error
		if id, err = createUserTx(ctx, tx, p, s.now()); err != nil {
			return err
		}
		return auditTx(ctx, tx, Actor{}, "user.create", userTarget(id), map[string]any{"username": p.Username, "role": p.Role, "via": "setup"}, s.now())
	})
	if err != nil {
		return User{}, err
	}
	return s.UserByID(ctx, id)
}

// Rehash replaces the password hash old, made with old parameters, by hash.
// It does nothing when the password changed in the meantime.
func (s *Store) Rehash(ctx context.Context, uid, old, hash string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?`, hash, uid, old)
		return err
	})
}

// userStateTx reads the role and status of uid in tx.
func userStateTx(ctx context.Context, tx *sql.Tx, uid string) (role, status string, err error) {
	err = tx.QueryRowContext(ctx, `SELECT role, status FROM users WHERE id = ?`, uid).Scan(&role, &status)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return role, status, err
}

// guardLastAdminTx returns ErrLastAdmin when uid is the only active admin.
// It runs in the same transaction as the change it guards.
func guardLastAdminTx(ctx context.Context, tx *sql.Tx, uid, role, status string) error {
	if role != auth.RoleAdmin || status != StatusActive {
		return nil
	}
	var others int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?`, uid).Scan(&others); err != nil {
		return err
	}
	if others == 0 {
		return ErrLastAdmin
	}
	return nil
}

// revokeAllTx ends every session of uid and drops their sign-in challenges
// (a second step or a ceremony in progress must not outlive the change).
func revokeAllTx(ctx context.Context, tx *sql.Tx, uid string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, uid); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = ?`, uid)
	return err
}

// SetRole changes a user's role. A demotion ends the user's sessions. The
// last active admin can't be demoted (ErrLastAdmin).
func (s *Store) SetRole(ctx context.Context, uid, role string, actor Actor) error {
	_, err := s.SetRoleChanged(ctx, uid, role, actor)
	return err
}

// SetRoleChanged is SetRole that says whether the role changed, as decided
// inside the transaction (the role it replaced, not an earlier read).
func (s *Store) SetRoleChanged(ctx context.Context, uid, role string, actor Actor) (bool, error) {
	if !validRole(role) {
		return false, ErrBadRole
	}
	changed := false
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		changed = false
		old, status, err := userStateTx(ctx, tx, uid)
		if err != nil {
			return err
		}
		if old == role {
			return nil
		}
		if role != auth.RoleAdmin {
			if err := guardLastAdminTx(ctx, tx, uid, old, status); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, role, db.Millis(s.now()), uid); err != nil {
			return err
		}
		if old == auth.RoleAdmin {
			if err := revokeAllTx(ctx, tx, uid); err != nil {
				return err
			}
		}
		changed = true
		return auditTx(ctx, tx, actor, "user.role_change", userTarget(uid), map[string]any{"from": old, "to": role}, s.now())
	})
	return changed && err == nil, err
}

// Disable bars a user from signing in and ends their sessions. The last
// active admin can't be disabled (ErrLastAdmin).
func (s *Store) Disable(ctx context.Context, uid string, actor Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		role, status, err := userStateTx(ctx, tx, uid)
		if err != nil {
			return err
		}
		if status == StatusDisabled {
			return nil
		}
		if err := guardLastAdminTx(ctx, tx, uid, role, status); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET status = 'disabled', updated_at = ? WHERE id = ?`, db.Millis(s.now()), uid); err != nil {
			return err
		}
		if err := revokeAllTx(ctx, tx, uid); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.disable", userTarget(uid), nil, s.now())
	})
}

// Enable lets a disabled user sign in again.
func (s *Store) Enable(ctx context.Context, uid string, actor Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, status, err := userStateTx(ctx, tx, uid)
		if err != nil {
			return err
		}
		if status == StatusActive {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET status = 'active', updated_at = ? WHERE id = ?`, db.Millis(s.now()), uid); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.enable", userTarget(uid), nil, s.now())
	})
}

// OtherActiveAdmins counts the active admins besides uid.
func (s *Store) OtherActiveAdmins(ctx context.Context, uid string) (int, error) {
	var n int
	err := s.db.R.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?`, uid).Scan(&n)
	return n, err
}

// SetEmail changes uid's address (an empty email clears it). The address is
// unverified afterwards, and the password-reset links mailed to the old one
// die in the same transaction. ErrEmailTaken when another account has it.
func (s *Store) SetEmail(ctx context.Context, uid, email string, actor Actor) error {
	return mapConstraint(s.db.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET email = ?, email_verified_at = NULL, updated_at = ? WHERE id = ?`,
			nullStr(email), db.Millis(s.now()), uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := s.RevokeResetChallengesTx(ctx, tx, uid); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.email_change", userTarget(uid), nil, s.now())
	}))
}

// Remove deletes a user; their sessions, identities and factors go with them.
// The last active admin can't be removed (ErrLastAdmin).
func (s *Store) Remove(ctx context.Context, uid string, actor Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		role, status, err := userStateTx(ctx, tx, uid)
		if err != nil {
			return err
		}
		if err := guardLastAdminTx(ctx, tx, uid, role, status); err != nil {
			return err
		}
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, uid).Scan(&name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, uid); err != nil {
			return err
		}
		return auditTx(ctx, tx, actor, "user.remove", userTarget(uid), map[string]any{"username": name, "role": role}, s.now())
	})
}

// ResetPassword sets uid's password (the admin CLI's recovery path): the new
// hash, must_change_password when mustChange (a temporary password the admin
// hands over), and every session ended, in one transaction.
func (s *Store) ResetPassword(ctx context.Context, uid, pw string, mustChange bool, actor Actor) error {
	if err := auth.CheckPassword(pw); err != nil {
		return err
	}
	hash, err := auth.HashPassword(ctx, pw)
	if err != nil {
		return err
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		return resetPasswordTx(ctx, tx, uid, hash, mustChange, actor, nil, s.now())
	})
}

// resetPasswordTx stores a new password hash for uid and ends every session
// and challenge of theirs; extra goes into the audit entry.
func resetPasswordTx(ctx context.Context, tx *sql.Tx, uid, hash string, mustChange bool, actor Actor, extra map[string]any, now time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE id = ?`,
		hash, boolInt(mustChange), db.Millis(now), uid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := revokeAllTx(ctx, tx, uid); err != nil {
		return err
	}
	return auditTx(ctx, tx, actor, "user.password_reset", userTarget(uid), mergeDetails(map[string]any{"mustChange": mustChange}, extra), now)
}

// ResetMFA removes every second factor of uid (passkeys, authenticator app,
// recovery codes and challenges in progress) and ends their sessions, for an
// owner who lost their factors.
func (s *Store) ResetMFA(ctx context.Context, uid string, actor Actor) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, _, err := userStateTx(ctx, tx, uid); err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM webauthn_credentials WHERE user_id = ?`,
			`DELETE FROM user_totp WHERE user_id = ?`,
			`DELETE FROM recovery_codes WHERE user_id = ?`,
			`DELETE FROM auth_challenges WHERE user_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, uid); err != nil {
				return err
			}
		}
		return auditTx(ctx, tx, actor, "user.mfa_reset", userTarget(uid), nil, s.now())
	})
}

func (s *Store) touchLoginTx(ctx context.Context, tx *sql.Tx, uid string) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, db.Millis(s.now()), uid)
	return err
}

func userTarget(id string) string { return "user:" + id }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Secrets: 256-bit random values, URL-safe base64; only their SHA-256 is stored.

func newSecret() (raw string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("accounts: crypto/rand: %v", err)) // never fails on supported platforms
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashSecret(raw)
}

func hashSecret(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}

// validSecretShape rejects obviously malformed tokens before any lookup.
func validSecretShape(raw string) bool {
	if len(raw) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(raw)
	return err == nil
}
