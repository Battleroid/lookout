package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/ids"
)

func TestSchema(t *testing.T) {
	d := openTest(t)
	ctx := context.Background()
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	rows, err := d.R.QueryContext(ctx, `SELECT name, strict FROM pragma_table_list WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var name string
		var strict int
		if err := rows.Scan(&name, &strict); err != nil {
			t.Fatal(err)
		}
		seen[name] = true
		if strict != 1 {
			t.Errorf("table %s is not STRICT", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"audit_log", "users", "sessions", "user_identities", "webauthn_credentials",
		"user_totp", "recovery_codes", "auth_challenges", "invites", "schema_migrations"} {
		if !seen[want] {
			t.Errorf("table %s missing", want)
		}
	}

	for name, pool := range map[string]*sql.DB{"W": d.W, "R": d.R} {
		var fk int
		if err := pool.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
			t.Errorf("%s: PRAGMA foreign_keys = %d, %v", name, fk, err)
		}
	}

	if _, err := d.W.ExecContext(ctx, `INSERT INTO users (id, username, role, created_at, updated_at) VALUES (?, 'ann', 'user', 0, 0)`, ids.New()); err == nil ||
		!strings.Contains(err.Error(), "CHECK") {
		t.Errorf("role 'user' should fail the CHECK, got %v", err)
	}
	var role string
	if _, err := d.W.ExecContext(ctx, `INSERT INTO users (id, username, created_at, updated_at) VALUES ('u1', 'bob', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := d.W.QueryRowContext(ctx, `SELECT role FROM users WHERE id = 'u1'`).Scan(&role); err != nil || role != "reader" {
		t.Errorf("default role %q %v", role, err)
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO users (id, username, created_at, updated_at) VALUES ('u2', 'BOB', 0, 0)`); err == nil {
		t.Error("usernames are unique ignoring case")
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO invites (id, token_hash, kind, email, created_at, expires_at) VALUES ('i1', x'01', 'link', 'a@example.com', 0, 1)`); err == nil {
		t.Error("invite kind other than 'email' should fail")
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO invites (id, token_hash, email, role, created_at, expires_at) VALUES ('i2', x'02', 'a@example.com', 'user', 0, 1)`); err == nil {
		t.Error("invite role 'user' should fail")
	}
	// Deleting a user removes their sessions (foreign keys are enforced).
	if _, err := d.W.ExecContext(ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen_at, expires_at) VALUES (x'03', 'u1', 0, 0, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `DELETE FROM users WHERE id = 'u1'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.W.QueryRowContext(ctx, `SELECT count(*) FROM sessions`).Scan(&n); err != nil || n != 0 {
		t.Errorf("sessions after user delete: %d %v", n, err)
	}
}
