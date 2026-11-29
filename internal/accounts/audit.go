package accounts

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Battleroid/lookout/internal/db"
)

// Audit writes one audit_log row in its own transaction.
func (s *Store) Audit(ctx context.Context, a Actor, action, target string, details map[string]any) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error { return auditTx(ctx, tx, a, action, target, details, s.now()) })
}

func auditTx(ctx context.Context, tx *sql.Tx, a Actor, action, target string, details map[string]any, now time.Time) error {
	if a.Via != "" {
		details = mergeDetails(details, map[string]any{"via": a.Via})
	}
	js := "{}"
	if len(details) > 0 {
		b, err := json.Marshal(details)
		if err != nil {
			return err
		}
		js = string(b)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (at, actor_user_id, ip, action, target, details) VALUES (?, ?, ?, ?, ?, ?)`,
		db.Millis(now), nullStr(a.UserID), nullStr(a.IP), action, nullStr(target), js)
	return err
}

func nullStr(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func mergeDetails(a, b map[string]any) map[string]any {
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
