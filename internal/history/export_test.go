package history

import "log/slog"

// ListSQL is the query and arguments List runs for q (EXPLAIN tests).
func ListSQL(q ListQuery) (string, []any) { return listSQL(q, clampLimit(q.Limit)) }

// SetLog replaces the store's logger (tests that read it).
func SetLog(s *Store, l *slog.Logger) { s.log = l }
