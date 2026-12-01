package history

// ListSQL is the query and arguments List runs for q (EXPLAIN tests).
func ListSQL(q ListQuery) (string, []any) { return listSQL(q, clampLimit(q.Limit)) }
