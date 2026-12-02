package history

// ListSQL is the query and arguments List runs for q (EXPLAIN tests).
func ListSQL(q ListQuery) (string, []any) { return listSQL(q, clampLimit(q.Limit)) }

// LastChangeSQL is the query and arguments LastChange runs for stacks.
func LastChangeSQL(stacks []string) (string, []any) { return lastChangeSQL(stacks) }
