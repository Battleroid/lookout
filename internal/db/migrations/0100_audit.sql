-- Audit log. Ids are 16 lowercase base32 characters (internal/ids);
-- timestamps are INTEGER unix milliseconds (UTC).

CREATE TABLE audit_log (
  id            INTEGER PRIMARY KEY,
  at            INTEGER NOT NULL,
  actor_user_id TEXT,                         -- NULL: CLI, SSO mapping, anonymous
  ip            TEXT,
  action        TEXT NOT NULL,                -- e.g. auth.login, user.create
  target        TEXT,                         -- e.g. user:<id>
  details       TEXT NOT NULL DEFAULT '{}'    -- JSON
) STRICT;
CREATE INDEX audit_log_at ON audit_log (at);
CREATE INDEX audit_log_actor ON audit_log (actor_user_id, id);
CREATE INDEX audit_log_action ON audit_log (action, id);
