-- Invites: an admin sends a one-time link by email; whoever opens it picks a
-- username and password (or continues with SSO) and gets an account with the
-- invited role. The token is shown once, when the invite is made; only its
-- SHA-256 is stored.
CREATE TABLE invites (
  id         TEXT PRIMARY KEY,
  token_hash BLOB NOT NULL UNIQUE,
  kind       TEXT NOT NULL DEFAULT 'email' CHECK (kind = 'email'),
  email      TEXT NOT NULL,                     -- the recipient
  role       TEXT NOT NULL DEFAULT 'reader' CHECK (role IN ('admin', 'reader')),
  created_by TEXT REFERENCES users (id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  sent_at    INTEGER,                           -- when the mail was handed to the sender
  used_at    INTEGER,
  used_by    TEXT REFERENCES users (id) ON DELETE SET NULL,
  revoked_at INTEGER,
  revoked_by TEXT REFERENCES users (id) ON DELETE SET NULL
) STRICT;
CREATE INDEX invites_created ON invites (created_at);
