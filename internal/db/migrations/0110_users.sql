-- Accounts. A user has a password, an SSO identity, or both.

CREATE TABLE users (
  id                  TEXT PRIMARY KEY,
  username            TEXT NOT NULL COLLATE NOCASE UNIQUE,
  email               TEXT COLLATE NOCASE UNIQUE,
  email_verified_at   INTEGER,
  password_hash       TEXT,                   -- NULL: SSO only
  role                TEXT NOT NULL DEFAULT 'reader' CHECK (role IN ('admin', 'reader')),
  status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  -- Accounts an admin creates start with a temporary password; until its
  -- owner changes it, every page redirects to the password form.
  must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
  -- The WebAuthn user handle: 32 random bytes, made the first time a passkey
  -- is registered. Never the user id.
  webauthn_id         BLOB CHECK (webauthn_id IS NULL OR length(webauthn_id) = 32),
  created_at          INTEGER NOT NULL,
  updated_at          INTEGER NOT NULL,
  last_login_at       INTEGER
) STRICT;
CREATE UNIQUE INDEX users_webauthn_id ON users (webauthn_id) WHERE webauthn_id IS NOT NULL;
