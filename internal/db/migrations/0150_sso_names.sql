-- Which OIDC subject first used a name that LOOKOUT_OIDC_ALLOWED_USERS lists
-- as a plain entry. A provider's users choose and change their names, so the
-- first subject to sign in or link under a listed name keeps it: another
-- subject presenting it is refused. Rows outlive an unlink, a rename and the
-- removal of the account, so a freed name can't be taken over. The name is
-- compared without regard to case.
CREATE TABLE sso_name_bindings (
  provider   TEXT    NOT NULL,                  -- OIDC issuer URL
  username   TEXT    NOT NULL COLLATE NOCASE,   -- preferred_username
  subject    TEXT    NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (provider, username)
) STRICT;

-- Names that existing identities already use are bound to their subjects, the
-- oldest first, so a name an account signed in under can't be taken over.
INSERT OR IGNORE INTO sso_name_bindings (provider, username, subject, created_at)
SELECT provider, username, subject, created_at FROM user_identities
WHERE username IS NOT NULL AND username != ''
ORDER BY created_at, rowid;
