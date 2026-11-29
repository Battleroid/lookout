-- Marks an identity that was provisioned by redeeming a site invite. Such an
-- identity keeps its SSO access until an admin disables or removes the
-- account, even though its provider username is not on
-- LOOKOUT_OIDC_ALLOWED_USERS. Identities that are linked or provisioned
-- through the allowlist stay 0 and keep access only while listed.
ALTER TABLE user_identities ADD COLUMN via_invite INTEGER NOT NULL DEFAULT 0 CHECK (via_invite IN (0,1));
