-- =============================================================================
--  Face ID / Touch ID sign-in (passkeys) — Creative Juice Agency CRM
--  Run once on the existing install: Supabase → SQL Editor → New query → paste → Run.
--  Safe to run more than once.
--  Pairs with login_security_migration.sql (which already adds the TOTP columns).
-- =============================================================================

-- One row per registered device. Only the public key is stored; the private key
-- never leaves the phone (it lives in iCloud Keychain and is unlocked by Face ID).
CREATE TABLE IF NOT EXISTS auth_passkeys (
  id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id      UUID        NOT NULL REFERENCES team_members(id) ON DELETE CASCADE,
  credential_id  TEXT        NOT NULL UNIQUE,
  public_key     TEXT        NOT NULL,
  counter        BIGINT      NOT NULL DEFAULT 0,
  transports     TEXT[]      NOT NULL DEFAULT '{}',
  device_name    TEXT        NOT NULL DEFAULT '',
  rp_id          TEXT        NOT NULL DEFAULT '',
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS auth_passkeys_member_idx ON auth_passkeys(member_id);

-- Single-use challenges for passkey sign-in / registration (expire after 5 minutes)
CREATE TABLE IF NOT EXISTS auth_challenges (
  challenge   TEXT        PRIMARY KEY,
  kind        TEXT        NOT NULL CHECK (kind IN ('register','login')),
  member_id   UUID        REFERENCES team_members(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL
);

-- Only the server (service key) reads these tables. No public policies on purpose.
ALTER TABLE auth_passkeys   ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_challenges ENABLE ROW LEVEL SECURITY;
