-- =============================================================================
--  Login security — Creative Juice Agency CRM
--  Adds PIN-lockout + authenticator-app (TOTP) two-factor columns to team_members.
--
--  NOTE: these columns already exist on the live database (this migration was
--  originally run by hand before it was committed). It is written to be
--  idempotent — every statement uses IF NOT EXISTS — so running it again is a
--  no-op and safe. Its real job is to keep the repo able to rebuild the schema
--  from scratch, alongside supabase_migration.sql and passkeys_migration.sql.
--
--  Run in Supabase → SQL Editor → New query → paste → Run.
-- =============================================================================

-- PIN brute-force lockout -----------------------------------------------------
-- Counts consecutive bad PINs; after a threshold the account is locked until a
-- timestamp (see PIN_LOCKOUT_MS in api/index.js). Reset to 0 / NULL on success.
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS pin_failed_attempts INTEGER     NOT NULL DEFAULT 0;
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS pin_locked_until    TIMESTAMPTZ;

-- Authenticator-app two-factor (TOTP, RFC 6238) -------------------------------
-- totp_secret holds the base32 shared secret; totp_enabled gates whether login
-- demands a code; totp_verified_at records the last successful second factor.
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS totp_secret      VARCHAR(64);
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS totp_enabled     BOOLEAN     NOT NULL DEFAULT FALSE;
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS totp_verified_at TIMESTAMPTZ;
