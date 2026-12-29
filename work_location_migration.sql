-- =============================================================================
--  Work-location log (state income tax) — Creative Juice Agency CRM
--  Run once: Supabase → SQL Editor → New query → paste → Run. Safe to re-run.
--
--  Records which US state each team member was working in on each day. Days-worked
--  per state is the basis states use to apportion a partner's share of partnership
--  income across states. This table is pure data capture — no tax math lives here.
--  Figures derived from it are ESTIMATES to be verified against actual records
--  before any tax filing.
-- =============================================================================

CREATE TABLE IF NOT EXISTS work_days (
  id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  member_id   UUID        NOT NULL REFERENCES team_members(id) ON DELETE CASCADE,
  work_date   DATE        NOT NULL,
  state       TEXT        NOT NULL,          -- 2-letter USPS code, e.g. 'CA','TX'
  note        TEXT,                          -- optional (e.g. a trip or client)
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  -- one state per person per day; re-assigning a day updates the row in place
  UNIQUE (member_id, work_date)
);
CREATE INDEX IF NOT EXISTS work_days_member_date_idx ON work_days(member_id, work_date);
CREATE INDEX IF NOT EXISTS work_days_date_idx ON work_days(work_date);

-- Server (service key) only; no public policies on purpose.
ALTER TABLE work_days ENABLE ROW LEVEL SECURITY;
