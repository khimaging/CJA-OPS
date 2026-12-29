-- =============================================================================
--  Tax estimator (phase 3) — Creative Juice Agency CRM
--  Run once: Supabase → SQL Editor → New query → paste → Run. Safe to re-run.
--
--  Adds each member's resident (domicile) state. The resident state taxes all of
--  the member's income and gives a credit for tax paid to nonresident work-states;
--  the estimator uses it as the apportionment base. Everything the estimator
--  produces is an ESTIMATE to be verified against actual records before filing.
-- =============================================================================

ALTER TABLE team_members ADD COLUMN IF NOT EXISTS resident_state TEXT;

-- Optional: seed resident states (uncomment + edit, or set each in the app's
-- Team → Manage Profiles → Edit).
-- UPDATE team_members SET resident_state = 'GA' WHERE name = 'Kyle Harries';
-- UPDATE team_members SET resident_state = 'FL' WHERE name = 'Nate Blumberg';
