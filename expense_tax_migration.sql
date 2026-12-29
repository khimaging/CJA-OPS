-- =============================================================================
--  Expense tax categorization (phase 2) — Creative Juice Agency CRM
--  Run once: Supabase → SQL Editor → New query → paste → Run. Safe to re-run.
--
--  Adds the pieces needed to compute deductible expense totals correctly, and to
--  distinguish owner (partner) reimbursements from contractor ones for taxes:
--   • a 'meals' category (meals & entertainment are generally 50% deductible)
--   • an optional per-expense deductible % override (for the exceptions)
--   • an is_owner flag on each team member (owner/partner vs contractor)
--  Owner-reimbursement is then derived: payment_type='reimbursement' AND the
--  submitter is an owner. No tax math lives here; the app derives amounts.
-- =============================================================================

-- 1) Allow the new 'meals' category. Postgres can't edit a CHECK in place, so
--    drop and re-add. (Constraint name is the table default: expenses_category_check.)
ALTER TABLE expenses DROP CONSTRAINT IF EXISTS expenses_category_check;
ALTER TABLE expenses ADD CONSTRAINT expenses_category_check
  CHECK (category IN ('software','contractor','assets','advertising','printing','travel','equipment','meals','other'));

-- 2) Optional per-expense deductible % override (0–100). NULL = use the category
--    default (meals 50%, everything else 100%), applied in the app.
ALTER TABLE expenses ADD COLUMN IF NOT EXISTS deductible_pct NUMERIC;

-- 3) Owner/partner flag on the member profile. Owners (partners) are taxed on
--    K-1 / guaranteed payments and their reimbursements flow to a different form
--    than contractor reimbursements. Submitter on expenses already stores the
--    member id, so owner-reimbursement is derived from this flag + payment_type.
ALTER TABLE team_members ADD COLUMN IF NOT EXISTS is_owner BOOLEAN NOT NULL DEFAULT FALSE;

-- Optional: seed owners by name (uncomment + edit if you want to set them in SQL;
-- otherwise toggle each member in the app's Team → Manage Profiles).
-- UPDATE team_members SET is_owner = TRUE WHERE name IN ('Kyle Harries','Nate Blumberg');
