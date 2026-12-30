-- Work-day classification: distinguish days actually WORKED from presence-only days.
-- A painted work_days row records physical location on a date (incl. 'INTL' for
-- international). The `worked` flag says whether that day counts for tax
-- apportionment. Default FALSE: a day counts as worked only when a task is due
-- that day (auto) or the member marks it worked. International work days are
-- apportioned to the member's resident state by the app (no foreign tax here).
--
-- Idempotent.

ALTER TABLE work_days
  ADD COLUMN IF NOT EXISTS worked boolean NOT NULL DEFAULT false;

-- (state already holds 2-letter US codes; 'INTL' is now also permitted. If a CHECK
-- constraint restricts state, drop/re-add it here. No such constraint exists in the
-- base schema, so nothing to change.)
