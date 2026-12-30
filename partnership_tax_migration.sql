-- Partnership-level tax: client-benefit state(s) on deals for market-based sourcing.
-- client_state: 2-letter code where the client receives the benefit of the service.
-- client_state_split: optional JSON {"CA":60,"NY":40} for a client that receives the
-- benefit across multiple states (percentages; when present, overrides client_state).
-- Both nullable — a deal with no client state is simply excluded from market-based
-- apportionment until set. No earnings/payment logic touches these fields.
--
-- Idempotent.

ALTER TABLE deals
  ADD COLUMN IF NOT EXISTS client_state text,
  ADD COLUMN IF NOT EXISTS client_state_split jsonb;
