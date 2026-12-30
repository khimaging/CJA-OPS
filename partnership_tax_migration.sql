-- Partnership-level tax: client-benefit state(s) on deals for market-based sourcing.
-- client_state: 2-letter code where the client receives the benefit of the service.
-- client_state_split: optional JSON {"CA":60,"NY":40} for a client that receives the
-- benefit across multiple states (percentages; when present, overrides client_state).
-- Both nullable — a deal with no client state is simply excluded from market-based
-- apportionment until set. No earnings/payment logic touches these fields.
--
-- Idempotent.

-- Client-benefit state lives on the CLIENT (a property of the client, set once).
ALTER TABLE clients
  ADD COLUMN IF NOT EXISTS state text;

-- A deal may OPTIONALLY override the client's state when a specific engagement was
-- sourced to a different state, or split across states. Both nullable; when unset,
-- the deal inherits the client's state.
ALTER TABLE deals
  ADD COLUMN IF NOT EXISTS client_state text,
  ADD COLUMN IF NOT EXISTS client_state_split jsonb;
