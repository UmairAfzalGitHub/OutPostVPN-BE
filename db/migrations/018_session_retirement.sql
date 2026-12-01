-- A closed session is kept for a while instead of being deleted at once, so the
-- usage the node reports for it after the disconnect is still counted. `revoked`
-- and `active` mark it closed; this says since when, for the reaper.

ALTER TABLE ikev2_sessions
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
