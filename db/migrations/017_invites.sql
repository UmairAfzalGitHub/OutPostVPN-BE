-- Invite a friend (GET /v1/invites, POST /v1/invites/redeem).
--
-- A device shares its code; a new device that enters it and then really uses the
-- VPN earns bonus data for both. Bonus data has no expiry: it is spent only
-- after a month's allowance runs out and carries over.

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS invite_code TEXT UNIQUE,
  ADD COLUMN IF NOT EXISTS bonus_bytes BIGINT NOT NULL DEFAULT 0;  -- unspent

CREATE TABLE IF NOT EXISTS invites (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  inviter_id       UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- A device can be invited only once.
  invitee_id       UUID NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
  -- The friend's recorded usage when the code was entered; only use after that
  -- counts towards qualifying.
  baseline_bytes   BIGINT NOT NULL DEFAULT 0,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  qualified_at     TIMESTAMPTZ,                      -- rewards granted
  reward_bytes     BIGINT,                           -- what each rewarded side got
  inviter_rewarded BOOLEAN NOT NULL DEFAULT false,   -- false past the monthly limit
  CHECK (inviter_id <> invitee_id)
);

CREATE INDEX IF NOT EXISTS invites_inviter_idx ON invites (inviter_id, qualified_at);
