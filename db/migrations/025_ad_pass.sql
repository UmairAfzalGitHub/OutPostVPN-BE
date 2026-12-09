-- A rewarded-ad pass: watching an ad lets a free device use Premium servers
-- until this time. Premium itself is unchanged; the pass only widens server
-- access, and the free data allowance still applies.

ALTER TABLE devices
  ADD COLUMN IF NOT EXISTS ad_pass_expires_at TIMESTAMPTZ;
