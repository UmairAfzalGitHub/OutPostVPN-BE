-- Shield: how many ad, tracker and malware requests were blocked, per device and
-- UTC day (GET /v1/shield/stats).
--
-- Only counts are stored: no names, addresses or times finer than the day. Rows
-- older than the retention window are pruned by the reaper.

CREATE TABLE IF NOT EXISTS shield_daily (
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  day         DATE NOT NULL,                    -- UTC calendar day
  ads         BIGINT NOT NULL DEFAULT 0,
  trackers    BIGINT NOT NULL DEFAULT 0,
  malware     BIGINT NOT NULL DEFAULT 0,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, day)
);

CREATE INDEX IF NOT EXISTS shield_daily_day_idx ON shield_daily (day);

-- The node reports running totals per credential; keep the last reading so only
-- the difference is added, as with last_sample_rx / last_sample_tx.
ALTER TABLE ikev2_sessions
  ADD COLUMN IF NOT EXISTS last_sample_ads      BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_sample_trackers BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_sample_malware  BIGINT NOT NULL DEFAULT 0;
