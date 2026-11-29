-- Daily usage, for the apps' usage chart (GET /v1/usage/daily).
--
-- `usage_counters` keeps only a monthly total. This adds the same bytes split by
-- UTC day. Only byte counts are stored: no destinations, addresses or times
-- finer than the day. Rows older than the retention window are pruned by the
-- reaper (USAGE_DAILY_RETENTION_DAYS).
--
-- There is no backfill: usage from before this migration has no daily record,
-- and the API reports it separately as `untrackedBytes`.

CREATE TABLE IF NOT EXISTS usage_daily (
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  day         DATE NOT NULL,                    -- UTC calendar day
  used_bytes  BIGINT NOT NULL DEFAULT 0,        -- RX+TX combined
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (device_id, day)
);

CREATE INDEX IF NOT EXISTS usage_daily_day_idx ON usage_daily (day);
