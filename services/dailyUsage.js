'use strict';

const { query } = require('../db/pool');
const { currentPeriodStart, nextPeriodStart, periodKey, usedBytesThisPeriod } = require('./quota');

/**
 * Daily usage for the current period, behind GET /v1/usage/daily.
 *
 * Days are UTC calendar days, matching the monthly period.
 */

const TRACKING_MIGRATION = '015_usage_daily.sql';
const DAY_MS = 24 * 60 * 60 * 1000;
// Long enough to cover the whole of the current month and the one before.
const RETENTION_DAYS = Math.max(32, Number(process.env.USAGE_DAILY_RETENTION_DAYS || 62));

/** The UTC day daily records began: when the migration ran. */
async function trackingStartKey() {
  const { rows } = await query(
    `SELECT to_char(applied_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day
       FROM _migrations WHERE filename = $1`,
    [TRACKING_MIGRATION],
  );
  return rows.length ? rows[0].day : null;
}

/** Every day key from `first` to `last`, inclusive. */
function dayKeys(first, last) {
  const keys = [];
  for (let t = Date.parse(`${first}T00:00:00Z`); t <= Date.parse(`${last}T00:00:00Z`); t += DAY_MS) {
    keys.push(periodKey(new Date(t)));
  }
  return keys;
}

/**
 * @param {string} deviceId  the device row's id
 * @returns {Promise<{
 *   periodStart: string, resetsAt: string, today: string, trackedFrom: string,
 *   days: {date: string, bytes: number}[], untrackedBytes: number
 * }>}
 *   `days` covers every day from `trackedFrom` to `today`, with zeros filled in.
 *   `untrackedBytes` is usage counted this period that has no daily record
 *   (it happened before tracking began).
 */
async function dailyUsage(deviceId, now = new Date()) {
  const periodStart = periodKey(currentPeriodStart(now));
  const today = periodKey(now);
  const trackingStart = (await trackingStartKey()) || periodStart;
  // "YYYY-MM-DD" strings sort in date order.
  const trackedFrom = trackingStart > periodStart ? trackingStart : periodStart;

  const { rows } = await query(
    `SELECT to_char(day, 'YYYY-MM-DD') AS date, used_bytes
       FROM usage_daily
      WHERE device_id = $1 AND day >= $2 AND day <= $3`,
    [deviceId, periodStart, today],
  );
  const byDay = new Map(rows.map((r) => [r.date, Number(r.used_bytes)]));
  const days = dayKeys(trackedFrom, today).map((date) => ({ date, bytes: byDay.get(date) || 0 }));

  const tracked = days.reduce((sum, d) => sum + d.bytes, 0);
  const used = await usedBytesThisPeriod(deviceId, now);

  return {
    periodStart,
    resetsAt: nextPeriodStart(now).toISOString(),
    today,
    trackedFrom,
    days,
    untrackedBytes: Math.max(0, used - tracked),
  };
}

/** Delete daily records older than the retention window. Returns how many. */
async function pruneDailyUsage(now = new Date()) {
  const cutoff = periodKey(new Date(now.getTime() - RETENTION_DAYS * DAY_MS));
  const { rowCount } = await query('DELETE FROM usage_daily WHERE day < $1', [cutoff]);
  return rowCount;
}

module.exports = { dailyUsage, pruneDailyUsage, RETENTION_DAYS };
