'use strict';

const { query, pool } = require('../db/pool');
const { freePlan, premiumPlan } = require('./config');

/**
 * Quota ledger. Postgres holds the authoritative monthly RX+TX total per
 * DEVICE; the node kernel is the real enforcer (BACKEND.md section 6). These
 * helpers decide the numbers and keep the ledger.
 */

/** First day of the current month, 00:00 UTC, as a JS Date. */
function currentPeriodStart(now = new Date()) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
}

/** First day of the NEXT month, 00:00 UTC — when the counter resets. */
function nextPeriodStart(now = new Date()) {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
}

/** "YYYY-MM-DD" for a period-start Date (matches the DATE column). */
function periodKey(date) {
  return date.toISOString().slice(0, 10);
}

/** Is this device on the premium plan right now? */
function isPremiumActive(device) {
  if (!device || !device.is_premium) return false;
  if (!device.premium_expires_at) return true; // premium with no expiry
  return new Date(device.premium_expires_at).getTime() > Date.now();
}

/**
 * Bytes this device has used in the current period (0 if no row yet).
 * @param {string} deviceId
 */
async function usedBytesThisPeriod(deviceId, now = new Date()) {
  const key = periodKey(currentPeriodStart(now));
  const { rows } = await query(
    'SELECT used_bytes FROM usage_counters WHERE device_id = $1 AND period_start = $2',
    [deviceId, key],
  );
  return rows.length ? Number(rows[0].used_bytes) : 0;
}

/**
 * The device's monthly cap in bytes, or null when it has none. The dev-only
 * per-device override wins over the plan.
 */
function monthlyLimit(device) {
  if (device && device.quota_override_bytes != null) {
    const override = Number(device.quota_override_bytes);
    if (Number.isFinite(override)) return Math.max(0, override);
  }
  const plan = isPremiumActive(device) ? premiumPlan() : freePlan();
  return plan.unlimited ? null : plan.limitBytes;
}

/**
 * Build the `quota` snapshot returned by /sessions and /usage.
 * @param {object} device  a row from `devices`
 * @returns {Promise<object>} matches the client's Quota shape
 */
async function quotaFor(device) {
  const premium = isPremiumActive(device);
  const plan = premium ? premiumPlan() : freePlan();
  const used = await usedBytesThisPeriod(device.id);
  const resetsAt = nextPeriodStart().toISOString();

  const limit = monthlyLimit(device);

  if (limit == null) {
    return {
      // `isPremium` tells the client the tier regardless of the cap — premium is
      // now a metered plan (10 GB), so `unlimited` alone no longer means premium.
      isPremium: premium,
      unlimited: true,
      usedBytes: used,
      period: plan.period,
      resetsAt,
    };
  }

  // Bonus data (invites) is spent after the month's allowance, so it adds to what
  // remains. While there is some, `limitBytes` is the whole of what can be used,
  // keeping "used of limit" and "remaining" consistent for the apps.
  const bonus = Number(device.bonus_bytes) || 0;
  const remaining = Math.max(0, limit - used) + bonus;
  return {
    isPremium: premium,
    unlimited: false,
    limitBytes: bonus > 0 ? used + remaining : limit,
    usedBytes: used,
    remainingBytes: remaining,
    bonusBytes: bonus,
    period: plan.period,
    resetsAt,
  };
}

/**
 * Add a positive byte delta to a device's current-period counter and to today's
 * daily record, creating the rows on first use, and spend bonus data for any
 * part beyond the month's allowance. Called when a node agent reports RX+TX
 * deltas.
 *
 * One statement, so the monthly ledger, the daily split and the bonus balance
 * can't drift apart even when the caller isn't inside a transaction.
 * @param {string} deviceId
 * @param {number} deltaBytes  non-negative
 */
async function addUsage(deviceId, deltaBytes, client = pool, now = new Date()) {
  if (!deltaBytes || deltaBytes <= 0) return;
  const { rows } = await client.query('SELECT * FROM devices WHERE id = $1', [deviceId]);
  const limit = rows.length ? monthlyLimit(rows[0]) : null;
  await client.query(
    `WITH monthly AS (
       INSERT INTO usage_counters (device_id, period_start, used_bytes, updated_at)
       VALUES ($1, $2, $4::bigint, now())
       ON CONFLICT (device_id, period_start)
       DO UPDATE SET used_bytes = usage_counters.used_bytes + EXCLUDED.used_bytes,
                     updated_at = now()
       RETURNING used_bytes
     ),
     bonus AS (
       UPDATE devices d
          SET bonus_bytes = GREATEST(0, d.bonus_bytes
                - GREATEST(0, m.used_bytes - GREATEST(m.used_bytes - $4::bigint, $5::bigint)))
         FROM monthly m
        WHERE d.id = $1 AND d.bonus_bytes > 0 AND $5::bigint IS NOT NULL
     )
     INSERT INTO usage_daily (device_id, day, used_bytes, updated_at)
     VALUES ($1, $3, $4::bigint, now())
     ON CONFLICT (device_id, day)
     DO UPDATE SET used_bytes = usage_daily.used_bytes + EXCLUDED.used_bytes,
                   updated_at = now()`,
    [deviceId, periodKey(currentPeriodStart(now)), periodKey(now), Math.round(deltaBytes), limit],
  );
}

/**
 * Is a quota body "exhausted"? (metered plan with nothing left.)
 * Unlimited/premium never is.
 */
function isExhausted(quota) {
  return !quota.unlimited && Number(quota.remainingBytes) <= 0;
}

module.exports = {
  currentPeriodStart,
  nextPeriodStart,
  periodKey,
  isPremiumActive,
  monthlyLimit,
  usedBytesThisPeriod,
  quotaFor,
  addUsage,
  isExhausted,
};
