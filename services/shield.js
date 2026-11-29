'use strict';

const { pool, query } = require('../db/pool');
const { periodKey } = require('./quota');

/**
 * Shield's blocked-request counts: what the nodes report goes into shield_daily,
 * behind GET /v1/shield/stats.
 *
 * Days are UTC calendar days, as for usage. Only counts exist anywhere in the
 * control plane.
 */

const CATEGORIES = ['ads', 'trackers', 'malware'];
const STATS_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;
const RETENTION_DAYS = Math.max(STATS_DAYS + 1, Number(process.env.SHIELD_RETENTION_DAYS || 35));

/**
 * Credit a node's running totals for one session: only the increase since the
 * last reading is added, and a total that went backwards counts as new. Run it
 * inside the transaction that holds the session row locked.
 *
 * @param {object} client   database client in a transaction
 * @param {object} session  ikev2_sessions row
 * @param {object} [blocked]  { ads, trackers, malware } running totals, if any
 */
async function recordBlocked(client, session, blocked, now = new Date()) {
  if (!blocked) return;
  const totals = CATEGORIES.map((c) => Math.max(0, Math.round(Number(blocked[c]) || 0)));
  const deltas = CATEGORIES.map((c, i) => {
    const previous = Number(session[`last_sample_${c}`]) || 0;
    return totals[i] >= previous ? totals[i] - previous : totals[i];
  });
  if (deltas.every((d) => d === 0)) return;

  await client.query(
    `INSERT INTO shield_daily (device_id, day, ads, trackers, malware)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (device_id, day) DO UPDATE SET
       ads = shield_daily.ads + EXCLUDED.ads,
       trackers = shield_daily.trackers + EXCLUDED.trackers,
       malware = shield_daily.malware + EXCLUDED.malware,
       updated_at = now()`,
    [session.device_id, periodKey(now), ...deltas],
  );
  await client.query(
    `UPDATE ikev2_sessions SET last_sample_ads = $1, last_sample_trackers = $2,
       last_sample_malware = $3, updated_at = now()
     WHERE id = $4`,
    [...totals, session.id],
  );
}

/** The totals a node hands back when a credential is removed, before its row goes. */
async function recordFinal(serverId, username, blocked) {
  if (!blocked) return;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT * FROM ikev2_sessions WHERE server_id = $1 AND eap_username = $2 FOR UPDATE',
      [serverId, username],
    );
    if (rows.length) await recordBlocked(client, rows[0], blocked);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * The last seven UTC days, today included.
 *
 * @returns {Promise<{ from: string, to: string,
 *   totals: {ads: number, trackers: number, malware: number},
 *   days: {date: string, ads: number, trackers: number, malware: number}[] }>}
 */
async function shieldStats(deviceId, now = new Date()) {
  const keys = Array.from({ length: STATS_DAYS }, (_, i) =>
    periodKey(new Date(now.getTime() - (STATS_DAYS - 1 - i) * DAY_MS)),
  );
  const { rows } = await query(
    `SELECT to_char(day, 'YYYY-MM-DD') AS date, ads, trackers, malware
       FROM shield_daily
      WHERE device_id = $1 AND day >= $2 AND day <= $3`,
    [deviceId, keys[0], keys[keys.length - 1]],
  );
  const byDay = new Map(rows.map((r) => [r.date, r]));
  const days = keys.map((date) => {
    const row = byDay.get(date) || {};
    return { date, ...Object.fromEntries(CATEGORIES.map((c) => [c, Number(row[c]) || 0])) };
  });
  const totals = Object.fromEntries(
    CATEGORIES.map((c) => [c, days.reduce((sum, d) => sum + d[c], 0)]),
  );
  return { from: keys[0], to: keys[keys.length - 1], totals, days };
}

/** Delete counts older than the retention window. Returns how many rows. */
async function pruneShield(now = new Date()) {
  const cutoff = periodKey(new Date(now.getTime() - RETENTION_DAYS * DAY_MS));
  const { rowCount } = await query('DELETE FROM shield_daily WHERE day < $1', [cutoff]);
  return rowCount;
}

module.exports = { recordBlocked, recordFinal, shieldStats, pruneShield, RETENTION_DAYS };
