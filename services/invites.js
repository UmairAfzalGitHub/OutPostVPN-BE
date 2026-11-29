'use strict';

const crypto = require('crypto');
const { pool, query } = require('../db/pool');
const { currentPeriodStart } = require('./quota');

/**
 * Invite a friend. Rewards are bonus data (devices.bonus_bytes), granted to both
 * sides only once the friend has really used the VPN, as measured by the node's
 * accounting — entering a code alone earns nothing.
 *
 * Limits on farming: one code per device, only on a new device, never your own
 * (or back to someone you invited), and the inviter is rewarded for a capped
 * number of friends each month. Device identity is anonymous and self-declared,
 * so these limit abuse rather than rule it out.
 */

const num = (value, fallback) => {
  const n = Number(value);
  return value !== undefined && value !== '' && Number.isFinite(n) && n >= 0 ? n : fallback;
};

function settings() {
  return {
    rewardBytes: num(process.env.INVITE_REWARD_BYTES, 500 * 1000 * 1000),
    monthlyLimit: num(process.env.INVITE_MONTHLY_LIMIT, 5),
    qualifyBytes: num(process.env.INVITE_QUALIFY_BYTES, 10 * 1000 * 1000),
    newDeviceDays: num(process.env.INVITE_NEW_DEVICE_DAYS, 14),
  };
}

// No 0/O, 1/I/L: codes get read aloud and typed by hand.
const ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
const CODE_LENGTH = 8;
const DAY_MS = 24 * 60 * 60 * 1000;

function generateCode() {
  return Array.from({ length: CODE_LENGTH }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join('');
}

/** What was typed, as stored: upper case, without spaces or dashes. */
function normalizeCode(input) {
  return typeof input === 'string' ? input.toUpperCase().replace(/[\s-]/g, '') : '';
}

/** A refusal the apps can explain in their own words. */
class InviteError extends Error {
  constructor(code, status, message) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

/** The device's own code, created the first time it is asked for. */
async function codeFor(deviceId) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const { rows } = await query('SELECT invite_code FROM devices WHERE id = $1', [deviceId]);
    if (rows[0]?.invite_code) return rows[0].invite_code;
    try {
      await query('UPDATE devices SET invite_code = $2 WHERE id = $1 AND invite_code IS NULL', [
        deviceId,
        generateCode(),
      ]);
    } catch (err) {
      if (err.code !== '23505') throw err; // someone else has that code: try another
    }
  }
  throw new Error('could not create an invite code');
}

async function transaction(work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function totalUsage(client, deviceId) {
  const { rows } = await client.query(
    'SELECT COALESCE(SUM(used_bytes), 0) AS total FROM usage_counters WHERE device_id = $1',
    [deviceId],
  );
  return Number(rows[0].total);
}

function isNew(device, now, days) {
  return now.getTime() - new Date(device.created_at).getTime() <= days * DAY_MS;
}

/**
 * Enter a friend's code. Nothing is granted yet: see `qualify`.
 * @throws {InviteError}
 */
async function redeem(deviceId, rawCode, now = new Date()) {
  const { newDeviceDays } = settings();
  const code = normalizeCode(rawCode);
  await transaction(async (client) => {
    const me = (await client.query('SELECT * FROM devices WHERE id = $1 FOR UPDATE', [deviceId])).rows[0];
    const used = await client.query('SELECT 1 FROM invites WHERE invitee_id = $1', [deviceId]);
    if (used.rows.length) {
      throw new InviteError('already_redeemed', 409, 'This device has already used an invite code.');
    }
    if (!isNew(me, now, newDeviceDays)) {
      throw new InviteError('not_new', 403, `Invite codes work in the first ${newDeviceDays} days.`);
    }
    const inviter = (await client.query('SELECT id FROM devices WHERE invite_code = $1', [code])).rows[0];
    if (!inviter) throw new InviteError('unknown_code', 404, "That code doesn't exist.");
    if (inviter.id === deviceId) throw new InviteError('own_code', 403, "You can't use your own code.");
    const back = await client.query(
      'SELECT 1 FROM invites WHERE inviter_id = $1 AND invitee_id = $2',
      [deviceId, inviter.id],
    );
    if (back.rows.length) {
      throw new InviteError('invited_by_you', 403, "You invited this person, so their code can't be used.");
    }
    await client.query(
      'INSERT INTO invites (inviter_id, invitee_id, baseline_bytes, created_at) VALUES ($1, $2, $3, $4)',
      [inviter.id, deviceId, await totalUsage(client, deviceId), now],
    );
  });
}

/**
 * Grant the rewards if `inviteeId` has a waiting invite and has now used enough
 * data. Safe to call at any time, any number of times.
 * @returns {Promise<boolean>} whether rewards were granted by this call
 */
async function qualify(inviteeId, now = new Date()) {
  const { rewardBytes, monthlyLimit, qualifyBytes } = settings();
  const waiting = await query(
    'SELECT 1 FROM invites WHERE invitee_id = $1 AND qualified_at IS NULL',
    [inviteeId],
  );
  if (!waiting.rows.length) return false;

  return transaction(async (client) => {
    const invite = (
      await client.query(
        'SELECT * FROM invites WHERE invitee_id = $1 AND qualified_at IS NULL FOR UPDATE',
        [inviteeId],
      )
    ).rows[0];
    if (!invite) return false;
    if ((await totalUsage(client, inviteeId)) - Number(invite.baseline_bytes) < qualifyBytes) return false;

    // Holding the inviter's row makes the monthly count safe against a race.
    await client.query('SELECT id FROM devices WHERE id = $1 FOR UPDATE', [invite.inviter_id]);
    const { rows } = await client.query(
      `SELECT count(*)::int AS n FROM invites
        WHERE inviter_id = $1 AND inviter_rewarded AND qualified_at >= $2`,
      [invite.inviter_id, currentPeriodStart(now)],
    );
    const inviterRewarded = rows[0].n < monthlyLimit;

    await client.query(
      'UPDATE invites SET qualified_at = $2, reward_bytes = $3, inviter_rewarded = $4 WHERE id = $1',
      [invite.id, now, rewardBytes, inviterRewarded],
    );
    const winners = inviterRewarded ? [inviteeId, invite.inviter_id] : [inviteeId];
    await client.query(
      'UPDATE devices SET bonus_bytes = bonus_bytes + $2 WHERE id = ANY($1::uuid[])',
      [winners, rewardBytes],
    );
    return true;
  });
}

/**
 * Everything the invite screen shows.
 *
 * @returns {Promise<{
 *   code: string, rewardBytes: number, monthlyLimit: number,
 *   rewardedThisMonth: number, pendingFriends: number, bonusBytes: number,
 *   canRedeem: boolean, redeemed: null | 'pending' | 'rewarded'
 * }>}
 */
async function summary(deviceId, now = new Date()) {
  await qualify(deviceId, now);
  const { rewardBytes, monthlyLimit, newDeviceDays } = settings();
  const code = await codeFor(deviceId);
  const device = (await query('SELECT * FROM devices WHERE id = $1', [deviceId])).rows[0];
  const sent = (
    await query(
      `SELECT count(*) FILTER (WHERE inviter_rewarded AND qualified_at >= $2)::int AS rewarded,
              count(*) FILTER (WHERE qualified_at IS NULL)::int AS pending
         FROM invites WHERE inviter_id = $1`,
      [deviceId, currentPeriodStart(now)],
    )
  ).rows[0];
  const mine = (await query('SELECT qualified_at FROM invites WHERE invitee_id = $1', [deviceId])).rows[0];
  const redeemed = mine ? (mine.qualified_at ? 'rewarded' : 'pending') : null;
  return {
    code,
    rewardBytes,
    monthlyLimit,
    rewardedThisMonth: sent.rewarded,
    pendingFriends: sent.pending,
    bonusBytes: Number(device.bonus_bytes),
    canRedeem: !redeemed && isNew(device, now, newDeviceDays),
    redeemed,
  };
}

module.exports = { InviteError, generateCode, normalizeCode, codeFor, redeem, qualify, summary, settings };
