'use strict';

const { pool, query } = require('../db/pool');
const { addUsage, quotaFor, isExhausted } = require('./quota');
const provisioner = require('./provisioner');
const { getById } = require('./devices');
const ikev2 = require('./ikev2');
const { recordBlocked } = require('./shield');
const invites = require('./invites');
const { withNodeLock } = require('./nodeLock');

/**
 * Usage poller. Node agents expose a PULL endpoint (`GET /accounting`, the
 * node's FreeRADIUS accounting), so the control plane periodically polls each
 * agent-backed node, computes per-session RX+TX deltas, and accumulates them
 * into each device's monthly counter — the ledger. It also refreshes
 * ikev2_sessions.last_handshake_at, which drives reaping (services/reaper.js).
 *
 * Delta accounting is tolerant of counter resets (node reboot / accounting
 * restart): if the raw counter went backwards, the new reading IS the delta.
 *
 * Postgres is the ledger; the NODE enforces the cap promptly (its own sweep
 * drops a credential at its remainingBytes). This poller is the backstop: it
 * revokes a device's credentials once the ledger shows it exhausted.
 */

const NODE_AGENT_SECRET = process.env.NODE_AGENT_SECRET || '';
const INTERVAL_MS = Number(process.env.USAGE_POLL_INTERVAL_MS || 60 * 1000);

/**
 * Add one reading of one session to the ledger. Closed sessions are read too,
 * until the reaper deletes them. Returns the device it was credited to, or null.
 */
async function applySample(server, s) {
  if (!s || !s.username) return null;
  const rx = Number(s.rxBytes) || 0;
  const tx = Number(s.txBytes) || 0;
  const lastSeen = Number(s.lastSeen) || 0; // unix seconds, 0 = unknown

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT * FROM ikev2_sessions WHERE server_id = $1 AND eap_username = $2 FOR UPDATE',
      [server.id, s.username],
    );
    if (!rows.length) {
      await client.query('ROLLBACK');
      return null; // accounting for a session we didn't mint — ignore
    }
    const sess = rows[0];
    const prevRx = Number(sess.last_sample_rx);
    const prevTx = Number(sess.last_sample_tx);
    const dRx = rx >= prevRx ? rx - prevRx : rx;
    const dTx = tx >= prevTx ? tx - prevTx : tx;

    await addUsage(sess.device_id, dRx + dTx, client);
    await recordBlocked(client, sess, s.blocked);
    await client.query(
      `UPDATE ikev2_sessions SET last_sample_rx = $1, last_sample_tx = $2,
         assigned_ip = COALESCE($3, assigned_ip),
         last_handshake_at = CASE WHEN $4 > 0 THEN to_timestamp($4) ELSE last_handshake_at END,
         updated_at = now()
       WHERE id = $5`,
      [rx, tx, s.assignedIp || null, lastSeen, sess.id],
    );
    await client.query('COMMIT');
    return sess.device_id;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`[usage] ${server.id} ${String(s.username)}: ${err.message}`);
    return null;
  } finally {
    client.release();
  }
}

/** What follows from new usage: invite rewards, then the data cap. */
async function afterUsage(server, deviceIds) {
  // A friend who has now used the VPN earns the invite rewards.
  for (const deviceId of deviceIds) {
    try {
      await invites.qualify(deviceId);
    } catch (err) {
      console.error(`[usage] ${server.id} invite (${deviceId}): ${err.message}`);
    }
  }

  // Quota ENFORCEMENT backstop: once the ledger shows a device exhausted, revoke
  // its credential (which CoA-disconnects the live session). The node's own
  // sweep normally gets there first; enforcement latency here is one poll.
  for (const deviceId of deviceIds) {
    try {
      const device = await getById(deviceId);
      if (!device) continue;
      if (!isExhausted(await quotaFor(device))) continue;
      const { rows } = await query(
        'SELECT eap_username FROM ikev2_sessions WHERE device_id = $1 AND server_id = $2 AND active',
        [deviceId, server.id],
      );
      for (const r of rows) {
        if (await ikev2.revokeByUsername({ server, username: r.eap_username })) {
          console.log(`[usage] ${server.id} revoked ${r.eap_username} — quota exhausted`);
        }
      }
    } catch (err) {
      console.error(`[usage] ${server.id} enforce (${deviceId}): ${err.message}`);
    }
  }
}

/**
 * Read a node's accounting into the ledger, keyed on
 * `ikev2_sessions.eap_username`: every session, or only `username`'s.
 * Returns the number of sessions processed.
 */
async function ingest(server, username) {
  const deviceIds = new Set();
  let processed = 0;
  // Fetched and applied in one turn, so readings are applied in the order taken.
  await withNodeLock(server.id, async () => {
    for (const s of await provisioner.fetchAccounting({ server })) {
      if (username && s?.username !== username) continue;
      const deviceId = await applySample(server, s);
      if (deviceId) {
        deviceIds.add(deviceId);
        processed += 1;
      }
    }
  });
  // Outside the turn: enforcing the cap takes one of its own.
  await afterUsage(server, deviceIds);
  return processed;
}

/** Every session a node reports. */
function ingestServer(server) {
  return ingest(server);
}

/**
 * One session, without waiting for the next poll: used as it closes, so that an
 * immediate reconnect is given the right balance.
 */
function meterSession(server, username) {
  return ingest(server, username);
}

/**
 * Store the node's reported load (0..1) on its server row, so the server list is ordered by
 * real load and the apps can steer new users to a quieter location. A node whose agent is
 * older than /load, or that is unreachable, keeps its last value.
 */
async function updateLoad(server) {
  const reported = await provisioner.fetchLoad({ server });
  const load = Number(reported?.load);
  if (!Number.isFinite(load)) return;
  await query('UPDATE servers SET load = $1 WHERE id = $2', [Math.min(1, Math.max(0, load)), server.id]);
}

/** One poll pass over all enabled agent-backed nodes. */
async function pollOnce() {
  const { rows: servers } = await query(
    "SELECT * FROM servers WHERE enabled = true AND provisioner = 'ikev2' AND agent_url IS NOT NULL",
  );
  for (const server of servers) {
    try {
      await ingestServer(server);
    } catch (err) {
      console.error(`[usage] poll ${server.id} failed: ${err.message}`);
    }
    try {
      await updateLoad(server);
    } catch (err) {
      console.error(`[load] ${server.id}: ${err.message}`);
    }
  }
}

/** Start the periodic poller. No-op-safe if no agent nodes exist yet. */
function startUsagePoller() {
  if (!NODE_AGENT_SECRET) {
    console.warn('[usage] NODE_AGENT_SECRET unset — usage poller disabled.');
    return null;
  }
  const handle = setInterval(() => {
    pollOnce().catch((err) => console.error('[usage] pass failed:', err.message));
  }, INTERVAL_MS);
  handle.unref?.();
  console.log(`[usage] poller started — every ${Math.round(INTERVAL_MS / 1000)}s`);
  return handle;
}

module.exports = { pollOnce, ingestServer, meterSession, startUsagePoller };
