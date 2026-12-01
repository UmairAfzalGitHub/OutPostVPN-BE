'use strict';

const { query } = require('../db/pool');
const provisioner = require('./provisioner');
const ikev2 = require('./ikev2');
const { pruneDailyUsage, RETENTION_DAYS } = require('./dailyUsage');
const shield = require('./shield');

/**
 * Session reaping, in two steps.
 *
 * 1. Close what is no longer useful. A device can vanish without calling
 *    /sessions/close (app killed, phone off, network lost), so a live session is
 *    closed when:
 *      - its credential has expired (the connect-gate window lapsed), or
 *      - it's gone stale: no accounting activity within the TTL. strongSwan sends
 *        RADIUS interim updates (accounting_interval), which the usage poller
 *        turns into ikev2_sessions.last_handshake_at; sessions that never
 *        reported are aged by created_at instead.
 *    Closing revokes the credential on the node, which also CoA-disconnects any
 *    lingering session.
 *
 * 2. Delete closed sessions, whoever closed them, once they have been quiet for
 *    the retention time. Until then the usage poller still counts what the node
 *    reports for them, which is how the last stretch of a tunnel reaches the
 *    ledger. One still reporting traffic is kept.
 */

const TTL_MINUTES = Number(process.env.PEER_TTL_MINUTES || 30);
// Must comfortably exceed USAGE_POLL_INTERVAL_MS.
const RETENTION_MINUTES = Math.max(2, Number(process.env.SESSION_RETENTION_MINUTES || 10));

const SESSIONS = `SELECT i.id, i.eap_username, s.id AS server_id, s.provisioner, s.agent_url
                    FROM ikev2_sessions i JOIN servers s ON s.id = i.server_id`;

const serverOf = (row) => ({ id: row.server_id, provisioner: row.provisioner, agent_url: row.agent_url });

/** Step 1. Returns how many sessions were closed. */
async function closeAbandoned() {
  const { rows } = await query(
    `${SESSIONS}
      WHERE i.revoked = false
        AND (i.expires_at < now()
             OR COALESCE(i.last_handshake_at, i.created_at) < now() - ($1 || ' minutes')::interval)`,
    [String(TTL_MINUTES)],
  );
  for (const row of rows) {
    const server = serverOf(row);
    // If the node can't be told, close it all the same; step 2 asks again.
    if (!(await ikev2.revokeByUsername({ server, username: row.eap_username }))) {
      await ikev2.retire(server.id, row.eap_username);
    }
  }
  return rows.length;
}

/** Step 2. Returns how many rows were deleted. */
async function deleteClosed() {
  const { rows } = await query(
    `${SESSIONS}
      WHERE i.revoked = true
        AND GREATEST(COALESCE(i.revoked_at, i.created_at), i.last_handshake_at)
            < now() - ($1 || ' minutes')::interval`,
    [String(RETENTION_MINUTES)],
  );
  for (const row of rows) {
    try {
      // Harmless if already gone, and catches a node that couldn't be told before.
      await provisioner.removeCredential({ server: serverOf(row), username: row.eap_username });
    } catch (err) {
      console.error(`[reaper] removeCredential failed (${row.server_id}):`, err.message);
      // Still drop the row: the credential has had its time, and the node's own
      // expiry sweep catches leftovers.
    }
    await query('DELETE FROM ikev2_sessions WHERE id = $1', [row.id]);
  }
  return rows.length;
}

async function reapSessions() {
  const closed = await closeAbandoned();
  const deleted = await deleteClosed();
  if (closed) console.log(`[reaper] closed ${closed} abandoned session(s)`);
  if (deleted) console.log(`[reaper] removed ${deleted} session(s)`);
  return deleted;
}

/** Start the periodic reaper. Returns the interval handle. */
function startReaper() {
  const everyMs = Number(process.env.REAPER_INTERVAL_MS || 5 * 60 * 1000);
  const handle = setInterval(() => {
    reapSessions().catch((err) => console.error('[reaper] pass failed:', err.message));
    pruneDailyUsage()
      .then((n) => n && console.log(`[reaper] pruned ${n} daily usage row(s) older than ${RETENTION_DAYS}d`))
      .catch((err) => console.error('[reaper] daily usage prune failed:', err.message));
    shield
      .pruneShield()
      .then((n) => n && console.log(`[reaper] pruned ${n} Shield row(s) older than ${shield.RETENTION_DAYS}d`))
      .catch((err) => console.error('[reaper] Shield prune failed:', err.message));
  }, everyMs);
  handle.unref?.();
  console.log(`[reaper] started — TTL ${TTL_MINUTES}m, every ${Math.round(everyMs / 1000)}s`);
  return handle;
}

module.exports = { reapSessions, startReaper };
