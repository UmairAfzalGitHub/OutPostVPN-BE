'use strict';

const crypto = require('crypto');
const { query } = require('../db/pool');
const provisioner = require('./provisioner');
const { recordFinal } = require('./shield');
const { withNodeLock } = require('./nodeLock');

/**
 * IKEv2 session lifecycle (used by routes/sessions.js). Each connect mints a
 * short-lived EAP-MSCHAPv2 credential,
 * provisions it onto the node's RADIUS, and records an `ikev2_sessions` row. The
 * credential TTL is the connect-gate (docs/IKEV2-MIGRATION.md §6).
 */

// How long a freshly minted EAP credential is accepted for a NEW connection.
// This is the connect-gate window: a Settings-initiated reconnect after it
// lapses reuses a stale credential and is rejected.
//
// NOTE (design decision — see docs/IKEV2-MIGRATION.md §6 + open question):
// strongSwan IKE reauth re-runs EAP mid-session, so this must be >= the longest
// a session should survive UNLESS the node is configured with `reauth=no` (then
// it only gates the initial connect and can be short). Default 24h is a safe
// middle ground; tighten once reauth=no is confirmed on the nodes.
const CRED_TTL_SECONDS = Number(process.env.IKEV2_CRED_TTL_SECONDS || 24 * 60 * 60);

/** Generate a unique-enough EAP username + a strong password. */
function generateCredentials() {
  const username = `u_${crypto.randomBytes(12).toString('hex')}`; // 24 hex chars
  const password = crypto.randomBytes(24).toString('base64url');
  return { username, password };
}

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

/**
 * Create an IKEv2 session for a device on a server: insert the row, provision
 * the credential on the node, and return what the client needs to connect.
 * Rolls back the row if the node can't be programmed, so no orphan credential
 * is left behind.
 *
 * @param {object} args
 * @param {object} args.device          device row
 * @param {object} args.server          server row (provisioner 'ikev2' | 'mock')
 * @param {number|null} args.remainingBytes  device's remaining allowance (null=unlimited)
 * @param {boolean} [args.shield]       ask the node to filter this tunnel's DNS
 * @returns {Promise<{ session: object, eap: {username,password}, expiresAt: Date, shield: boolean }>}
 *   `shield` is what the node actually applied.
 */
async function createSession({ device, server, remainingBytes, shield = false }) {
  const { username, password } = generateCredentials();
  const expiresAt = new Date(Date.now() + CRED_TTL_SECONDS * 1000);

  const { rows } = await query(
    `INSERT INTO ikev2_sessions (device_id, server_id, eap_username, eap_password_hash, expires_at, active)
     VALUES ($1, $2, $3, $4, $5, true)
     RETURNING *`,
    [device.id, server.id, username, hashPassword(password), expiresAt],
  );
  const session = rows[0];

  let provisioned;
  try {
    provisioned = await provisioner.addCredential({
      server, username, password, remainingBytes, expiresAt, shield,
    });
  } catch (err) {
    // Roll back the row so we don't leak an un-provisioned credential.
    await query('DELETE FROM ikev2_sessions WHERE id = $1', [session.id]).catch(() => {});
    throw err;
  }

  return {
    session,
    eap: { username, password },
    expiresAt,
    shield: shield && provisioned?.shield === true,
  };
}

/** Mark a session closed. The row stays until the reaper deletes it. */
async function retire(serverId, username) {
  await query(
    `UPDATE ikev2_sessions SET active = false, revoked = true,
       revoked_at = COALESCE(revoked_at, now()), updated_at = now()
     WHERE server_id = $1 AND eap_username = $2`,
    [serverId, username],
  );
}

/**
 * Revoke one IKEv2 session by username (teardown / close / quota). Removes the
 * RADIUS credential (CoA-disconnecting any live SA) and marks the row closed.
 *
 * The row is NOT deleted here: the node's last accounting for the tunnel arrives
 * at or after the disconnect, and the poller can only count it against a row it
 * can still find. The reaper deletes it once it has been quiet for a while.
 *
 * If the node can't be told, the credential may still work, so the session stays
 * live: it goes on being counted, and a later revoke or the reaper tries again.
 *
 * @returns {Promise<boolean>} whether the node removed the credential
 */
async function revokeByUsername({ server, username }) {
  return withNodeLock(server.id, async () => {
    let removed;
    try {
      removed = await provisioner.removeCredential({ server, username });
    } catch (err) {
      console.error(`[ikev2] removeCredential failed (${server.id} ${username}): ${err.message}`);
      return false;
    }
    try {
      // The Shield counts as they stand, without waiting for the next poll.
      await recordFinal(server.id, username, removed?.blocked);
    } catch (err) {
      console.error(`[ikev2] final counts failed (${server.id} ${username}): ${err.message}`);
    }
    await retire(server.id, username);
    return true;
  });
}

/**
 * Build the client-facing connect payload for an IKEv2 session. The app feeds
 * these straight into NEVPNProtocolIKEv2 (iOS) / Ikev2VpnProfile (Android).
 */
function toClientPayload({ server, eap, expiresAt, quota, shield = false }) {
  return {
    protocol: 'ikev2',
    server: {
      // IKEv2 uses the HOST only (UDP 500/4500); no :port.
      host: server.endpoint,
      remoteID: server.ike_remote_id || server.endpoint,
      caCert: server.ca_cert || null, // null => client must already trust it (bundled)
    },
    eap: { username: eap.username, password: eap.password },
    dns: server.dns,
    shield,
    expiresAt: expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt,
    quota,
  };
}

module.exports = {
  CRED_TTL_SECONDS,
  generateCredentials,
  hashPassword,
  createSession,
  retire,
  revokeByUsername,
  toClientPayload,
};
