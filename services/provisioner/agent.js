'use strict';

/**
 * Node agent provisioner: talks to the strongSwan/RADIUS node agent running ON
 * a node (servers.agent_url, servers.provisioner = 'ikev2'). The control plane
 * never SSHes or touches strongSwan/FreeRADIUS directly.
 *
 * Contract the node agent must implement (see node-agent/README.md):
 *   POST   {agent_url}/credentials  -> add/refresh an EAP user, arm its quota
 *     body: { username, password, remainingBytes, expiresAt, shield }
 *     -> { success, shield }  (shield: the tunnel will use the filtering DNS)
 *   DELETE {agent_url}/credentials  -> remove the EAP user + CoA-disconnect it
 *     body: { username }
 *     -> { success, blocked? }  (final Shield counts)
 *   GET    {agent_url}/load         -> { sessions, cpu, memory, load, capacity }
 *   GET    {agent_url}/accounting   -> RADIUS accounting snapshot
 *     -> { sessions: [{ username, rxBytes, txBytes, lastSeen, assignedIp, blocked? }] }
 *
 * Auth: header `X-Agent-Secret: <NODE_AGENT_SECRET>` (shared with every node
 * agent). The node's self-signed TLS cert is trusted via certs/*.crt
 * (see ./nodeHttp.js).
 */

const { requestJson } = require('./nodeHttp');

const NODE_AGENT_SECRET = process.env.NODE_AGENT_SECRET || '';
const TIMEOUT_MS = Number(process.env.NODE_AGENT_TIMEOUT_MS || 8000);

async function call(server, method, path, body) {
  if (!server.agent_url) {
    throw new Error(`server ${server.id} has provisioner='ikev2' but no agent_url`);
  }
  const url = `${server.agent_url.replace(/\/$/, '')}${path}`;
  const res = await requestJson(url, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-Agent-Secret': NODE_AGENT_SECRET,
    },
    body: body == null ? null : JSON.stringify(body),
    timeoutMs: TIMEOUT_MS,
  });
  if (!res.ok) {
    throw new Error(`ikev2 agent ${server.id} ${method} ${path} -> ${res.status} ${res.text || ''}`);
  }
  return res.data ?? { ok: true };
}

async function addCredential({ server, username, password, remainingBytes, expiresAt, shield }) {
  return call(server, 'POST', '/credentials', {
    username,
    password,
    // null => unlimited (premium); the agent arms no byte quota in that case.
    remainingBytes: remainingBytes == null ? null : Math.round(remainingBytes),
    expiresAt: expiresAt instanceof Date ? expiresAt.toISOString() : expiresAt || null,
    shield: shield === true,
  });
}

async function removeCredential({ server, username }) {
  return call(server, 'DELETE', '/credentials', { username });
}

/** Pull the RADIUS accounting snapshot for the usage poller. */
async function fetchAccounting({ server }) {
  const data = await call(server, 'GET', '/accounting', null);
  return Array.isArray(data.sessions) ? data.sessions : [];
}

/** The node's current load (0..1) and what it is made of. Agents without /load answer 404. */
async function fetchLoad({ server }) {
  return call(server, 'GET', '/load', null);
}

module.exports = { addCredential, removeCredential, fetchAccounting, fetchLoad };
