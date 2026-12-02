'use strict';

/**
 * VPN Master — IKEv2/IPsec node agent (strongSwan + FreeRADIUS).
 *
 * Runs ON each node (a Linux host): the ONLY thing the control plane (on Render)
 * drives over HTTP to manage it. Deploy to /opt/vpn-agent-ikev2/index.js and run
 * under systemd as a non-root user (see node-agent/README.md).
 *
 * On an IKEv2 node, strongSwan terminates the tunnel and delegates EAP-MSCHAPv2
 * auth to a local FreeRADIUS (eap-radius plugin). FreeRADIUS is SQL-backed, so
 * this agent manages credentials and reads usage purely by talking to the RADIUS
 * database — it never edits strongSwan config at runtime. It touches nothing
 * else on the box.
 *
 * Contract (matches services/provisioner/agent.js + services/usagePoller.js):
 *   Auth:   header `X-Agent-Secret: <AGENT_SECRET>` on every request.
 *   POST   /credentials  { username, password, remainingBytes?, expiresAt?, shield? }
 *     -> upsert the EAP user in RADIUS; remember its quota/expiry for the sweep.
 *        Answers { success, shield }: whether this tunnel will use Shield.
 *   DELETE /credentials  { username }
 *     -> delete the EAP user and CoA-disconnect any live SA.
 *        Answers { success, blocked? }: the final Shield counts.
 *   GET    /load
 *     -> { sessions, cpu, memory, load, capacity }: connected tunnels, CPU use over the last
 *        minute (0..1), memory in use (0..1), and `load` = the larger of CPU and
 *        sessions / capacity (0..1). The control plane stores `load` on the server row.
 *   GET    /accounting
 *     -> { sessions: [{ username, rxBytes, txBytes, lastSeen, assignedIp, blocked? }] }
 *
 * Shield (optional, on when SHIELD_DNS is set): a tunnel that asks for it is
 * given the node's filtering resolver (shield-dns/) as its DNS server through a
 * RADIUS reply attribute. The resolver counts blocked requests by tunnel
 * address; this agent turns those into per-credential totals. No names are seen
 * or kept here.
 *
 * Enforcement (RADIUS accounting + node-side sweep):
 *   IKEv2 has no in-kernel per-flow byte cutoff, so the cap is enforced from
 *   RADIUS accounting. The control plane enforces from the ledger, and this agent ALSO sweeps: when
 *   a credential's RADIUS accounting crosses `remainingBytes`, or its `expiresAt`
 *   lapses, the agent deletes the credential and sends a RADIUS Disconnect
 *   (Dynamic Authorization Extension / CoA) so the live session drops promptly
 *   rather than only at the next control-plane poll. `remainingBytes == null`
 *   ⇒ unlimited ⇒ no byte enforcement.
 */

const express = require('express');
const fs = require('fs');
const path = require('path');
const http = require('http');
const os = require('os');
const { execFileSync } = require('child_process');
const { Pool } = require('pg');

const app = express();
app.use(express.json());

const AGENT_SECRET = process.env.AGENT_SECRET || '';
const PORT = Number(process.env.AGENT_PORT || 8080);
// Optional TLS: when TLS_CERT_FILE + TLS_KEY_FILE are set, serve HTTPS on
// AGENT_TLS_PORT and bind plain HTTP to loopback only. The control plane pins
// the self-signed cert via certs/*.crt.
const TLS_CERT_FILE = process.env.TLS_CERT_FILE || '';
const TLS_KEY_FILE = process.env.TLS_KEY_FILE || '';
const TLS_PORT = Number(process.env.AGENT_TLS_PORT || 8443);

// FreeRADIUS SQL store (standard rlm_sql schema: radcheck + radacct).
const RADIUS_DATABASE_URL = process.env.RADIUS_DATABASE_URL || '';
// Dynamic Authorization (CoA/Disconnect) endpoint strongSwan listens on.
const DAE_SERVER = process.env.DAE_SERVER || '127.0.0.1:3799';
const DAE_SECRET = process.env.DAE_SECRET || '';

const SWEEP_INTERVAL_MS = Number(process.env.IKEV2_SWEEP_INTERVAL_MS || 15 * 1000);
const STATE_FILE = process.env.AGENT_STATE_FILE || '/var/lib/vpn-agent-ikev2/creds.json';

// Shield: the filtering resolver's address as tunnels reach it, and its local
// control port. Unset SHIELD_DNS => this node has no Shield and radreply is left alone.
const SHIELD_DNS = process.env.SHIELD_DNS || '';
const SHIELD_CONTROL_URL = process.env.SHIELD_CONTROL_URL || 'http://127.0.0.1:8081';
const SHIELD_STATE_FILE =
  process.env.AGENT_SHIELD_STATE_FILE || path.join(path.dirname(STATE_FILE), 'blocked.json');
// Longer than a credential lives, so the control plane can always read the totals.
const SHIELD_KEEP_MS = 48 * 60 * 60 * 1000;
const SHIELD_CATEGORIES = ['ads', 'trackers', 'malware'];

// ---- validation ------------------------------------------------------------
// Our control plane mints usernames like `u_<24 hex>`, but accept any safe EAP
// identity. The charset is deliberately tight so values are safe both in SQL
// params (belt) and as radclient stdin attributes (braces).
const USERNAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const PASSWORD_RE = /^[A-Za-z0-9_-]{1,128}$/; // base64url (crypto.randomBytes .base64url)

function isValidUsername(u) {
  return typeof u === 'string' && USERNAME_RE.test(u);
}
function isValidPassword(p) {
  return typeof p === 'string' && PASSWORD_RE.test(p);
}

// ---- RADIUS DB -------------------------------------------------------------
const radius = RADIUS_DATABASE_URL
  ? new Pool({
      connectionString: RADIUS_DATABASE_URL,
      ssl: String(process.env.RADIUS_PGSSL).toLowerCase() === 'true' ? { rejectUnauthorized: false } : undefined,
      max: 4,
    })
  : null;

async function radQuery(text, params) {
  if (!radius) throw new Error('RADIUS_DATABASE_URL not configured');
  return radius.query(text, params);
}

/**
 * Upsert the EAP user's cleartext password in `radcheck`. FreeRADIUS derives the
 * NT-hash MSCHAPv2 needs from Cleartext-Password, so this one attribute is all
 * that's required.
 *
 * The stock FreeRADIUS schema only has a NON-unique index on (username,
 * attribute), so `ON CONFLICT (username, attribute)` fails ("no unique or
 * exclusion constraint matching the ON CONFLICT specification"). Replace the row
 * in one transaction instead — no schema change needed on the node.
 */
async function radUpsertUser(username, password, shield) {
  if (!radius) throw new Error('RADIUS_DATABASE_URL not configured');
  const client = await radius.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `DELETE FROM radcheck WHERE username = $1 AND attribute = 'Cleartext-Password'`,
      [username],
    );
    await client.query(
      `INSERT INTO radcheck (username, attribute, op, value)
       VALUES ($1, 'Cleartext-Password', ':=', $2)`,
      [username, password],
    );
    if (SHIELD_DNS) {
      await client.query(`DELETE FROM radreply WHERE username = $1`, [username]);
      // Without this row FreeRADIUS hands out the public resolvers (see the runbook).
      if (shield) {
        await client.query(
          `INSERT INTO radreply (username, attribute, op, value)
           VALUES ($1, 'MS-Primary-DNS-Server', ':=', $2)`,
          [username, SHIELD_DNS],
        );
      }
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

async function radDeleteUser(username) {
  await radQuery('DELETE FROM radcheck WHERE username = $1', [username]);
  if (SHIELD_DNS) await radQuery('DELETE FROM radreply WHERE username = $1', [username]);
}

/**
 * Cumulative accounting per username from `radacct`. A username is per-connect
 * unique, so this is effectively that session's RX+TX; the control-plane poller
 * turns it into monthly deltas. acctinputoctets/acctoutputoctets are the
 * byte counters strongSwan reports via eap-radius accounting.
 */
async function radAccounting() {
  const { rows } = await radQuery(
    `SELECT username,
            COALESCE(SUM(acctinputoctets), 0)  AS rx,
            COALESCE(SUM(acctoutputoctets), 0) AS tx,
            MAX(COALESCE(acctupdatetime, acctstarttime)) AS last_seen,
            (ARRAY_AGG(host(framedipaddress) ORDER BY acctstarttime DESC)
               FILTER (WHERE framedipaddress IS NOT NULL))[1] AS assigned_ip
       FROM radacct
      GROUP BY username`,
  );
  return rows.map((r) => ({
    username: r.username,
    rxBytes: Number(r.rx) || 0,
    txBytes: Number(r.tx) || 0,
    lastSeen: r.last_seen ? Math.floor(new Date(r.last_seen).getTime() / 1000) : 0,
    assignedIp: r.assigned_ip || null,
  }));
}

// ---- CoA / Disconnect (best-effort) ---------------------------------------
function resolveBin(name, candidates) {
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return c;
    } catch (err) {
      /* keep looking */
    }
  }
  return name; // fall back to PATH lookup
}
const RADCLIENT_BIN =
  process.env.RADCLIENT_BIN || resolveBin('radclient', ['/usr/bin/radclient', '/usr/sbin/radclient']);

/**
 * Send a RADIUS Disconnect-Request (DAE) to strongSwan so a live SA for this
 * user drops immediately. Best-effort: if radclient/DAE isn't set up, the
 * credential deletion + control-plane poll still tear the session down, just
 * less promptly. username is validated to a safe charset, and it's passed on
 * stdin (no shell), so there's no injection surface.
 */
function daeDisconnect(username) {
  if (!DAE_SECRET) return; // DAE not configured — skip quietly
  try {
    execFileSync(RADCLIENT_BIN, ['-x', DAE_SERVER, 'disconnect', DAE_SECRET], {
      input: `User-Name = "${username}"\n`,
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 5000,
    });
  } catch (err) {
    // A "no session matched" reply also lands here — harmless. execFileSync's
    // message embeds the full command line, which contains DAE_SECRET (radclient
    // takes it as an argv), so redact it and keep just the first line.
    const msg = String(err.message || err).split(DAE_SECRET).join('***').split('\n')[0];
    console.error(`[ikev2-agent] DAE disconnect ${username}: ${msg}`);
  }
}

// ---- local registry (mirrored to STATE_FILE) ------------------------------
// username -> { remainingBytes, expiresAt(ms|null) }. Only what the SWEEP needs;
// RADIUS holds the credential itself. Survives an agent restart so quota/expiry
// enforcement isn't forgotten.
const creds = new Map();

function saveState() {
  try {
    fs.mkdirSync(path.dirname(STATE_FILE), { recursive: true });
    const obj = {};
    for (const [u, v] of creds) obj[u] = v;
    fs.writeFileSync(STATE_FILE, JSON.stringify(obj), { mode: 0o600 });
  } catch (err) {
    console.error(`[ikev2-agent] saveState failed: ${err.message}`);
  }
}

function loadState() {
  try {
    const obj = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    for (const [u, v] of Object.entries(obj)) {
      if (v && typeof v === 'object') creds.set(u, v);
    }
  } catch (err) {
    // no state yet — first boot
  }
}

// ---- Shield ----------------------------------------------------------------
// username -> { ads, trackers, malware, at(ms) }, mirrored to SHIELD_STATE_FILE.
const blocked = new Map();

/** A small request to the resolver's control port. */
function shieldRequest(method, route) {
  return new Promise((resolve, reject) => {
    const req = http.request(new URL(route, SHIELD_CONTROL_URL), { method, timeout: 2000 }, (res) => {
      let body = '';
      res.on('data', (chunk) => (body += chunk));
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error(`resolver answered ${res.statusCode}`));
        try {
          return resolve(JSON.parse(body));
        } catch (err) {
          return reject(err);
        }
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('resolver timed out')));
    req.on('error', reject);
    req.end();
  });
}

/**
 * Whether a new tunnel can be pointed at the resolver. If it is down the tunnel
 * connects with ordinary DNS instead of having no DNS at all.
 */
async function shieldReady() {
  if (!SHIELD_DNS) return false;
  try {
    await shieldRequest('GET', '/health');
    return true;
  } catch (err) {
    console.error(`[ikev2-agent] shield unavailable: ${err.message}`);
    return false;
  }
}

function blockedTotals(username) {
  const entry = blocked.get(username);
  if (!entry) return undefined;
  return { ads: entry.ads, trackers: entry.trackers, malware: entry.malware };
}

// Counts collected from the resolver but not yet matched to a credential.
let unmatched = new Map(); // ip -> { ads, trackers, malware }

async function collectOnce() {
  const { clients } = await shieldRequest('POST', '/drain');
  for (const [ip, counts] of Object.entries(clients || {})) {
    const entry = unmatched.get(ip) || { ads: 0, trackers: 0, malware: 0 };
    for (const c of SHIELD_CATEGORIES) entry[c] += Number(counts[c]) || 0;
    unmatched.set(ip, entry);
  }
  if (!unmatched.size) return;

  // An address belongs to whoever was given it most recently.
  const { rows } = await radQuery(
    `SELECT DISTINCT ON (framedipaddress) host(framedipaddress) AS ip, username
       FROM radacct
      WHERE host(framedipaddress) = ANY($1)
      ORDER BY framedipaddress, acctstarttime DESC`,
    [Array.from(unmatched.keys())],
  );
  const now = Date.now();
  for (const { ip, username } of rows) {
    const counts = unmatched.get(ip);
    if (!counts) continue;
    const entry = blocked.get(username) || { ads: 0, trackers: 0, malware: 0 };
    for (const c of SHIELD_CATEGORIES) entry[c] += counts[c];
    entry.at = now;
    blocked.set(username, entry);
  }
  unmatched = new Map(); // an address with no accounting record can't be credited
  for (const [username, entry] of blocked) {
    if (now - entry.at > SHIELD_KEEP_MS) blocked.delete(username);
  }
  saveBlocked();
}

// One collection at a time, so nothing is credited twice.
let collecting = Promise.resolve();

/** Bring the totals up to date. Best-effort: usage and sessions never depend on it. */
function collectShield() {
  if (!SHIELD_DNS) return Promise.resolve();
  collecting = collecting
    .then(collectOnce)
    .catch((err) => console.error(`[ikev2-agent] shield counts failed: ${err.message}`));
  return collecting;
}

function saveBlocked() {
  try {
    fs.mkdirSync(path.dirname(SHIELD_STATE_FILE), { recursive: true });
    fs.writeFileSync(SHIELD_STATE_FILE, JSON.stringify(Object.fromEntries(blocked)), { mode: 0o600 });
  } catch (err) {
    console.error(`[ikev2-agent] saving shield counts failed: ${err.message}`);
  }
}

function loadBlocked() {
  try {
    for (const [u, v] of Object.entries(JSON.parse(fs.readFileSync(SHIELD_STATE_FILE, 'utf8')))) {
      if (v && typeof v === 'object') blocked.set(u, v);
    }
  } catch (err) {
    // nothing saved yet
  }
}

// ---- periodic sweep: expiry + quota enforcement ---------------------------
async function sweepOnce() {
  await collectShield();
  if (!creds.size) return;
  let usage;
  try {
    usage = await radAccounting();
  } catch (err) {
    console.error(`[ikev2-agent] sweep accounting failed: ${err.message}`);
    return;
  }
  const byUser = new Map(usage.map((u) => [u.username, u]));
  const now = Date.now();

  for (const [username, v] of Array.from(creds)) {
    let drop = null;
    if (v.expiresAt && now > v.expiresAt) {
      drop = 'expired';
    } else if (v.remainingBytes != null) {
      const u = byUser.get(username);
      const used = u ? u.rxBytes + u.txBytes : 0;
      if (used >= v.remainingBytes) drop = `quota (${used}/${v.remainingBytes})`;
    }
    if (!drop) continue;

    console.log(`[ikev2-agent] dropping ${username} — ${drop}`);
    try {
      await radDeleteUser(username);
    } catch (err) {
      console.error(`[ikev2-agent] delete user on sweep failed (${username}): ${err.message}`);
      continue; // retry next pass rather than lose track of it
    }
    daeDisconnect(username);
    creds.delete(username);
    saveState();
  }
}

// ---- auth ------------------------------------------------------------------
app.use((req, res, next) => {
  if (!AGENT_SECRET) return res.status(503).json({ error: 'AGENT_SECRET not configured' });
  if (req.headers['x-agent-secret'] !== AGENT_SECRET) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!radius) return res.status(503).json({ error: 'RADIUS_DATABASE_URL not configured' });
  next();
});

// ---- add / refresh a credential -------------------------------------------
app.post('/credentials', async (req, res) => {
  const { username, password, remainingBytes, expiresAt } = req.body || {};
  if (!isValidUsername(username)) return res.status(400).json({ error: 'Invalid username' });
  if (!isValidPassword(password)) return res.status(400).json({ error: 'Invalid password' });

  let quotaBytes = null;
  if (remainingBytes != null) {
    const n = Number(remainingBytes);
    if (!Number.isFinite(n) || n < 0) return res.status(400).json({ error: 'Invalid remainingBytes' });
    quotaBytes = Math.round(n);
  }
  let expiresMs = null;
  if (expiresAt != null) {
    const t = new Date(expiresAt).getTime();
    if (!Number.isFinite(t)) return res.status(400).json({ error: 'Invalid expiresAt' });
    expiresMs = t;
  }

  try {
    const shield = req.body.shield === true && (await shieldReady());
    await radUpsertUser(username, password, shield);
    creds.set(username, { remainingBytes: quotaBytes, expiresAt: expiresMs });
    saveState();
    return res.json({ success: true, shield });
  } catch (err) {
    console.error(`[ikev2-agent] add credential failed: ${err.message}`);
    return res.status(500).json({ error: 'radius upsert failed' });
  }
});

// ---- remove a credential ---------------------------------------------------
app.delete('/credentials', async (req, res) => {
  const { username } = req.body || {};
  if (!isValidUsername(username)) return res.status(400).json({ error: 'Invalid username' });
  try {
    await radDeleteUser(username);
    daeDisconnect(username); // drop any live SA
    creds.delete(username);
    saveState();
    await collectShield();
    return res.json({ success: true, blocked: blockedTotals(username) });
  } catch (err) {
    console.error(`[ikev2-agent] remove credential failed: ${err.message}`);
    return res.status(500).json({ error: 'radius delete failed' });
  }
});

// ---- accounting (polled by the control plane) ------------------------------
app.get('/accounting', async (_req, res) => {
  try {
    await collectShield();
    const sessions = (await radAccounting()).map((s) => ({ ...s, blocked: blockedTotals(s.username) }));
    return res.json({ sessions });
  } catch (err) {
    console.error(`[ikev2-agent] accounting failed: ${err.message}`);
    return res.status(500).json({ error: 'radius accounting failed' });
  }
});

// ---- load (polled by the control plane) ------------------------------------
// `load` (0..1) is what the apps and the server list see. It is the larger of the node's CPU
// use over the last minute and its connected tunnels as a share of LOAD_SESSION_CAPACITY
// (set per node: how many tunnels it can carry comfortably).
const LOAD_SESSION_CAPACITY = Math.max(1, Number(process.env.LOAD_SESSION_CAPACITY || 100));
const CPU_WINDOW_SAMPLES = 12; // 12 x 5 s = the last minute
const cpuSamples = [];
function cpuTimes() {
  let idle = 0;
  let total = 0;
  for (const c of os.cpus()) {
    for (const t of Object.values(c.times)) total += t;
    idle += c.times.idle;
  }
  return { idle, total };
}
let lastCpu = cpuTimes();
const cpuHandle = setInterval(() => {
  const now = cpuTimes();
  const total = now.total - lastCpu.total;
  if (total > 0) {
    cpuSamples.push(1 - (now.idle - lastCpu.idle) / total);
    if (cpuSamples.length > CPU_WINDOW_SAMPLES) cpuSamples.shift();
  }
  lastCpu = now;
}, 5000);
cpuHandle.unref?.();

const round2 = (n) => Math.round(Math.min(1, Math.max(0, n)) * 100) / 100;

/** Tunnels that are up now: open accounting records that were updated in the last 90 s. */
async function connectedSessions() {
  const { rows } = await radQuery(
    `SELECT COUNT(*)::int AS n FROM radacct
      WHERE acctstoptime IS NULL
        AND COALESCE(acctupdatetime, acctstarttime) > now() - interval '90 seconds'`,
  );
  return Number(rows[0]?.n) || 0;
}

app.get('/load', async (_req, res) => {
  try {
    const sessions = await connectedSessions();
    const cpu = cpuSamples.length ? cpuSamples.reduce((a, b) => a + b, 0) / cpuSamples.length : 0;
    const memory = 1 - os.freemem() / os.totalmem();
    return res.json({
      sessions,
      cpu: round2(cpu),
      memory: round2(memory),
      load: round2(Math.max(cpu, sessions / LOAD_SESSION_CAPACITY)),
      capacity: LOAD_SESSION_CAPACITY,
    });
  } catch (err) {
    console.error(`[ikev2-agent] load failed: ${err.message}`);
    return res.status(500).json({ error: 'load failed' });
  }
});

// ---- boot ------------------------------------------------------------------
loadState();
loadBlocked();
const sweepHandle = setInterval(() => {
  sweepOnce().catch((err) => console.error(`[ikev2-agent] sweep failed: ${err.message}`));
}, SWEEP_INTERVAL_MS);
sweepHandle.unref?.();

const HTTP_BIND = TLS_CERT_FILE && TLS_KEY_FILE ? '127.0.0.1' : '0.0.0.0';
app.listen(PORT, HTTP_BIND, () =>
  console.log(`VPN IKEv2 Agent HTTP on ${HTTP_BIND}:${PORT}`),
);

if (TLS_CERT_FILE && TLS_KEY_FILE) {
  try {
    const https = require('https');
    const credentials = {
      cert: fs.readFileSync(TLS_CERT_FILE),
      key: fs.readFileSync(TLS_KEY_FILE),
    };
    https
      .createServer(credentials, app)
      .listen(TLS_PORT, () => console.log(`VPN IKEv2 Agent HTTPS on port ${TLS_PORT}`));
  } catch (err) {
    console.error(`[ikev2-agent] TLS disabled (HTTP still up): ${err.message}`);
  }
}

module.exports = { app, sweepOnce, radAccounting };
