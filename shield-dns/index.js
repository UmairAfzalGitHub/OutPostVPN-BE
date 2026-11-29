'use strict';

/**
 * Shield resolver — the filtering DNS server that runs on a VPN node.
 *
 * Only tunnels with Shield switched on are told to use it (the node agent hands
 * its address to them through RADIUS); everyone else keeps the public resolver.
 *
 * Privacy: names are never logged or stored. The only thing kept is how many
 * requests were blocked per tunnel address and category, in memory, until the
 * node agent collects it.
 *
 * No dependencies. See README.md.
 */

const dgram = require('dgram');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { parseQuery, blockedReply, failureReply, TYPE_A } = require('./dns');
const { CATEGORIES, parseList, categoryFor } = require('./lists');

const UPSTREAM_TIMEOUT_MS = 2000;
const MAX_INFLIGHT = 2000;
const MAX_TCP_CONNECTIONS = 200;
const TCP_IDLE_MS = 10000;
const MAX_COUNTED_CLIENTS = 20000;

/** "10.20.0.0/16" -> a test for IPv4 addresses. Several may be comma separated. */
function cidrMatcher(spec) {
  const toInt = (ip) => ip.split('.').reduce((n, part) => ((n << 8) | Number(part)) >>> 0, 0);
  const ranges = String(spec || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const [base, bits = '32'] = s.split('/');
      const mask = Number(bits) === 0 ? 0 : (0xffffffff << (32 - Number(bits))) >>> 0;
      return { base: (toInt(base) & mask) >>> 0, mask };
    });
  return (ip) => net.isIPv4(ip) && ranges.some((r) => ((toInt(ip) & r.mask) >>> 0) === r.base);
}

/**
 * @param {object} options
 * @param {string} options.listDir   holds ads.txt, trackers.txt, malware.txt and optionally allow.txt
 * @param {{host: string, port: number}[]} options.upstreams
 * @param {string} options.allowFrom  client ranges that may use the resolver
 */
function createShield({ listDir, upstreams, allowFrom, upstreamTimeoutMs = UPSTREAM_TIMEOUT_MS }) {
  const allowedClient = cidrMatcher(allowFrom);
  let sets = {};
  let allow = new Set();
  let stamp = '';
  const counts = new Map(); // client ip -> { ads, trackers, malware }
  let inflight = 0;

  const listPath = (name) => path.join(listDir, `${name}.txt`);

  /** Load the lists if any file changed. A file that can't be read keeps its old contents. */
  function loadLists() {
    const names = [...CATEGORIES, 'allow'];
    const nextStamp = names
      .map((n) => {
        try {
          const s = fs.statSync(listPath(n));
          return `${n}:${s.mtimeMs}:${s.size}`;
        } catch {
          return `${n}:-`;
        }
      })
      .join('|');
    if (nextStamp === stamp) return false;

    for (const name of names) {
      let domains;
      try {
        domains = parseList(fs.readFileSync(listPath(name), 'utf8'));
      } catch (err) {
        if (err.code !== 'ENOENT') console.error(`[shield] cannot read ${name} list: ${err.message}`);
        continue;
      }
      if (name === 'allow') allow = domains;
      else sets[name] = domains;
    }
    stamp = nextStamp;
    console.log(`[shield] lists loaded: ${CATEGORIES.map((c) => `${c}=${sets[c]?.size || 0}`).join(' ')}`);
    return true;
  }

  const listSizes = () => Object.fromEntries(CATEGORIES.map((c) => [c, sets[c]?.size || 0]));

  function count(ip, category) {
    let entry = counts.get(ip);
    if (!entry) {
      if (counts.size >= MAX_COUNTED_CLIENTS) return;
      entry = { ads: 0, trackers: 0, malware: 0 };
      counts.set(ip, entry);
    }
    entry[category] += 1;
  }

  /** Counts since the last call, by client address. */
  function drain() {
    const clients = Object.fromEntries(counts);
    counts.clear();
    return clients;
  }

  /**
   * The blocked reply for a query, or null if it should go upstream. Only
   * address lookups for IPv4 are counted: a device asks for several record types
   * per name, and that is still one blocked request.
   */
  function filter(msg, question, ip) {
    const category = categoryFor(question.name, sets, allow);
    if (!category) return null;
    if (question.type === TYPE_A) count(ip, category);
    return blockedReply(msg, question);
  }

  function forwardUdp(msg, attempt = 0) {
    return new Promise((resolve) => {
      const upstream = upstreams[attempt % upstreams.length];
      const socket = dgram.createSocket('udp4'); // a fresh source port per query
      let done = false;
      const finish = (reply) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        socket.close();
        if (reply || attempt + 1 >= upstreams.length) resolve(reply);
        else resolve(forwardUdp(msg, attempt + 1));
      };
      const timer = setTimeout(() => finish(null), upstreamTimeoutMs);
      socket.on('error', () => finish(null));
      socket.on('message', (reply) => {
        if (reply.length >= 12 && reply.readUInt16BE(0) === msg.readUInt16BE(0)) finish(reply);
      });
      // A connected socket only accepts datagrams from this resolver.
      socket.connect(upstream.port, upstream.host, () => {
        if (!done) socket.send(msg, (err) => err && finish(null));
      });
    });
  }

  function forwardTcp(msg, attempt = 0) {
    return new Promise((resolve) => {
      const upstream = upstreams[attempt % upstreams.length];
      let buffer = Buffer.alloc(0);
      let done = false;
      const socket = net.connect(upstream.port, upstream.host, () => socket.write(frame(msg)));
      const finish = (reply) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        socket.destroy();
        if (reply || attempt + 1 >= upstreams.length) resolve(reply);
        else resolve(forwardTcp(msg, attempt + 1));
      };
      const timer = setTimeout(() => finish(null), upstreamTimeoutMs);
      socket.on('error', () => finish(null));
      socket.on('close', () => finish(null));
      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        if (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) {
          finish(buffer.subarray(2, 2 + buffer.readUInt16BE(0)));
        }
      });
    });
  }

  function frame(msg) {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(msg.length, 0);
    return Buffer.concat([length, msg]);
  }

  /** The reply to one query, or null to say nothing. */
  async function answer(msg, ip, forward) {
    if (!allowedClient(ip)) return null;
    const question = parseQuery(msg);
    if (!question) return null;
    const blocked = filter(msg, question, ip);
    if (blocked) return blocked;
    if (inflight >= MAX_INFLIGHT) return failureReply(msg, question);
    inflight += 1;
    try {
      return (await forward(msg)) || failureReply(msg, question);
    } finally {
      inflight -= 1;
    }
  }

  const reportError = (where) => (err) => console.error(`[shield] ${where}: ${err.code || err.message}`);

  function udpServer() {
    const socket = dgram.createSocket('udp4');
    socket.on('message', (msg, rinfo) => {
      answer(msg, rinfo.address, forwardUdp)
        .then((reply) => reply && socket.send(reply, rinfo.port, rinfo.address, () => {}))
        .catch(reportError('udp query'));
    });
    return socket;
  }

  function tcpServer() {
    const server = net.createServer((socket) => {
      let buffer = Buffer.alloc(0);
      socket.setTimeout(TCP_IDLE_MS, () => socket.destroy());
      socket.on('error', () => socket.destroy());
      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        while (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) {
          const msg = Buffer.from(buffer.subarray(2, 2 + buffer.readUInt16BE(0)));
          buffer = buffer.subarray(2 + msg.length);
          answer(msg, socket.remoteAddress || '', forwardTcp)
            .then((reply) => reply && !socket.destroyed && socket.write(frame(reply)))
            .catch(reportError('tcp query'));
        }
      });
    });
    server.maxConnections = MAX_TCP_CONNECTIONS;
    return server;
  }

  /** The node agent's local view: health, and collecting the counts. */
  function controlServer() {
    return http.createServer((req, res) => {
      const send = (status, body) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(body));
      };
      if (req.method === 'GET' && req.url === '/health') {
        const lists = listSizes();
        const ready = Object.values(lists).some((n) => n > 0);
        return send(ready ? 200 : 503, { ready, lists });
      }
      if (req.method === 'POST' && req.url === '/drain') return send(200, { clients: drain() });
      return send(404, { error: 'Not found' });
    });
  }

  return { loadLists, listSizes, drain, answer, forwardUdp, forwardTcp, udpServer, tcpServer, controlServer };
}

function parseUpstreams(spec) {
  return String(spec)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const [host, port = '53'] = s.split(':');
      return { host, port: Number(port) };
    });
}

function main() {
  const bind = process.env.SHIELD_BIND || '127.0.0.1';
  const port = Number(process.env.SHIELD_PORT || 53);
  const controlPort = Number(process.env.SHIELD_CONTROL_PORT || 8081);
  const shield = createShield({
    listDir: process.env.SHIELD_LIST_DIR || '/var/lib/shield-dns',
    upstreams: parseUpstreams(process.env.SHIELD_UPSTREAMS || '1.1.1.1,1.0.0.1'),
    allowFrom: process.env.SHIELD_ALLOW_FROM || '127.0.0.0/8',
  });

  shield.loadLists();
  setInterval(() => shield.loadLists(), Number(process.env.SHIELD_RELOAD_MS || 60000));
  process.on('SIGHUP', () => shield.loadLists());

  const fatal = (what) => (err) => {
    console.error(`[shield] ${what} failed: ${err.message}`);
    process.exit(1); // systemd restarts it
  };
  const udp = shield.udpServer();
  udp.on('error', fatal('udp'));
  udp.bind(port, bind, () => console.log(`[shield] DNS on ${bind}:${port}`));
  shield.tcpServer().on('error', fatal('tcp')).listen(port, bind);
  shield.controlServer().on('error', fatal('control')).listen(controlPort, '127.0.0.1');
}

if (require.main === module) main();

module.exports = { createShield, cidrMatcher, parseUpstreams };
