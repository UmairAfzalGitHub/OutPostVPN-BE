'use strict';

/**
 * Downloads the blocklists and writes one domain-per-line file per category,
 * for the resolver to load. Run daily by shield-dns-update.timer.
 *
 * A download that fails, or comes back suspiciously small, leaves the current
 * file in place — a broken source must not switch blocking off.
 *
 * Attribution (see README.md):
 *   EasyList, EasyPrivacy — The EasyList authors (https://easylist.to/),
 *     CC BY-SA 3.0 / GPL-3.0.
 *   Threat Intelligence Feeds — HaGeZi (https://github.com/hagezi/dns-blocklists),
 *     GPL-3.0.
 */

const fs = require('fs');
const https = require('https');
const path = require('path');
const { parseList } = require('./lists');

const SOURCES = [
  { category: 'ads', url: 'https://easylist.to/easylist/easylist.txt', minimum: 10000 },
  { category: 'trackers', url: 'https://easylist.to/easylist/easyprivacy.txt', minimum: 5000 },
  {
    category: 'malware',
    url: 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt',
    minimum: 50000,
  },
];

const MAX_BYTES = 40 * 1024 * 1024;
const TIMEOUT_MS = 60000;

function download(url, redirects = 3) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'shield-dns-list-updater' } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirects > 0) {
        res.resume();
        return resolve(download(new URL(res.headers.location, url).href, redirects - 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const chunks = [];
      let size = 0;
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size > MAX_BYTES) req.destroy(new Error('list is larger than expected'));
        else chunks.push(chunk);
      });
      res.on('end', () =>
        res.complete ? resolve(Buffer.concat(chunks).toString('utf8')) : reject(new Error('cut off')),
      );
      res.on('error', reject);
    });
    req.setTimeout(TIMEOUT_MS, () => req.destroy(new Error('timed out')));
    req.on('error', reject);
  });
}

function countLines(file) {
  try {
    return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).length;
  } catch {
    return 0;
  }
}

/** Refresh one list. Returns the number of domains now in use. */
async function update({ category, url, minimum }, dir, fetchText = download) {
  const file = path.join(dir, `${category}.txt`);
  const domains = parseList(await fetchText(url));
  const current = countLines(file);
  if (domains.size < minimum || domains.size < current / 2) {
    throw new Error(`only ${domains.size} domains (have ${current}); keeping the current list`);
  }
  const temporary = `${file}.new`;
  fs.writeFileSync(temporary, `${[...domains].sort().join('\n')}\n`);
  fs.renameSync(temporary, file); // the resolver never sees a half-written list
  return domains.size;
}

async function main() {
  const dir = process.env.SHIELD_LIST_DIR || '/var/lib/shield-dns';
  fs.mkdirSync(dir, { recursive: true });
  let failed = 0;
  for (const source of SOURCES) {
    try {
      console.log(`[shield-update] ${source.category}: ${await update(source, dir)} domains`);
    } catch (err) {
      failed += 1;
      console.error(`[shield-update] ${source.category}: ${err.message}`);
    }
  }
  if (failed) process.exit(1);
}

if (require.main === module) main();

module.exports = { SOURCES, update };
