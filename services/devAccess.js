'use strict';

const crypto = require('crypto');

/**
 * Who may use the developer endpoints (POST /v1/devices/premium and /quota): a
 * device on the DEV_UNLIMITED_DEVICE_IDS allowlist, or any device that sends
 * DEV_PREMIUM_CODE. With neither set, the endpoints don't exist.
 */

// A short code could be guessed, so it is ignored.
const MIN_CODE_LENGTH = 12;
// Wrong codes allowed per caller each hour. Kept in memory: enough for one
// server instance.
const FAILURES_PER_HOUR = 10;
const HOUR_MS = 60 * 60 * 1000;

const failures = new Map(); // caller -> [timestamps]

function allowlist() {
  return new Set(
    String(process.env.DEV_UNLIMITED_DEVICE_IDS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

/** The code in force, or '' when there is none worth accepting. */
function configuredCode() {
  const code = String(process.env.DEV_PREMIUM_CODE || '').trim();
  return code.length >= MIN_CODE_LENGTH ? code : '';
}

function isEnabled() {
  return allowlist().size > 0 || configuredCode() !== '';
}

// Hashing first gives timingSafeEqual the equal lengths it needs.
const digest = (text) => crypto.createHash('sha256').update(text).digest();

/**
 * @param {object} args
 * @param {object} args.device  the calling device's row
 * @param {unknown} [args.code]  the code it sent, if any
 * @param {string} args.caller  what wrong codes are counted against
 * @returns {'ok'|'denied'|'throttled'}
 */
function check({ device, code, caller }, now = Date.now()) {
  if (device.device_id && allowlist().has(device.device_id)) return 'ok';

  const expected = configuredCode();
  const given = typeof code === 'string' ? code.trim() : '';
  // Sending no code is not a guess, so it isn't counted.
  if (!expected || !given) return 'denied';

  if (failures.size > 10000) failures.clear();
  const recent = (failures.get(caller) || []).filter((t) => now - t < HOUR_MS);
  if (recent.length >= FAILURES_PER_HOUR) return 'throttled';
  if (crypto.timingSafeEqual(digest(given), digest(expected))) return 'ok';

  failures.set(caller, [...recent, now]);
  return 'denied';
}

if (process.env.DEV_PREMIUM_CODE && !configuredCode()) {
  console.warn(
    `[dev] DEV_PREMIUM_CODE is shorter than ${MIN_CODE_LENGTH} characters, so it is ignored.`,
  );
}

module.exports = { isEnabled, check, MIN_CODE_LENGTH, FAILURES_PER_HOUR };
