'use strict';

const express = require('express');
const { getById } = require('../services/devices');
const invites = require('../services/invites');
const { asyncHandler } = require('../middleware/asyncHandler');

const router = express.Router();

// A few mistyped codes are normal; guessing is not. Kept in memory: enough for
// one server instance.
const ATTEMPTS_PER_HOUR = 10;
const HOUR_MS = 60 * 60 * 1000;
const attempts = new Map(); // device id -> [timestamps]

function tooManyAttempts(deviceId, now = Date.now()) {
  if (attempts.size > 10000) attempts.clear();
  const recent = (attempts.get(deviceId) || []).filter((t) => now - t < HOUR_MS);
  if (recent.length >= ATTEMPTS_PER_HOUR) return true;
  attempts.set(deviceId, [...recent, now]);
  return false;
}

async function deviceFor(req) {
  return req.device && req.device.id ? getById(req.device.id) : null;
}

/** GET /v1/invites — this device's code, progress and bonus data. */
router.get(
  '/',
  asyncHandler(async (req, res) => {
    const device = await deviceFor(req);
    if (!device) return res.status(401).json({ error: 'Device token required' });
    return res.json(await invites.summary(device.id));
  }),
);

/**
 * POST /v1/invites/redeem — enter a friend's code. Body: { code }. Answers with
 * the same summary; a refusal carries a stable `code` the apps translate.
 */
router.post(
  '/redeem',
  asyncHandler(async (req, res) => {
    const device = await deviceFor(req);
    if (!device) return res.status(401).json({ error: 'Device token required' });
    if (!invites.normalizeCode(req.body?.code)) {
      return res.status(400).json({ error: 'code is required' });
    }
    if (tooManyAttempts(device.id)) {
      return res.status(429).json({ error: 'Too many attempts. Try again later.', code: 'too_many' });
    }
    try {
      await invites.redeem(device.id, req.body.code);
    } catch (err) {
      if (!(err instanceof invites.InviteError)) throw err;
      return res.status(err.status).json({ error: err.message, code: err.code });
    }
    return res.json(await invites.summary(device.id));
  }),
);

module.exports = router;
