'use strict';

const express = require('express');
const {
  registerDevice,
  signDeviceToken,
  setPremium,
  setQuotaOverride,
  getById,
} = require('../services/devices');
const { quotaFor } = require('../services/quota');
const devAccess = require('../services/devAccess');
const { asyncHandler } = require('../middleware/asyncHandler');

const TOKEN_TTL_DAYS = Number(process.env.DEVICE_TOKEN_TTL_DAYS || 365);

/**
 * The calling device, if it may use the developer endpoints (see
 * services/devAccess.js). Otherwise this answers the request and returns null.
 * A caller can only ever change its own device.
 */
async function developerDevice(req, res) {
  const refuse = (status, error) => {
    res.status(status).json({ error });
    return null;
  };
  // Nothing configured ⇒ feature off; hide the endpoint entirely.
  if (!devAccess.isEnabled()) return refuse(404, 'Not found');
  if (!req.device || !req.device.id) return refuse(401, 'Device token required');

  const device = await getById(req.device.id);
  if (!device) return refuse(404, 'Unknown device');

  const access = devAccess.check({ device, code: req.body?.code, caller: req.ip });
  if (access === 'throttled') return refuse(429, 'Too many attempts. Try again later.');
  if (access !== 'ok') return refuse(403, 'Not permitted for this device');
  return device;
}

const router = express.Router();

/**
 * POST /v1/devices — anonymous device identity + bearer token (BACKEND.md 2.4).
 * Body: { deviceId?, platform?, appVersion? }
 * Returns: { token, expiresAt }
 */
router.post(
  '/',
  asyncHandler(async (req, res) => {
    const { deviceId, platform, appVersion } = req.body || {};
    const device = await registerDevice({ deviceId, platform, appVersion });
    const token = signDeviceToken(device);
    const expiresAt = new Date(Date.now() + TOKEN_TTL_DAYS * 24 * 3600 * 1000).toISOString();
    res.status(201).json({ token, expiresAt });
  }),
);

/**
 * POST /v1/devices/premium — developer switch that grants (or revokes) this
 * device's Premium entitlement. Needs a device bearer token and developer
 * access: an allow-listed device, or the developer code. Without either — or
 * with neither configured — it answers 403/404, so it is safe to leave enabled
 * in production.
 * Body: { enabled?: boolean, code?: string }  (enabled defaults to true)
 * Returns: { isPremium, quota }
 */
router.post(
  '/premium',
  asyncHandler(async (req, res) => {
    const current = await developerDevice(req, res);
    if (!current) return undefined;

    const enabled =
      req.body && typeof req.body.enabled === 'boolean' ? req.body.enabled : true;

    const device = (await setPremium(current.id, enabled)) || current;
    const quota = await quotaFor(device);
    return res.json({ isPremium: device.is_premium, quota });
  }),
);

/**
 * POST /v1/devices/quota — developer override of this device's monthly data
 * allowance, so a developer can force a specific cap (e.g. 100 MB) and exercise
 * the near-cap / exhausted quota UI without burning real data. Same access rule
 * as /premium.
 * Body: { limitBytes: number | null, code?: string }  — a non-negative byte cap,
 *   or null to clear the override and fall back to the plan.
 * Returns: { quota }
 */
router.post(
  '/quota',
  asyncHandler(async (req, res) => {
    const current = await developerDevice(req, res);
    if (!current) return undefined;

    const raw = req.body ? req.body.limitBytes : undefined;
    let limitBytes;
    if (raw === null) {
      limitBytes = null; // explicit null clears the override
    } else if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 0) {
      limitBytes = Math.round(raw);
    } else {
      return res
        .status(400)
        .json({ error: 'limitBytes must be a non-negative number or null' });
    }

    const device = (await setQuotaOverride(current.id, limitBytes)) || current;
    const quota = await quotaFor(device);
    return res.json({ quota });
  }),
);

/**
 * POST /v1/devices/subscription — grant (or clear) this device's premium
 * entitlement after an App Store purchase/restore. Per product decision we do
 * NOT validate the receipt server-side (the client already verifies it with
 * Apple); the device self-declares its subscription state over its own bearer
 * token, so a device can only change ITS OWN entitlement.
 *
 * Body: { active?: boolean }  (defaults to true)
 * Returns: { isPremium, quota }
 */
router.post(
  '/subscription',
  asyncHandler(async (req, res) => {
    if (!req.device || !req.device.id) {
      return res.status(401).json({ error: 'Device token required' });
    }

    const active =
      req.body && typeof req.body.active === 'boolean' ? req.body.active : true;

    const current = await getById(req.device.id);
    if (!current) return res.status(404).json({ error: 'Unknown device' });

    const device = (await setPremium(req.device.id, active)) || current;
    const quota = await quotaFor(device);
    return res.json({ isPremium: device.is_premium, quota });
  }),
);

module.exports = router;
