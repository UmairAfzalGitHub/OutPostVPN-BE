'use strict';

const express = require('express');
const { getById } = require('../services/devices');
const { shieldStats } = require('../services/shield');
const { asyncHandler } = require('../middleware/asyncHandler');

const router = express.Router();

/**
 * GET /v1/shield/stats — requests Shield blocked for the calling device over the
 * last seven days. Same device-token rule as /v1/usage.
 */
router.get(
  '/stats',
  asyncHandler(async (req, res) => {
    const device = req.device && req.device.id ? await getById(req.device.id) : null;
    if (!device) return res.status(401).json({ error: 'Device token required' });

    return res.json(await shieldStats(device.id));
  }),
);

module.exports = router;
