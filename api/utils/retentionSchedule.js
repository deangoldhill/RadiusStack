'use strict';

const MIN_INTERVAL_MINUTES = 10;
const cooldownMs = minutes => Math.max(MIN_INTERVAL_MINUTES, minutes) * 60_000;

module.exports = { MIN_INTERVAL_MINUTES, cooldownMs };
