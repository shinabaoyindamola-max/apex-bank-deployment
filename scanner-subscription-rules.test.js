const test = require('node:test');
const assert = require('node:assert/strict');
const {
  SCANNER_WEEKLY_PRICE,
  SCANNER_ACCESS_DURATION_MS,
  getScannerAccessExpiry,
  isScannerSubscriptionActive,
} = require('../scanner-subscription-rules');

test('weekly scanner access costs ₦2,000 and expires exactly seven days after purchase', () => {
  const purchasedAt = Date.parse('2026-11-20T00:00:00.000Z');
  assert.equal(SCANNER_WEEKLY_PRICE, 2000);
  assert.equal(SCANNER_ACCESS_DURATION_MS, 7 * 24 * 60 * 60 * 1000);
  assert.equal(getScannerAccessExpiry(purchasedAt), '2026-11-27T00:00:00.000Z');
});

test('scanner access is active before expiry but not at or after expiry', () => {
  const expiresAt = '2026-11-27T00:00:00.000Z';
  assert.equal(isScannerSubscriptionActive(expiresAt, Date.parse('2026-11-26T23:59:59.999Z')), true);
  assert.equal(isScannerSubscriptionActive(expiresAt, Date.parse(expiresAt)), false);
  assert.equal(isScannerSubscriptionActive(expiresAt, Date.parse('2026-11-27T00:00:00.001Z')), false);
});

test('invalid expiration values never grant scanner access', () => {
  assert.equal(isScannerSubscriptionActive(null, Date.now()), false);
  assert.equal(isScannerSubscriptionActive('not-a-date', Date.now()), false);
});

test('an invalid purchase timestamp is rejected', () => {
  assert.throws(() => getScannerAccessExpiry(Number.NaN), /valid purchase timestamp/i);
});
