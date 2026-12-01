const SCANNER_WEEKLY_PRICE = 2000;
const SCANNER_ACCESS_DURATION_MS = 7 * 24 * 60 * 60 * 1000;

function getScannerAccessExpiry(purchasedAt = Date.now()) {
  const startTime = purchasedAt instanceof Date ? purchasedAt.getTime() : Number(purchasedAt);
  if (!Number.isFinite(startTime)) {
    throw new TypeError('A valid purchase timestamp is required.');
  }
  return new Date(startTime + SCANNER_ACCESS_DURATION_MS).toISOString();
}

function isScannerSubscriptionActive(expiresAt, now = Date.now()) {
  const expiryTime = Date.parse(expiresAt);
  const currentTime = now instanceof Date ? now.getTime() : Number(now);
  return Number.isFinite(expiryTime) && Number.isFinite(currentTime) && expiryTime > currentTime;
}

module.exports = {
  SCANNER_WEEKLY_PRICE,
  SCANNER_ACCESS_DURATION_MS,
  getScannerAccessExpiry,
  isScannerSubscriptionActive,
};
