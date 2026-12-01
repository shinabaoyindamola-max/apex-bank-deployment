const test = require('node:test');
const assert = require('node:assert/strict');
const {
  calculateExternalTransferFee,
  calculateExternalTransferBalance,
  freeExternalTransfersLeft,
} = require('../transfer-rules');

test('external transfers from ₦100 to ₦4,000 are free for the first three eligible transfers', () => {
  assert.equal(calculateExternalTransferFee(100, 0), 0);
  assert.equal(calculateExternalTransferFee(4000, 2), 0);
  assert.equal(calculateExternalTransferFee(4000, 3), 20);
});

test('external transfers above ₦4,000 always cost ₦20 without consuming free-transfer eligibility', () => {
  assert.equal(calculateExternalTransferFee(4001, 0), 20);
  assert.equal(calculateExternalTransferFee(50000, 2), 20);
});

test('free transfer count never drops below zero', () => {
  assert.equal(freeExternalTransfersLeft(0), 3);
  assert.equal(freeExternalTransfersLeft(2), 1);
  assert.equal(freeExternalTransfersLeft(4), 0);
});

test('external transfers below ₦100 are rejected', () => {
  assert.throws(() => calculateExternalTransferFee(99, 0), /at least ₦100/);
});

test('external transfer completion deducts the amount and fee from the current balance', () => {
  assert.equal(calculateExternalTransferBalance(5000, 4000, 20), 980);
  assert.equal(calculateExternalTransferBalance(5000, 4000, 0), 1000);
});

test('external transfer completion rejects a balance that no longer covers amount and fee', () => {
  assert.throws(
    () => calculateExternalTransferBalance(4019, 4000, 20),
    /enough wallet balance/,
  );
});
