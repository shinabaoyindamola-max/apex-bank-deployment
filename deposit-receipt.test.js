const test = require('node:test');
const assert = require('node:assert/strict');
const { MAX_DEPOSIT_RECEIPT_BYTES, decodeDepositReceipt } = require('../deposit-receipt');

test('decodes supported PNG and JPEG receipts by their signature', () => {
  const pngBytes = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10, 0]);
  const jpegBytes = Buffer.from([255, 216, 255, 0, 255, 217]);
  assert.equal(decodeDepositReceipt({ mimeType: 'image/png', data: pngBytes.toString('base64') }).extension, 'png');
  assert.equal(decodeDepositReceipt({ mimeType: 'image/jpeg', data: jpegBytes.toString('base64') }).extension, 'jpg');
});

test('rejects unsupported, malformed, and signature-mismatched receipts', () => {
  assert.equal(decodeDepositReceipt({ mimeType: 'image/svg+xml', data: 'PHN2Zz4=' }), null);
  assert.equal(decodeDepositReceipt({ mimeType: 'image/png', data: 'not-base64' }), null);
  assert.equal(decodeDepositReceipt({ mimeType: 'image/png', data: Buffer.from('not a PNG').toString('base64') }), null);
});

test('rejects empty receipts and files larger than 1.5 MB', () => {
  const oversized = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    Buffer.alloc(MAX_DEPOSIT_RECEIPT_BYTES),
  ]);
  assert.equal(decodeDepositReceipt({ mimeType: 'image/png', data: '' }), null);
  assert.equal(decodeDepositReceipt({ mimeType: 'image/png', data: oversized.toString('base64') }), null);
});
