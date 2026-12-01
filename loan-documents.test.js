const test = require('node:test');
const assert = require('node:assert/strict');
const { decodeLoanDocument, MAX_LOAN_DOCUMENT_BYTES } = require('../loan-documents');

test('loan documents require a valid declared type and matching file signature', () => {
  const pdf = Buffer.from('%PDF-1.7\nprivate');
  const decoded = decodeLoanDocument({ mimeType: 'application/pdf', data: pdf.toString('base64') });
  assert.equal(decoded.mimeType, 'application/pdf');
  assert.equal(decoded.extension, 'pdf');
  assert.equal(decodeLoanDocument({ mimeType: 'image/png', data: pdf.toString('base64') }), null);
});

test('loan documents reject oversized and malformed base64 content', () => {
  const oversized = Buffer.concat([Buffer.from('%PDF-'), Buffer.alloc(MAX_LOAN_DOCUMENT_BYTES)]);
  assert.equal(decodeLoanDocument({ mimeType: 'application/pdf', data: oversized.toString('base64') }), null);
  assert.equal(decodeLoanDocument({ mimeType: 'application/pdf', data: 'not base64!' }), null);
});
