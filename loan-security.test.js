const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { decryptBytes, decryptJson, encryptBytes, encryptJson, parseEncryptionKey } = require('../loan-security');

const key = crypto.randomBytes(32);

test('loan data is encrypted and round-trips with the same key', () => {
  const application = { fullName: 'Customer Example', accountNumber: '1234567890' };
  const encrypted = encryptJson(application, key);
  assert.equal(Buffer.from(encrypted, 'base64').includes(Buffer.from(application.fullName)), false);
  assert.deepEqual(decryptJson(encrypted, key), application);
});

test('loan document encryption rejects tampering and wrong keys', () => {
  const encrypted = encryptBytes(Buffer.from('private document'), key);
  const tampered = Buffer.from(encrypted);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => decryptBytes(tampered, key));
  assert.throws(() => decryptBytes(encrypted, crypto.randomBytes(32)));
});

test('loan encryption requires a 32-byte key', () => {
  assert.throws(() => encryptJson({}, Buffer.alloc(16)), /32-byte key/);
});

test('encryption keys accept local hex and deployment-generated base64 without weakening key size', () => {
  assert.deepEqual(parseEncryptionKey(key.toString('hex')), key);
  assert.deepEqual(parseEncryptionKey(key.toString('base64')), key);
  assert.equal(parseEncryptionKey('not-a-key'), null);
});
