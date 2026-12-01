const crypto = require('crypto');

const ALGORITHM = 'aes-256-gcm';

function parseEncryptionKey(value) {
  const secret = String(value || '').trim();
  if (/^[0-9a-f]{64}$/i.test(secret)) return Buffer.from(secret, 'hex');
  const key = Buffer.from(secret, 'base64');
  if (key.length === 32 && key.toString('base64') === secret) return key;
  return null;
}

function validateKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new TypeError('Loan encryption requires a 32-byte key.');
  }
}

function encryptBytes(value, key) {
  validateKey(key);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(value), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([1]), iv, tag, ciphertext]);
}

function decryptBytes(envelope, key) {
  validateKey(key);
  const input = Buffer.isBuffer(envelope) ? envelope : Buffer.from(envelope);
  if (input.length < 30 || input[0] !== 1) throw new Error('Invalid encrypted loan data.');
  const iv = input.subarray(1, 13);
  const tag = input.subarray(13, 29);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(input.subarray(29)), decipher.final()]);
}

function encryptJson(value, key) {
  return encryptBytes(Buffer.from(JSON.stringify(value), 'utf8'), key).toString('base64');
}

function decryptJson(value, key) {
  return JSON.parse(decryptBytes(Buffer.from(value, 'base64'), key).toString('utf8'));
}

module.exports = { decryptBytes, decryptJson, encryptBytes, encryptJson, parseEncryptionKey };
