const test = require('node:test');
const assert = require('node:assert/strict');
const { mergeLocalEnvContents } = require('../local-env-settings');

test('local integration settings preserve unrelated values and replace duplicate managed keys', () => {
  const result = mergeLocalEnvContents(
    '# keep this comment\nPORT=3000\nMETAAPI_READONLY_TOKEN=old-value\nMETAAPI_READONLY_TOKEN=duplicate\n',
    { METAAPI_READONLY_TOKEN: 'new-read-only-token' },
  );
  assert.equal(result, '# keep this comment\nPORT=3000\nMETAAPI_READONLY_TOKEN="new-read-only-token"\n');
});

test('local integration settings safely quote values containing spaces or punctuation', () => {
  const result = mergeLocalEnvContents('', { METAAPI_READONLY_TOKEN: 'token value / 123' });
  assert.equal(result, 'METAAPI_READONLY_TOKEN="token value / 123"\n');
});
