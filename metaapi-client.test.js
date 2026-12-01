const test = require('node:test');
const assert = require('node:assert/strict');
const { createMetaApiClient, MetaApiRequestError } = require('../metaapi-client');

test('MetaApi trading calls use the server token and transaction id', async () => {
  let request;
  const client = createMetaApiClient({
    token: 'server-only-token',
    fetchImpl: async (url, options) => {
      request = { url, options };
      return {
        ok: true,
        status: 201,
        headers: { get: () => null },
        json: async () => ({ id: '60c72b2f-9f3f-4fa9-9fb0-2e6f4f411234', state: 'DEPLOYED' }),
      };
    },
  });

  const result = await client.createAccount({
    login: '123456',
    password: 'not-persisted',
    server: 'Broker-Demo',
    name: 'APEX-customer',
    brokerName: 'Broker',
    transactionId: '0123456789abcdef0123456789abcdef',
  });

  assert.equal(result.status, 201);
  assert.equal(request.options.headers['auth-token'], 'server-only-token');
  assert.equal(request.options.headers['transaction-id'], '0123456789abcdef0123456789abcdef');
  assert.equal(JSON.parse(request.options.body).password, 'not-persisted');
  assert.match(request.url, /mt-provisioning-api-v1/);
});

test('MetaApi 202 provisioning responses remain pending, not successful', async () => {
  const client = createMetaApiClient({
    token: 'token',
    fetchImpl: async () => ({
      ok: false,
      status: 202,
      headers: { get: (name) => name === 'retry-after' ? '60' : null },
      json: async () => ({ message: 'Provisioning is processing.' }),
    }),
  });

  const result = await client.createAccount({
    login: '123456',
    password: 'password',
    server: 'Broker-Demo',
    name: 'APEX-customer',
    transactionId: '0123456789abcdef0123456789abcdef',
  });
  assert.equal(result.status, 202);
  assert.equal(result.retryAfter, '60');
});

test('MetaApi account and region path values are validated', async () => {
  const client = createMetaApiClient({ token: 'token', fetchImpl: async () => { throw new Error('unexpected'); } });
  await assert.rejects(() => client.readAccount('not-an-account-id'), TypeError);
  await assert.rejects(() => client.readAccountInformation('60c72b2f-9f3f-4fa9-9fb0-2e6f4f411234', 'region.example'), TypeError);
});

test('MetaApi reports permission failures without exposing provider response details', async () => {
  const client = createMetaApiClient({
    token: 'token',
    fetchImpl: async () => ({
      ok: false,
      status: 403,
      headers: { get: () => null },
      json: async () => ({ message: 'sensitive upstream message' }),
    }),
  });
  await assert.rejects(
    () => client.testConnection(),
    (error) => error instanceof MetaApiRequestError
      && error.status === 403
      && !error.message.includes('sensitive upstream message'),
  );
});
