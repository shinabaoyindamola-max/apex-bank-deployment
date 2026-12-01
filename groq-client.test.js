const test = require('node:test');
const assert = require('node:assert/strict');
const { createGroqResponse, GroqRequestError } = require('../groq-client');

test('Groq client sends the configured model and extracts response text', async () => {
  let request;
  const answer = await createGroqResponse([{ role: 'user', content: [] }], {
    apiKey: 'test-key',
    model: 'test-model',
    fetchImpl: async (url, options) => {
      request = { url, options };
      return { ok: true, status: 200, json: async () => ({ output_text: 'Test answer' }) };
    },
  });

  assert.equal(answer, 'Test answer');
  assert.equal(request.url, 'https://api.groq.com/openai/v1/responses');
  assert.equal(request.options.headers.Authorization, 'Bearer test-key');
  assert.deepEqual(JSON.parse(request.options.body), {
    model: 'test-model',
    input: [{ role: 'user', content: [] }],
    max_output_tokens: 800,
  });
});

test('Groq client rejects missing configuration without making a request', async () => {
  await assert.rejects(
    createGroqResponse([], { apiKey: '', fetchImpl: () => assert.fail('fetch should not run') }),
    (error) => error instanceof GroqRequestError && error.status === 503,
  );
});

test('Groq client reports provider throttling without exposing provider response details', async () => {
  await assert.rejects(
    createGroqResponse([], {
      apiKey: 'test-key',
      fetchImpl: async () => ({
        ok: false,
        status: 429,
        json: async () => ({ error: { message: 'private provider detail' } }),
      }),
    }),
    (error) => error instanceof GroqRequestError
      && error.status === 429
      && !error.message.includes('private provider detail'),
  );
});

test('Groq client gives a clear next step when Groq rejects the API key', async () => {
  await assert.rejects(
    createGroqResponse([], {
      apiKey: 'test-key',
      fetchImpl: async () => ({
        ok: false,
        status: 400,
        json: async () => ({
          code: 'invalid-argument',
          error: 'Invalid API Key',
        }),
      }),
    }),
    (error) => error instanceof GroqRequestError
      && error.message.includes('Groq rejected the API key')
      && error.message.includes('console.groq.com/keys')
      && !error.message.includes('Invalid API Key'),
  );
});
