const GROQ_RESPONSES_URL = 'https://api.groq.com/openai/v1/responses';

class GroqRequestError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'GroqRequestError';
    this.status = status;
  }
}

async function createGroqResponse(input, {
  apiKey = process.env.GROQ_API_KEY,
  model = process.env.GROQ_MODEL || 'openai/gpt-oss-20b',
  fetchImpl = globalThis.fetch,
} = {}) {
  const configuredApiKey = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (!configuredApiKey) {
    throw new GroqRequestError('Groq is not configured on the server.', 503);
  }
  if (typeof fetchImpl !== 'function') {
    throw new GroqRequestError('This server runtime does not support the Groq connection.', 503);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 45000);
  let response;
  try {
    response = await fetchImpl(GROQ_RESPONSES_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${configuredApiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ model, input, max_output_tokens: 800 }),
      signal: controller.signal,
    });
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new GroqRequestError('Groq did not respond in time. Please try again.', 504);
    }
    throw new GroqRequestError('Could not connect to Groq. Please try again later.', 502);
  } finally {
    clearTimeout(timeout);
  }

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const status = response.status === 429 ? 429 : 502;
    const providerError = typeof payload.error === 'string'
      ? payload.error
      : (payload.error && typeof payload.error.message === 'string' ? payload.error.message : '');
    if (/incorrect api key|invalid api key|api key.{0,30}(?:invalid|rejected)/i.test(providerError)) {
      throw new GroqRequestError('Groq rejected the API key. Check that you copied a GroqCloud key from console.groq.com/keys and saved it in Admin settings.', status);
    }
    throw new GroqRequestError(`Groq could not complete the request (HTTP ${response.status}). Please try again later.`, status);
  }

  const outputText = payload.output_text || (payload.output || [])
    .flatMap((item) => item.content || [])
    .filter((item) => item.type === 'output_text' && typeof item.text === 'string')
    .map((item) => item.text)
    .join('\n')
    .trim();
  if (!outputText) {
    throw new GroqRequestError('Groq returned no analysis. Please try again.', 502);
  }
  return outputText;
}

module.exports = { createGroqResponse, GroqRequestError };
