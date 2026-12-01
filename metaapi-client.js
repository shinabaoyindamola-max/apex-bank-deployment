const PROVISIONING_API = 'https://mt-provisioning-api-v1.agiliumtrade.agiliumtrade.ai';

class MetaApiRequestError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'MetaApiRequestError';
    this.status = status;
  }
}

function createMetaApiClient({ token, fetchImpl = globalThis.fetch, timeoutMs = 20000 } = {}) {
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');

  async function request(baseUrl, route, { method = 'GET', body, transactionId } = {}) {
    if (!token) throw new MetaApiRequestError(503, 'MetaApi trading is not configured.');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    const headers = { Accept: 'application/json', 'auth-token': token };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (transactionId) headers['transaction-id'] = transactionId;

    try {
      const response = await fetchImpl(`${baseUrl}${route}`, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const data = response.status === 204 ? null : await response.json().catch(() => null);
      if (!response.ok && response.status !== 202) {
        const message = response.status === 401
          ? 'MetaApi rejected the configured token.'
          : response.status === 403
            ? 'The configured MetaApi token does not have the required permissions.'
            : response.status === 404
              ? 'The MetaApi account could not be found.'
              : response.status === 400
                ? 'MetaApi rejected the request. Check the MT5 login, password, server, and account mode.'
                : `MetaApi request failed with status ${response.status}.`;
        throw new MetaApiRequestError(response.status, message);
      }
      return { status: response.status, data, retryAfter: response.headers.get('retry-after') };
    } catch (error) {
      if (error instanceof MetaApiRequestError) throw error;
      if (error.name === 'AbortError') {
        throw new MetaApiRequestError(504, 'MetaApi did not respond in time. Check the account status before retrying.');
      }
      throw new MetaApiRequestError(502, 'Could not reach MetaApi. Check the server connection and try again.');
    } finally {
      clearTimeout(timeout);
    }
  }

  function accountRoute(accountId, suffix = '') {
    if (typeof accountId !== 'string' || !/^[0-9a-f-]{36}$/i.test(accountId)) {
      throw new TypeError('Invalid MetaApi account id.');
    }
    return `/users/current/accounts/${encodeURIComponent(accountId)}${suffix}`;
  }

  function clientBase(region) {
    if (typeof region !== 'string' || !/^[a-z0-9-]{2,40}$/i.test(region)) {
      throw new TypeError('Invalid MetaApi account region.');
    }
    return `https://mt-client-api-v1.${region.toLowerCase()}.agiliumtrade.ai`;
  }

  return {
    testConnection: async () => request(PROVISIONING_API, '/users/current/accounts?limit=1'),
    createAccount: async ({ login, password, server, name, brokerName, transactionId }) => request(
      PROVISIONING_API,
      '/users/current/accounts',
      {
        method: 'POST',
        transactionId,
        body: {
          login,
          password,
          server,
          name,
          platform: 'mt5',
          type: 'cloud-g2',
          magic: 0,
          manualTrades: true,
          keywords: brokerName ? [brokerName] : [],
        },
      },
    ),
    readAccount: async (accountId) => request(PROVISIONING_API, accountRoute(accountId)),
    deployAccount: async (accountId) => request(PROVISIONING_API, accountRoute(accountId, '/deploy'), { method: 'POST' }),
    undeployAccount: async (accountId) => request(PROVISIONING_API, accountRoute(accountId, '/undeploy'), { method: 'POST' }),
    readAccountInformation: async (accountId, region) => request(
      clientBase(region),
      accountRoute(accountId, '/account-information'),
    ),
    readPositions: async (accountId, region) => request(clientBase(region), accountRoute(accountId, '/positions')),
    readOrders: async (accountId, region) => request(clientBase(region), accountRoute(accountId, '/orders')),
    readDeals: async (accountId, region, startTime, endTime, limit = 1000) => {
      const start = encodeURIComponent(startTime);
      const end = encodeURIComponent(endTime);
      return request(
        clientBase(region),
        `${accountRoute(accountId, `/history-deals/time/${start}/${end}`)}?limit=${limit}`,
      );
    },
    placeMarketOrder: async (accountId, region, order) => request(
      clientBase(region),
      accountRoute(accountId, '/trade'),
      { method: 'POST', body: order },
    ),
  };
}

module.exports = { MetaApiRequestError, createMetaApiClient };
