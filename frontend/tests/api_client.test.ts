import test from 'node:test';
import assert from 'node:assert/strict';
import { ArkaApiClient } from '../src/api/client.ts';

const originalFetch = globalThis.fetch;

test.afterEach(() => {
  globalThis.fetch = originalFetch;
});

test('API client starts unauthenticated and requires authentication', async () => {
  const client = new ArkaApiClient();
  const result = await client.getMissions();

  assert.equal(client.getSession(), null);
  assert.equal(result.success, false);
  assert.equal(result.error?.code, 'AUTHENTICATION_REQUIRED');
});

function setTestSession(client: ArkaApiClient): void {
  client.setSession({
    operator_id: 'operator-test',
    role: 'LEAD_OPERATOR',
    token: 'test-token',
    hardware_token_bound: false,
    token_expires_at_unix: Math.floor(Date.now() / 1000) + 3600,
  });
}

test('API client fails closed for offline authenticated reads', async () => {
  globalThis.fetch = async () => {
    throw new Error('backend unavailable');
  };

  const client = new ArkaApiClient();
  setTestSession(client);
  const result = await client.getMissions();

  assert.equal(result.success, false);
  assert.equal(result.error?.code, 'UNAVAILABLE_DEPENDENCY');
});

test('API client only returns sample data with explicit demo mode', async () => {
  globalThis.fetch = async () => {
    throw new Error('backend unavailable');
  };

  const client = new ArkaApiClient('/api/v1', { demoMode: true });
  const result = await client.getMissions();

  assert.equal(result.success, true);
  assert.equal(result.meta.kernel_version, 'dev-mode-sample-fixture');
});

test('API client never simulates offline mutation success', async () => {
  globalThis.fetch = async () => {
    throw new Error('backend unavailable');
  };

  const client = new ArkaApiClient('/api/v1', { demoMode: true });
  setTestSession(client);
  const result = await client.triggerEmergencyStop('test');

  assert.equal(result.success, false);
  assert.equal(result.error?.code, 'UNAVAILABLE_DEPENDENCY');
});

test('API client clears connected state after backend errors', async () => {
  let online = true;
  globalThis.fetch = async () => {
    if (!online) return new Response(JSON.stringify({ error: { code: 'UNAVAILABLE_DEPENDENCY', message: 'down', retryable: true } }), { status: 503 });
    return new Response(JSON.stringify([]), { status: 200 });
  };

  const client = new ArkaApiClient();
  setTestSession(client);
  await client.getMissions();
  assert.equal(client.getIsBackendConnected(), true);
  online = false;
  await client.getMissions();
  assert.equal(client.getIsBackendConnected(), false);
});

test('API client never simulates successful audit verification', async () => {
  globalThis.fetch = async () => {
    throw new Error('backend unavailable');
  };

  const client = new ArkaApiClient('/api/v1', { demoMode: true });
  setTestSession(client);
  const result = await client.verifyAuditChain();

  assert.equal(result.success, false);
  assert.equal(result.error?.code, 'UNAVAILABLE_DEPENDENCY');
});
