import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import worker from './worker.js';

class MemoryCache {
  #entries = new Map();
  async match(request) { return this.#entries.get(new Request(request).url)?.clone(); }
  async put(request, response) { this.#entries.set(new Request(request).url, response.clone()); }
  async delete(request) { return this.#entries.delete(new Request(request).url); }
}

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PRIVATE_KEY_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' });

function webhookRequest(payload, secret = 'webhook-secret') {
  const body = JSON.stringify(payload);
  const signature = `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
  return new Request('https://vetlock-app.example/webhook', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-github-event': 'pull_request',
      'x-github-delivery': crypto.randomUUID(),
      'x-hub-signature-256': signature,
    },
    body,
  });
}

function webhookPayload() {
  return {
    action: 'opened',
    installation: { id: 123 },
    repository: { name: 'example', owner: { login: 'OJ-Uday' }, default_branch: 'main' },
    pull_request: { number: 7, base: { sha: 'base-sha' }, head: { sha: 'head-sha' } },
  };
}

function env() {
  return {
    GITHUB_APP_ID: '12345',
    GITHUB_APP_PRIVATE_KEY: PRIVATE_KEY_PEM,
    GITHUB_APP_WEBHOOK_SECRET: 'webhook-secret',
  };
}

function jsonResponse(status, body) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test.beforeEach(() => { globalThis.caches = { default: new MemoryCache() }; });

test('missing workflow completes a neutral setup-required check instead of hanging', async (t) => {
  let setupCheck;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input);
    if (url.endsWith('/app/installations/123/access_tokens')) {
      return jsonResponse(201, { token: 'installation-token', expires_at: '2099-01-01T00:00:00Z' });
    }
    if (url.includes('/contents/.github/workflows/vetlock.yml')) return jsonResponse(404, { message: 'Not Found' });
    if (url.endsWith('/check-runs') && init.method === 'POST') {
      setupCheck = JSON.parse(init.body);
      return jsonResponse(201, { id: 999 });
    }
    throw new Error(`unexpected fetch: ${init.method || 'GET'} ${url}`);
  };
  t.after(() => { globalThis.fetch = originalFetch; });

  const response = await worker.fetch(webhookRequest(webhookPayload()), env(), {});
  assert.equal(response.status, 202);
  assert.deepEqual(await response.json(), { dispatched: false, setup_required: true });
  assert.equal(setupCheck.status, 'completed');
  assert.equal(setupCheck.conclusion, 'neutral');
  assert.match(setupCheck.output.summary, /\.github\/workflows\/vetlock\.yml/);
});

test('a rejected repository dispatch closes the already-created check', async (t) => {
  let closedCheck;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input);
    if (url.endsWith('/app/installations/123/access_tokens')) {
      return jsonResponse(201, { token: 'installation-token', expires_at: '2099-01-01T00:00:00Z' });
    }
    if (url.includes('/contents/.github/workflows/vetlock.yml')) return jsonResponse(200, { path: '.github/workflows/vetlock.yml' });
    if (url.endsWith('/check-runs') && init.method === 'POST') return jsonResponse(201, { id: 321 });
    if (url.endsWith('/dispatches') && init.method === 'POST') return jsonResponse(403, { message: 'Forbidden' });
    if (url.endsWith('/check-runs/321') && init.method === 'PATCH') {
      closedCheck = JSON.parse(init.body);
      return jsonResponse(200, { id: 321 });
    }
    throw new Error(`unexpected fetch: ${init.method || 'GET'} ${url}`);
  };
  t.after(() => { globalThis.fetch = originalFetch; });

  const response = await worker.fetch(webhookRequest(webhookPayload()), env(), {});
  assert.equal(response.status, 502);
  assert.equal(closedCheck.status, 'completed');
  assert.equal(closedCheck.conclusion, 'failure');
});
