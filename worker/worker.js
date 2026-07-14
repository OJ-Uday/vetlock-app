/**
 * vetlock-app — Cloudflare Worker (GitHub App backend)
 *
 * Zero runtime dependencies. Everything below uses only Workers built-ins:
 * fetch, crypto.subtle, atob/btoa, TextEncoder/TextDecoder, caches.default.
 *
 * Routes:
 *   POST /webhook  — GitHub App webhook receiver (HMAC-verified)
 *   POST /result   — internal ingest called by the scan workflow
 *   GET  /health   — liveness check
 *   *    *          — 404
 */

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const GITHUB_API = 'https://api.github.com';
const USER_AGENT = 'vetlock-app-worker';
const GITHUB_API_VERSION = '2022-11-28';

const REPLAY_TTL_SECONDS = 5 * 60; // 5 minutes
const RATE_LIMIT_WINDOW_SECONDS = 60;
const RATE_LIMIT_MAX_REQUESTS = 100;
const TOKEN_CACHE_SAFETY_MARGIN_SECONDS = 5 * 60; // renew 5 min before real expiry
// SCAN_TOKEN_TTL_SECONDS bounds how long a `/result` POST is valid after
// its originating `/webhook` dispatch. 10 minutes matches the workflow
// template's 5-minute timeout with generous headroom for the runner
// spinning up. Once the token expires from cache the /result POST fails
// closed — cross-tenant forgery via a stale token is not possible.
const SCAN_TOKEN_TTL_SECONDS = 10 * 60;

const VERDICT_TO_CONCLUSION = {
  CLEAN: 'success',
  INFO: 'neutral',
  WARN: 'neutral',
  BLOCK: 'failure',
};

// Cache-as-KV trick: caches.default is keyed by Request, so synthetic
// same-origin URLs are used purely as cache keys. Nothing is ever actually
// fetched at these URLs. TTL is controlled via the stored Response's
// Cache-Control header, which Cloudflare's edge cache honors.
const CACHE_NAMESPACE = 'https://cache.vetlock-app.internal';

// ---------------------------------------------------------------------------
// Logging — structured JSON, safe fields only.
// NEVER pass Authorization headers, secrets, JWTs, installation tokens, or
// finding/lockfile bodies into this function.
// ---------------------------------------------------------------------------

function log(level, event, fields = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields }));
}

// ---------------------------------------------------------------------------
// Small response helpers
// ---------------------------------------------------------------------------

function jsonResponse(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...extraHeaders },
  });
}

function emptyResponse(status, extraHeaders = {}) {
  // The Fetch spec forbids a body on null-body statuses (101/103/204/205/304).
  // Constructing `new Response(body, { status: 204 })` throws at runtime in
  // workerd, so every literal "204" in this file is genuinely bodyless.
  return new Response(null, { status, headers: extraHeaders });
}

// ---------------------------------------------------------------------------
// Cache-as-KV helpers (token cache, replay guard, rate limiter)
// ---------------------------------------------------------------------------

function cacheKeyRequest(bucket, key) {
  return new Request(`${CACHE_NAMESPACE}/${bucket}/${encodeURIComponent(key)}`);
}

async function cacheGetJson(bucket, key) {
  const match = await caches.default.match(cacheKeyRequest(bucket, key));
  if (!match) return null;
  try {
    return await match.json();
  } catch {
    return null;
  }
}

async function cachePutJson(bucket, key, value, ttlSeconds) {
  const response = new Response(JSON.stringify(value), {
    headers: {
      'content-type': 'application/json',
      'cache-control': `max-age=${Math.max(1, Math.floor(ttlSeconds))}`,
    },
  });
  await caches.default.put(cacheKeyRequest(bucket, key), response);
}

/**
 * Delete a cached entry — used for single-use scan_token consumption
 * (see handleResult) and for evicting scan_tokens whose dispatch failed
 * mid-flight (see handleWebhook). Returns whether a cache entry existed;
 * callers currently ignore the return, so a no-op on missing key is fine.
 */
async function cacheDelete(bucket, key) {
  return caches.default.delete(cacheKeyRequest(bucket, key));
}

/**
 * Return a cryptographically random hex string of `bytes` bytes (so the
 * resulting string is `2 * bytes` chars). Used to mint scan_tokens; the
 * default 32 bytes = 64 hex chars = 256 bits of entropy, well beyond
 * brute-force reach even without the 10-minute TTL bound.
 */
function randomHex(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return bufToHex(buf.buffer);
}

// ---------------------------------------------------------------------------
// Constant-time comparison + HMAC verification
// ---------------------------------------------------------------------------

/**
 * Constant-time string equality. Iterates the full max length of both
 * inputs regardless of where (or whether) a mismatch occurs, so timing
 * does not reveal the position of the first differing byte or, by itself,
 * an early-exit on length. Safe for comparing hex/ASCII strings.
 */
function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function bufToHex(buf) {
  const bytes = new Uint8Array(buf);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  if (!signatureHeader || !secret) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, rawBody);
  const expected = 'sha256=' + bufToHex(mac);
  return timingSafeEqualHex(expected, signatureHeader);
}

// ---------------------------------------------------------------------------
// PEM / DER helpers for importing the GitHub App private key.
//
// GitHub issues App private keys as PKCS#1 PEM ("BEGIN RSA PRIVATE KEY").
// crypto.subtle.importKey only accepts PKCS#8. If the key looks like PKCS#1,
// wrap its DER in a minimal PKCS#8 envelope before importing. If it's already
// PKCS#8 ("BEGIN PRIVATE KEY"), import the DER directly.
// ---------------------------------------------------------------------------

function pemToDer(pem) {
  const base64 = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const raw = atob(base64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

function derLength(len) {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes = [];
  let l = len;
  while (l > 0) {
    bytes.unshift(l & 0xff);
    l >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function derSequence(...parts) {
  const body = concatBytes(...parts);
  return concatBytes(new Uint8Array([0x30]), derLength(body.length), body);
}
function derInteger(n) {
  return new Uint8Array([0x02, 0x01, n]);
}
function derOctetString(bytes) {
  return concatBytes(new Uint8Array([0x04]), derLength(bytes.length), bytes);
}
function derNull() {
  return new Uint8Array([0x05, 0x00]);
}
function derOid(oidBytes) {
  return concatBytes(new Uint8Array([0x06]), derLength(oidBytes.length), oidBytes);
}

// OID 1.2.840.113549.1.1.1 (rsaEncryption)
const RSA_ENCRYPTION_OID = new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);

function wrapPkcs1AsPkcs8(pkcs1Der) {
  const algorithmIdentifier = derSequence(derOid(RSA_ENCRYPTION_OID), derNull());
  return derSequence(derInteger(0), algorithmIdentifier, derOctetString(pkcs1Der));
}

async function importGithubAppPrivateKey(pem) {
  const normalized = pem.replace(/\\n/g, '\n').trim();
  const der = pemToDer(normalized);
  const pkcs8Der = normalized.includes('BEGIN RSA PRIVATE KEY') ? wrapPkcs1AsPkcs8(der) : der;
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8Der,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

// ---------------------------------------------------------------------------
// Base64url + App JWT (RS256) minting
// ---------------------------------------------------------------------------

function base64UrlEncode(input) {
  let bytes;
  if (typeof input === 'string') {
    bytes = new TextEncoder().encode(input);
  } else {
    bytes = new Uint8Array(input);
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function mintAppJwt(env) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = { iat: now - 60, exp: now + 540, iss: env.GITHUB_APP_ID };
  const signingInput = `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}`;
  const privateKey = await importGithubAppPrivateKey(env.GITHUB_APP_PRIVATE_KEY);
  const signature = await crypto.subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    privateKey,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

// ---------------------------------------------------------------------------
// GitHub REST helper
// ---------------------------------------------------------------------------

async function githubRequest(path, { method = 'GET', token, tokenScheme = 'token', body } = {}) {
  const headers = {
    accept: 'application/vnd.github+json',
    'user-agent': USER_AGENT,
    'x-github-api-version': GITHUB_API_VERSION,
    authorization: `${tokenScheme} ${token}`,
  };
  if (body !== undefined) headers['content-type'] = 'application/json';

  const response = await fetch(`${GITHUB_API}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  let data = null;
  const text = await response.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  return { ok: response.ok, status: response.status, data };
}

// ---------------------------------------------------------------------------
// Installation access token — minted via App JWT, cached in caches.default.
// ---------------------------------------------------------------------------

async function getInstallationToken(installationId, env) {
  const cached = await cacheGetJson('token', String(installationId));
  if (cached && cached.token && cached.expires_at) {
    return cached;
  }

  const jwt = await mintAppJwt(env);
  const { ok, status, data } = await githubRequest(
    `/app/installations/${installationId}/access_tokens`,
    { method: 'POST', token: jwt, tokenScheme: 'Bearer' }
  );

  if (!ok || !data || !data.token) {
    log('error', 'installation_token_mint_failed', { installation_id: installationId, status });
    throw new Error('failed to mint installation access token');
  }

  const result = { token: data.token, expires_at: data.expires_at };

  const expiresAtMs = Date.parse(data.expires_at);
  const ttlSeconds = Math.max(
    1,
    Math.floor((expiresAtMs - Date.now()) / 1000) - TOKEN_CACHE_SAFETY_MARGIN_SECONDS
  );
  await cachePutJson('token', String(installationId), result, ttlSeconds);

  return result;
}

// ---------------------------------------------------------------------------
// Rate limiter — rolling 60s window, 100 requests / installation_id.
// ---------------------------------------------------------------------------

async function isRateLimited(installationId) {
  const bucketKey = String(installationId);
  const now = Date.now();
  const windowMs = RATE_LIMIT_WINDOW_SECONDS * 1000;

  const existing = (await cacheGetJson('ratelimit', bucketKey)) || [];
  const pruned = existing.filter((ts) => now - ts < windowMs);

  if (pruned.length >= RATE_LIMIT_MAX_REQUESTS) {
    // Still persist the pruned (smaller) array so the window keeps sliding
    // forward even while the caller is being rejected.
    await cachePutJson('ratelimit', bucketKey, pruned, RATE_LIMIT_WINDOW_SECONDS + 5);
    return true;
  }

  pruned.push(now);
  await cachePutJson('ratelimit', bucketKey, pruned, RATE_LIMIT_WINDOW_SECONDS + 5);
  return false;
}

// ---------------------------------------------------------------------------
// Replay guard — delivery_id seen within the last 5 minutes.
// ---------------------------------------------------------------------------

async function isReplay(deliveryId) {
  const seen = await cacheGetJson('delivery', deliveryId);
  if (seen) return true;
  await cachePutJson('delivery', deliveryId, { seen: true }, REPLAY_TTL_SECONDS);
  return false;
}

// ---------------------------------------------------------------------------
// /webhook
// ---------------------------------------------------------------------------

async function handleWebhook(request, env) {
  const rawBody = await request.arrayBuffer();
  const signatureHeader = request.headers.get('x-hub-signature-256');

  const verified = await verifyWebhookSignature(rawBody, signatureHeader, env.GITHUB_APP_WEBHOOK_SECRET);
  if (!verified) {
    log('warn', 'webhook_signature_mismatch', { status: 401 });
    return emptyResponse(401);
  }

  let body;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody));
  } catch {
    log('warn', 'webhook_invalid_json', { status: 400 });
    return jsonResponse(400, { error: 'invalid json' });
  }

  const githubEvent = request.headers.get('x-github-event');
  const installationIdForRateLimit = body?.installation?.id ?? 'unknown';

  if (await isRateLimited(installationIdForRateLimit)) {
    log('warn', 'webhook_rate_limited', { installation_id: installationIdForRateLimit, status: 429 });
    return jsonResponse(429, { error: 'rate limited' });
  }

  if (githubEvent === 'ping') {
    log('info', 'webhook_ping', { status: 200 });
    return jsonResponse(200, { pong: true });
  }

  const isEligiblePullRequestAction =
    githubEvent === 'pull_request' && ['opened', 'synchronize', 'reopened'].includes(body?.action);

  if (!isEligiblePullRequestAction) {
    log('info', 'webhook_event_ignored', { event: githubEvent, action: body?.action, status: 204 });
    return emptyResponse(204);
  }

  const owner = body?.repository?.owner?.login;
  const repo = body?.repository?.name;
  const pr_number = body?.pull_request?.number;
  const base_sha = body?.pull_request?.base?.sha;
  const head_sha = body?.pull_request?.head?.sha;
  const installation_id = body?.installation?.id;
  const delivery_id = request.headers.get('x-github-delivery');

  if (!owner || !repo || !pr_number || !base_sha || !head_sha || !installation_id || !delivery_id) {
    log('warn', 'webhook_missing_fields', { owner, repo, pr_number, status: 400 });
    return jsonResponse(400, { error: 'malformed pull_request payload' });
  }

  if (await isReplay(delivery_id)) {
    log('info', 'webhook_replay_detected', { owner, repo, pr_number, status: 200 });
    // Note: a literal "204 with a JSON body" is not constructible — the
    // Fetch spec forbids a body on null-body statuses (204/205/304/101/103)
    // and workerd enforces this at the Response constructor. 200 is used
    // here instead so the { replay: true } payload can actually be sent.
    return jsonResponse(200, { replay: true });
  }

  let installationToken;
  try {
    installationToken = await getInstallationToken(installation_id, env);
  } catch (err) {
    log('error', 'webhook_token_mint_error', { owner, repo, pr_number, status: 502 });
    return jsonResponse(502, { error: 'failed to mint installation token' });
  }

  // Create the check-run FIRST so we have its id to bind into the
  // scan_token before dispatching. Reversing the order (dispatch first,
  // then create check-run) would leave a window where a workflow runner
  // could POST /result with a stale/absent check_run_id.
  const checkRunResult = await githubRequest(`/repos/${owner}/${repo}/check-runs`, {
    method: 'POST',
    token: installationToken.token,
    body: { name: 'vetlock', head_sha, status: 'in_progress' },
  });

  if (!checkRunResult.ok || !checkRunResult.data?.id) {
    log('error', 'webhook_check_run_create_failed', { owner, repo, pr_number, status: checkRunResult.status });
    return jsonResponse(502, { error: 'failed to create check run' });
  }

  const checkRunId = checkRunResult.data.id;

  // Issue a single-use scan_token binding this dispatch to a specific
  // (owner, repo, pr_number, installation_id, check_run_id) tuple. The
  // token itself is a 32-byte random hex string (crypto.getRandomValues
  // is available in Workers). We store the tuple keyed by the token in
  // caches.default under bucket "scan"; /result looks it up + uses the
  // STORED values, not caller-supplied ones — so a caller who knows
  // RESULT_INGEST_SECRET but not a valid scan_token can't PATCH an
  // arbitrary check-run.
  //
  // The token TTL (10 min, see SCAN_TOKEN_TTL_SECONDS) also gives us
  // single-use semantics in practice: after /result consumes it we
  // proactively evict it (see handleResult below). A stolen token
  // beyond the 10-min window fails closed as a cache miss.
  const scanToken = randomHex(32);
  await cachePutJson(
    'scan',
    scanToken,
    { owner, repo, pr_number, installation_id, check_run_id: checkRunId, issued_at: Date.now() },
    SCAN_TOKEN_TTL_SECONDS,
  );

  const dispatchResult = await githubRequest(`/repos/${owner}/${repo}/dispatches`, {
    method: 'POST',
    token: installationToken.token,
    body: {
      event_type: 'vetlock-scan',
      // client_payload now carries EVERY value the workflow template
      // reads: pr_number, base_sha, head_sha, installation_id are the
      // "identify what to scan" fields; owner, repo, check_run_id are
      // the "identify what to PATCH afterward" fields; scan_token is
      // the /result auth binding (see block above).
      client_payload: {
        pr_number,
        base_sha,
        head_sha,
        installation_id,
        owner,
        repo,
        check_run_id: checkRunId,
        scan_token: scanToken,
      },
    },
  });

  if (!dispatchResult.ok) {
    log('error', 'webhook_dispatch_failed', { owner, repo, pr_number, status: dispatchResult.status });
    // Evict the scan_token we just issued — its dispatch never fired,
    // so nothing will legitimately consume it. Leaving it in cache would
    // widen the /result forgery window for the full TTL.
    await cacheDelete('scan', scanToken);
    return jsonResponse(502, { error: 'failed to dispatch workflow' });
  }

  log('info', 'webhook_dispatched', { owner, repo, pr_number, check_run_id: checkRunId, status: 202 });
  return jsonResponse(202, { dispatched: true, check_run_id: checkRunId });
}

// ---------------------------------------------------------------------------
// /result
// ---------------------------------------------------------------------------

function validateResultBody(body) {
  if (!body || typeof body !== 'object') return false;
  // v0.1.1 (post-verify fix): the ONLY caller-supplied identifier is now
  // `scan_token`. owner/repo/pr_number/installation_id/check_run_id are
  // looked up from the token's stored binding (see handleResult below) —
  // they used to be caller-supplied and were the surface for cross-tenant
  // forgery when combined with a leaked RESULT_INGEST_SECRET. The verdict
  // and findings_summary are still caller-supplied because they're the
  // ACTUAL payload of the scan — the token binding just controls WHICH
  // check-run they get applied to.
  if (typeof body.scan_token !== 'string' || body.scan_token.length < 32) return false;
  if (typeof body.verdict !== 'string') return false;
  const summary = body.findings_summary;
  if (!summary || typeof summary !== 'object') return false;
  if (!summary.title || !summary.summary_markdown) return false;
  return true;
}

async function handleResult(request, env) {
  const providedSecret = request.headers.get('x-vetlock-ingest-secret');
  if (!timingSafeEqualHex(providedSecret || '', env.RESULT_INGEST_SECRET || '')) {
    log('warn', 'result_secret_mismatch', { status: 401 });
    return emptyResponse(401);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    log('warn', 'result_invalid_json', { status: 400 });
    return jsonResponse(400, { error: 'invalid json' });
  }

  if (!validateResultBody(body)) {
    log('warn', 'result_malformed_body', { status: 400 });
    return jsonResponse(400, { error: 'malformed body' });
  }

  const { scan_token, verdict, findings_summary } = body;

  // Look up the dispatch binding this token was issued for. If the token
  // is unknown/expired the /result POST fails closed with 404 — this is
  // the defense that survives a leaked RESULT_INGEST_SECRET: a caller
  // with only the secret and no valid scan_token can't reach a real
  // check_run to PATCH.
  const binding = await cacheGetJson('scan', scan_token);
  if (!binding || !binding.check_run_id) {
    log('warn', 'result_scan_token_invalid', { status: 404 });
    return jsonResponse(404, { error: 'unknown or expired scan_token' });
  }

  // Single-use: evict the token immediately so a replay of the same POST
  // is rejected. Do this BEFORE the GitHub calls so a runner that retries
  // the /result POST on a network hiccup doesn't accidentally double-post
  // the PR comment.
  await cacheDelete('scan', scan_token);

  // Use the STORED values, not anything the caller passed. This is the
  // whole point of the binding — the caller can lie about owner/repo/pr,
  // it doesn't matter, we ignore the lie.
  const { owner, repo, pr_number, installation_id, check_run_id } = binding;

  let installationToken;
  try {
    installationToken = await getInstallationToken(installation_id, env);
  } catch {
    log('error', 'result_token_mint_error', { owner, repo, pr_number, check_run_id, status: 502 });
    return jsonResponse(502, { error: 'failed to mint installation token' });
  }

  const conclusion = VERDICT_TO_CONCLUSION[verdict] || 'neutral';

  const patchResult = await githubRequest(`/repos/${owner}/${repo}/check-runs/${check_run_id}`, {
    method: 'PATCH',
    token: installationToken.token,
    body: {
      status: 'completed',
      conclusion,
      output: {
        title: findings_summary.title,
        summary: findings_summary.summary_markdown,
      },
    },
  });

  if (!patchResult.ok) {
    log('error', 'result_check_run_update_failed', {
      owner,
      repo,
      pr_number,
      check_run_id,
      status: patchResult.status,
    });
    return jsonResponse(502, { error: 'failed to update check run' });
  }

  if (findings_summary.pr_comment_markdown) {
    const commentResult = await githubRequest(`/repos/${owner}/${repo}/issues/${pr_number}/comments`, {
      method: 'POST',
      token: installationToken.token,
      body: { body: findings_summary.pr_comment_markdown },
    });
    if (!commentResult.ok) {
      log('error', 'result_pr_comment_failed', {
        owner,
        repo,
        pr_number,
        check_run_id,
        status: commentResult.status,
      });
      // Non-fatal: the check run itself was already updated successfully.
    }
  }

  log('info', 'result_updated', { owner, repo, pr_number, check_run_id, status: 200 });
  return jsonResponse(200, { updated: true });
}

// ---------------------------------------------------------------------------
// /health
// ---------------------------------------------------------------------------

function handleHealth() {
  // No CORS: /health is called by monitoring probes and Fly's HTTP
  // check, both server-side clients that don't need cross-origin
  // headers. Removing the wildcard keeps our stated "no browser CORS
  // on any endpoint" posture consistent — see docs/SECURITY.md.
  return jsonResponse(200, { ok: true, service: 'vetlock-app-worker' });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    try {
      if (request.method === 'GET' && url.pathname === '/health') {
        return handleHealth();
      }

      if (request.method === 'POST' && url.pathname === '/webhook') {
        return await handleWebhook(request, env);
      }

      if (request.method === 'POST' && url.pathname === '/result') {
        return await handleResult(request, env);
      }

      return jsonResponse(404, { error: 'not found' });
    } catch (err) {
      log('error', 'unhandled_exception', { path: url.pathname, message: String(err?.message || err) });
      return jsonResponse(500, { error: 'internal error' });
    }
  },
};
