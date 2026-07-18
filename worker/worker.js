/**
 * vetlock-app — Cloudflare Worker (GitHub App backend)
 *
 * Zero runtime dependencies. Everything below uses only Workers built-ins:
 * fetch, crypto.subtle, atob/btoa, TextEncoder/TextDecoder, caches.default.
 *
 * Routes:
 *   POST /webhook     — GitHub App webhook receiver (HMAC-verified)
 *   POST /result      — internal ingest called by the scan workflow
 *   POST /scan        — public hosted-scan entry point (no App install needed)
 *   GET  /scan/:id    — poll a hosted scan's status/result
 *   POST /result-scan — internal ingest called by the hosted-scan workflow
 *   GET  /health      — liveness check
 *   *    *             — 404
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

// --- Hosted-scan API (POST /scan, GET /scan/:id, POST /result-scan) ---
// This is the "shape B" path: a public entry point that doesn't require a
// GitHub App install. It dispatches to a workflow on a repo we control
// (vetlock-web-scans) instead of the caller's own repo.
const HOSTED_SCAN_DISPATCH_REPO_OWNER = 'OJ-Uday';
const HOSTED_SCAN_DISPATCH_REPO_NAME = 'vetlock-web-scans';
const HOSTED_SCAN_TTL_SECONDS = 24 * 60 * 60;
const HOSTED_SCAN_RATE_LIMIT_PER_MINUTE = 5;
const HOSTED_SCAN_RATE_LIMIT_WINDOW_SECONDS = 60;
const HOSTED_SCAN_MAX_LOCKFILE_BYTES = 500 * 1024; // 500 KB per lockfile
const HOSTED_SCAN_MAX_BODY_BYTES = 1024 * 1024; // 1 MB total request body
// GitHub's repository_dispatch client_payload has a hard 65 KB cap. We
// gzip+base64 each lockfile before it goes in, and still enforce our own
// margin under that cap (60 KB) so headers/other payload fields never
// push the real request over GitHub's limit.
const HOSTED_SCAN_MAX_COMPRESSED_BYTES = 60 * 1024;
const HOSTED_SCAN_VALID_VERDICTS = new Set(['BLOCK', 'WARN', 'INFO', 'CLEAN', 'FAILED']);
const HOSTED_SCAN_ID_PATTERN = /^\/scan\/([a-f0-9-]{16,})$/i;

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

// ---------------------------------------------------------------------------
// Hosted-scan KV helpers (globally consistent, unlike caches.default).
// caches.default is region-local — the write at one PoP is invisible to a
// reader at a different PoP. GHA runners in the US hit US PoPs; users in
// other regions hit their own local PoP; the two would never see each
// other's writes. KV is eventually consistent (~30-60s global replication)
// which is well under the hosted-scan 3-min polling window.
// ---------------------------------------------------------------------------

async function kvGetJson(kv, key) {
  if (!kv) return null;
  const raw = await kv.get(key, { type: 'json' });
  return raw ?? null;
}

async function kvPutJson(kv, key, value, ttlSeconds) {
  if (!kv) throw new Error('KV namespace not bound (HOSTED_SCANS)');
  await kv.put(key, JSON.stringify(value), { expirationTtl: Math.max(60, ttlSeconds) });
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

/**
 * Encode raw bytes as standard (non-URL-safe) base64 — deliberately NOT
 * base64UrlEncode above, because the consumer on the other end (the
 * hosted-scan GHA workflow) decodes with plain `base64 -d`, which expects
 * `+`/`/`/`=` padding, not the URL-safe alphabet.
 */
function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * gzip-compress `text` and return it as a standard base64 string. Used to
 * shrink lockfile contents so they fit inside a GitHub repository_dispatch
 * client_payload, which has a hard 65 KB cap — see HOSTED_SCAN_MAX_COMPRESSED_BYTES.
 * CompressionStream is a Workers built-in (no dependency needed).
 */
async function compressAndBase64(text) {
  const inputBytes = new TextEncoder().encode(text);
  const compressedStream = new Blob([inputBytes]).stream().pipeThrough(new CompressionStream('gzip'));
  const compressedBuffer = await new Response(compressedStream).arrayBuffer();
  return bytesToBase64(new Uint8Array(compressedBuffer));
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
// Hosted-scan rate limiter — rolling 60s window, 5 requests / IP. Separate
// bucket ("hosted-ratelimit") and separate key space (client IP, not
// installation_id) from the webhook rate limiter above — the two endpoints
// have different trust boundaries and callers, so sharing a bucket would
// let hosted-scan traffic and webhook traffic quietly interfere.
// ---------------------------------------------------------------------------

async function isHostedScanRateLimited(ip) {
  const bucketKey = String(ip);
  const now = Date.now();
  const windowMs = HOSTED_SCAN_RATE_LIMIT_WINDOW_SECONDS * 1000;

  const existing = (await cacheGetJson('hosted-ratelimit', bucketKey)) || [];
  const pruned = existing.filter((ts) => now - ts < windowMs);

  if (pruned.length >= HOSTED_SCAN_RATE_LIMIT_PER_MINUTE) {
    await cachePutJson('hosted-ratelimit', bucketKey, pruned, HOSTED_SCAN_RATE_LIMIT_WINDOW_SECONDS + 5);
    return true;
  }

  pruned.push(now);
  await cachePutJson('hosted-ratelimit', bucketKey, pruned, HOSTED_SCAN_RATE_LIMIT_WINDOW_SECONDS + 5);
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
  const default_branch = body?.repository?.default_branch || 'main';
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

  // repository_dispatch returns 204 even when the default branch has no
  // workflow listening for the event. Preflight the required workflow so a
  // newly-installed App never leaves a check-run permanently in_progress.
  const workflowPath = '.github/workflows/vetlock.yml';
  const workflowResult = await githubRequest(
    `/repos/${owner}/${repo}/contents/${workflowPath}?ref=${encodeURIComponent(default_branch)}`,
    { method: 'GET', token: installationToken.token },
  );

  if (!workflowResult.ok) {
    if (workflowResult.status !== 404) {
      log('error', 'webhook_workflow_preflight_failed', {
        owner,
        repo,
        pr_number,
        status: workflowResult.status,
      });
      return jsonResponse(502, { error: 'failed to verify vetlock workflow' });
    }

    const setupCheck = await githubRequest(`/repos/${owner}/${repo}/check-runs`, {
      method: 'POST',
      token: installationToken.token,
      body: {
        name: 'vetlock',
        head_sha,
        status: 'completed',
        conclusion: 'neutral',
        details_url: 'https://github.com/OJ-Uday/vetlock-app/blob/main/workflows/README.md',
        output: {
          title: 'Vetlock setup required',
          summary:
            'Add `.github/workflows/vetlock.yml` to the repository default branch, then synchronize this pull request to run the scan.',
        },
      },
    });

    if (!setupCheck.ok) {
      log('error', 'webhook_setup_check_create_failed', {
        owner,
        repo,
        pr_number,
        status: setupCheck.status,
      });
      return jsonResponse(502, { error: 'failed to create setup-required check' });
    }

    log('info', 'webhook_workflow_missing', { owner, repo, pr_number, status: 202 });
    return jsonResponse(202, { dispatched: false, setup_required: true });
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
    const closeResult = await githubRequest(`/repos/${owner}/${repo}/check-runs/${checkRunId}`, {
      method: 'PATCH',
      token: installationToken.token,
      body: {
        status: 'completed',
        conclusion: 'failure',
        output: {
          title: 'Vetlock scan dispatch failed',
          summary: `GitHub rejected the vetlock-scan dispatch (HTTP ${dispatchResult.status}). Retry the check after verifying the workflow and App permissions.`,
        },
      },
    });
    if (!closeResult.ok) {
      log('error', 'webhook_dispatch_check_close_failed', {
        owner,
        repo,
        pr_number,
        check_run_id: checkRunId,
        status: closeResult.status,
      });
    }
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
// POST /scan — public hosted-scan entry point.
//
// Unlike /webhook, this doesn't require a GitHub App install: it's the
// "shape B" path where the caller hands us lockfile content directly and we
// dispatch to a workflow on a repo WE control (vetlock-web-scans), not the
// caller's own repo. That's why it needs its own rate limiter (keyed on IP,
// not installation_id) and its own ingest secret (HOSTED_SCAN_INGEST_SECRET,
// distinct from RESULT_INGEST_SECRET — see docs/SECURITY.md).
// ---------------------------------------------------------------------------

function validateHostedScanBody(body) {
  if (!body || typeof body !== 'object') return false;
  if (typeof body.lockfile_before !== 'string' || typeof body.lockfile_after !== 'string') return false;
  if (body.ecosystem !== undefined && body.ecosystem !== 'npm' && body.ecosystem !== 'pypi') return false;
  return true;
}

async function handleHostedScanCreate(request, env) {
  // CF's real-client-IP header. Fall back to 'unknown' rather than throwing
  // — worst case every IP-less request shares one rate-limit bucket, which
  // is a availability tradeoff, not a security one (the dispatch itself
  // still requires a valid HOSTED_SCAN_DISPATCH_TOKEN server-side).
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';

  if (await isHostedScanRateLimited(ip)) {
    log('warn', 'scan_rate_limited', { status: 429 });
    return jsonResponse(429, { error: 'rate limited' });
  }

  // Enforce the 1 MB total-body cap on the raw bytes, before JSON.parse —
  // same "check the cheap thing first" shape as the webhook's HMAC-before-parse
  // ordering, just for a size bound instead of a signature.
  const rawBody = await request.arrayBuffer();
  if (rawBody.byteLength > HOSTED_SCAN_MAX_BODY_BYTES) {
    log('warn', 'scan_body_too_large', { bytes: rawBody.byteLength, status: 413 });
    return jsonResponse(413, { error: 'request body too large' });
  }

  let body;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody));
  } catch {
    log('warn', 'scan_invalid_json', { status: 400 });
    return jsonResponse(400, { error: 'invalid json' });
  }

  if (!validateHostedScanBody(body)) {
    log('warn', 'scan_malformed_body', { status: 400 });
    return jsonResponse(400, { error: 'malformed body' });
  }

  const { lockfile_before, lockfile_after, ecosystem } = body;

  const beforeBytes = new TextEncoder().encode(lockfile_before).length;
  const afterBytes = new TextEncoder().encode(lockfile_after).length;
  if (beforeBytes > HOSTED_SCAN_MAX_LOCKFILE_BYTES || afterBytes > HOSTED_SCAN_MAX_LOCKFILE_BYTES) {
    log('warn', 'scan_lockfile_too_large', {
      before_bytes: beforeBytes,
      after_bytes: afterBytes,
      status: 413,
    });
    return jsonResponse(413, { error: 'lockfile too large' });
  }

  // gzip+base64 BEFORE the dispatch call, not after — GitHub's
  // repository_dispatch client_payload has a hard 65 KB cap (see
  // HOSTED_SCAN_MAX_COMPRESSED_BYTES), and checking here means an
  // over-limit payload never costs us a wasted dispatch call.
  const [beforeCompressed, afterCompressed] = await Promise.all([
    compressAndBase64(lockfile_before),
    compressAndBase64(lockfile_after),
  ]);

  const compressedTotalBytes = beforeCompressed.length + afterCompressed.length;
  if (compressedTotalBytes > HOSTED_SCAN_MAX_COMPRESSED_BYTES) {
    log('warn', 'scan_compressed_too_large', { compressed_bytes: compressedTotalBytes, status: 413 });
    return jsonResponse(413, { error: 'payload too large after compression' });
  }

  const scanId = crypto.randomUUID();

  const dispatchResult = await githubRequest(
    `/repos/${HOSTED_SCAN_DISPATCH_REPO_OWNER}/${HOSTED_SCAN_DISPATCH_REPO_NAME}/dispatches`,
    {
      method: 'POST',
      token: env.HOSTED_SCAN_DISPATCH_TOKEN,
      body: {
        event_type: 'hosted-scan',
        client_payload: {
          scan_id: scanId,
          // _b64 suffix matches the workflow env-var name and makes it
          // obvious at the call site that this is gzip+base64-encoded, not
          // raw text. See .github/workflows/hosted-scan.yml, "Decode +
          // decompress lockfiles" step.
          lockfile_before_b64: beforeCompressed,
          lockfile_after_b64: afterCompressed,
          ecosystem: ecosystem || 'npm',
          ingest_secret: env.HOSTED_SCAN_INGEST_SECRET,
        },
      },
    }
  );

  if (!dispatchResult.ok) {
    log('error', 'scan_dispatch_failed', { scan_id: scanId, status: dispatchResult.status });
    return jsonResponse(502, { error: 'failed to dispatch scan workflow' });
  }

  await kvPutJson(
    env.HOSTED_SCANS,
    scanId,
    { scan_id: scanId, status: 'queued', queued_at: Date.now() },
    HOSTED_SCAN_TTL_SECONDS,
  );

  log('info', 'scan_dispatched', { scan_id: scanId, status: 202 });
  return jsonResponse(202, { scanId, statusUrl: '/scan/' + scanId });
}

// ---------------------------------------------------------------------------
// GET /scan/:scanId — poll a hosted scan's status/result.
// ---------------------------------------------------------------------------

async function handleHostedScanPoll(scanId, env) {
  const entry = await kvGetJson(env.HOSTED_SCANS, scanId);

  if (!entry) {
    log('info', 'scan_poll_not_found', { scan_id: scanId, status: 404 });
    return jsonResponse(404, { error: 'unknown scan_id' });
  }

  if (typeof entry.status !== 'string' || typeof entry.queued_at !== 'number') {
    log('error', 'scan_poll_malformed_entry', { scan_id: scanId, status: 500 });
    return jsonResponse(500, { error: 'malformed cache entry' });
  }

  const elapsedMs = Date.now() - entry.queued_at;

  if (entry.status === 'queued' || entry.status === 'running') {
    return jsonResponse(202, { stage: entry.status, elapsed_ms: elapsedMs });
  }

  if (entry.status === 'done') {
    if (typeof entry.verdict !== 'string') {
      log('error', 'scan_poll_malformed_entry', { scan_id: scanId, status: 500 });
      return jsonResponse(500, { error: 'malformed cache entry' });
    }
    return jsonResponse(200, {
      verdict: entry.verdict,
      findings: entry.findings ?? null,
      elapsed_ms: elapsedMs,
    });
  }

  if (entry.status === 'failed') {
    return jsonResponse(200, { status: 'failed', error: entry.error ?? null, elapsed_ms: elapsedMs });
  }

  log('error', 'scan_poll_malformed_entry', { scan_id: scanId, status: 500 });
  return jsonResponse(500, { error: 'malformed cache entry' });
}

// ---------------------------------------------------------------------------
// POST /result-scan — internal ingest called by the hosted-scan GHA
// workflow when a scan finishes. Authenticated with
// HOSTED_SCAN_INGEST_SECRET — a DIFFERENT secret from RESULT_INGEST_SECRET,
// which is for the App PR flow's /result endpoint. The two flows have
// different trust boundaries (App-installed repo vs. our own dispatch
// target repo) so they don't share a secret.
// ---------------------------------------------------------------------------

function validateHostedScanResultBody(body) {
  if (!body || typeof body !== 'object') return false;
  if (typeof body.scan_id !== 'string' || !/^[a-f0-9-]{16,}$/i.test(body.scan_id)) return false;
  if (typeof body.verdict !== 'string' || !HOSTED_SCAN_VALID_VERDICTS.has(body.verdict)) return false;
  return true;
}

async function handleHostedScanResult(request, env) {
  const providedSecret = request.headers.get('x-vetlock-hosted-ingest-secret');
  if (!timingSafeEqualHex(providedSecret || '', env.HOSTED_SCAN_INGEST_SECRET || '')) {
    log('warn', 'result_scan_secret_mismatch', { status: 401 });
    return emptyResponse(401);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    log('warn', 'result_scan_invalid_json', { status: 400 });
    return jsonResponse(400, { error: 'invalid json' });
  }

  if (!validateHostedScanResultBody(body)) {
    log('warn', 'result_scan_malformed_body', { status: 400 });
    return jsonResponse(400, { error: 'malformed body' });
  }

  const { scan_id, verdict, findings, error, elapsed_ms } = body;

  // The entry MUST already exist — minted by handleHostedScanCreate at
  // dispatch time. This is the guard against forged /result-scan POSTs for
  // scan_ids we never dispatched: a caller who only knows
  // HOSTED_SCAN_INGEST_SECRET (shared with every hosted-scan workflow run,
  // so lower-value than a per-scan token) can't manufacture a "done" result
  // out of thin air — it has to land on an id our own /scan endpoint issued.
  const existing = await kvGetJson(env.HOSTED_SCANS, scan_id);
  if (!existing) {
    log('warn', 'result_scan_unknown_id', { scan_id, status: 404 });
    return jsonResponse(404, { error: 'unknown scan_id' });
  }

  const status = verdict === 'FAILED' ? 'failed' : 'done';

  await kvPutJson(
    env.HOSTED_SCANS,
    scan_id,
    {
      ...existing,
      status,
      verdict,
      findings: findings ?? null,
      error: error ?? null,
      elapsed_ms: elapsed_ms ?? null,
    },
    HOSTED_SCAN_TTL_SECONDS,
  );

  log('info', 'result_scan_updated', { scan_id, status, http_status: 200 });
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

      if (request.method === 'POST' && url.pathname === '/scan') {
        return await handleHostedScanCreate(request, env);
      }

      if (request.method === 'GET' && url.pathname.startsWith('/scan/')) {
        const match = url.pathname.match(HOSTED_SCAN_ID_PATTERN);
        if (!match) {
          return jsonResponse(400, { error: 'malformed scan_id' });
        }
        return await handleHostedScanPoll(match[1], env);
      }

      if (request.method === 'POST' && url.pathname === '/result-scan') {
        return await handleHostedScanResult(request, env);
      }

      return jsonResponse(404, { error: 'not found' });
    } catch (err) {
      log('error', 'unhandled_exception', { path: url.pathname, message: String(err?.message || err) });
      return jsonResponse(500, { error: 'internal error' });
    }
  },
};
