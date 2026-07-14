#!/usr/bin/env bash
# smoke/smoke.sh — smoke tests for the vetlock-app Cloudflare Worker.
#
# Assumes `wrangler dev` (or `wrangler dev --local`) is already running,
# by default on http://127.0.0.1:8787 (wrangler's default local port).
#
# Bash-only: no jq, no python. Uses openssl (built into macOS/Linux) to
# compute the HMAC-SHA256 signatures GitHub sends on webhook deliveries.
set -u

WORKER_URL="${WORKER_URL:-http://127.0.0.1:8787}"
TEST_WEBHOOK_SECRET="${TEST_WEBHOOK_SECRET:-test-secret-123}"
TEST_INGEST_SECRET="${TEST_INGEST_SECRET:-test-ingest-secret-456}"

WORKER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/worker"
DEV_VARS="$WORKER_DIR/.dev.vars"

FAIL=0

pass() { printf '  PASS: %s\n' "$1"; }
fail() { printf '  FAIL: %s\n' "$1"; FAIL=1; }

# Create .dev.vars if it doesn't exist yet, so a fresh checkout can run
# `wrangler dev` + this smoke test without any manual setup. .dev.vars is
# gitignored — never commit real secrets here.
if [ ! -f "$DEV_VARS" ]; then
  mkdir -p "$WORKER_DIR"
  cat > "$DEV_VARS" <<EOF
GITHUB_APP_WEBHOOK_SECRET=$TEST_WEBHOOK_SECRET
RESULT_INGEST_SECRET=$TEST_INGEST_SECRET
GITHUB_APP_ID=0
GITHUB_APP_PRIVATE_KEY=test
EOF
  echo "Created $DEV_VARS for local smoke testing (gitignored)."
fi

echo "Running smoke tests against $WORKER_URL"

# 1. GET /health -> 200, body contains "ok":true
BODY=$(curl -s -o /tmp/vetlock-smoke-health.out -w '%{http_code}' "$WORKER_URL/health")
CODE="$BODY"
HEALTH_BODY=$(cat /tmp/vetlock-smoke-health.out)
if [ "$CODE" = "200" ] && printf '%s' "$HEALTH_BODY" | grep -q '"ok":true'; then
  pass "GET /health -> 200 ok:true"
else
  fail "GET /health -> got $CODE, body: $HEALTH_BODY"
fi

# Shared webhook payload for the signature tests.
PING_BODY='{"zen":"non-blocking is better than blocking.","hook_id":1}'
DELIVERY_ID="smoke-$(date +%s)-$$"

# 2. POST /webhook with NO x-hub-signature-256 -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/webhook" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ping" \
  -H "X-GitHub-Delivery: $DELIVERY_ID-nosig" \
  -d "$PING_BODY")
if [ "$CODE" = "401" ]; then
  pass "POST /webhook (no signature) -> 401"
else
  fail "POST /webhook (no signature) -> got $CODE, expected 401"
fi

# 3. POST /webhook with a WRONG signature -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/webhook" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ping" \
  -H "X-GitHub-Delivery: $DELIVERY_ID-wrongsig" \
  -H "X-Hub-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000" \
  -d "$PING_BODY")
if [ "$CODE" = "401" ]; then
  pass "POST /webhook (wrong signature) -> 401"
else
  fail "POST /webhook (wrong signature) -> got $CODE, expected 401"
fi

# 4. POST /webhook with a CORRECT HMAC-SHA256 signature -> 204 (ping) or 202 (pull_request)
SIG=$(printf '%s' "$PING_BODY" | openssl dgst -sha256 -hmac "$TEST_WEBHOOK_SECRET" | awk '{print "sha256="$2}')
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/webhook" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ping" \
  -H "X-GitHub-Delivery: $DELIVERY_ID" \
  -H "X-Hub-Signature-256: $SIG" \
  -d "$PING_BODY")
if [ "$CODE" = "204" ] || [ "$CODE" = "202" ]; then
  pass "POST /webhook (correct signature, ping) -> $CODE"
else
  fail "POST /webhook (correct signature, ping) -> got $CODE, expected 204 or 202"
fi

# 5. POST /webhook REPLAY (same X-GitHub-Delivery within 5 min) -> 204 with "replay":true
REPLAY_BODY=$(curl -s -X POST "$WORKER_URL/webhook" \
  -H "Content-Type: application/json" \
  -H "X-GitHub-Event: ping" \
  -H "X-GitHub-Delivery: $DELIVERY_ID" \
  -H "X-Hub-Signature-256: $SIG" \
  -w '\n%{http_code}' \
  -d "$PING_BODY")
REPLAY_CODE=$(printf '%s' "$REPLAY_BODY" | tail -n1)
REPLAY_JSON=$(printf '%s' "$REPLAY_BODY" | sed '$d')
if [ "$REPLAY_CODE" = "204" ] && printf '%s' "$REPLAY_JSON" | grep -q '"replay":true'; then
  pass "POST /webhook (replay) -> 204 replay:true"
else
  fail "POST /webhook (replay) -> got $REPLAY_CODE, body: $REPLAY_JSON"
fi

# Shared /result payload for the ingest-secret tests.
RESULT_BODY='{"installation_id":1,"repo":"octocat/hello-world","pr_number":1,"sha":"deadbeef","verdict":"clean","findings":[]}'

# 6. POST /result with NO x-vetlock-ingest-secret -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/result" \
  -H "Content-Type: application/json" \
  -d "$RESULT_BODY")
if [ "$CODE" = "401" ]; then
  pass "POST /result (no ingest secret) -> 401"
else
  fail "POST /result (no ingest secret) -> got $CODE, expected 401"
fi

# 7. POST /result with WRONG secret -> 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/result" \
  -H "Content-Type: application/json" \
  -H "X-Vetlock-Ingest-Secret: wrong-secret" \
  -d "$RESULT_BODY")
if [ "$CODE" = "401" ]; then
  pass "POST /result (wrong ingest secret) -> 401"
else
  fail "POST /result (wrong ingest secret) -> got $CODE, expected 401"
fi

# 8. POST /result with CORRECT secret + valid body -> 200 or 500
#    (500 is acceptable here: the mock installation_id has no real GitHub
#    token, so the PATCH-back-to-GitHub leg of the handler is expected to
#    fail in a local smoke run.)
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$WORKER_URL/result" \
  -H "Content-Type: application/json" \
  -H "X-Vetlock-Ingest-Secret: $TEST_INGEST_SECRET" \
  -d "$RESULT_BODY")
if [ "$CODE" = "200" ] || [ "$CODE" = "500" ]; then
  pass "POST /result (correct ingest secret) -> $CODE"
else
  fail "POST /result (correct ingest secret) -> got $CODE, expected 200 or 500"
fi

# 9. Any other path -> 404
CODE=$(curl -s -o /dev/null -w '%{http_code}' "$WORKER_URL/does-not-exist")
if [ "$CODE" = "404" ]; then
  pass "GET /does-not-exist -> 404"
else
  fail "GET /does-not-exist -> got $CODE, expected 404"
fi

rm -f /tmp/vetlock-smoke-health.out

if [ "$FAIL" -ne 0 ]; then
  echo "smoke: one or more assertions FAILED"
  exit 1
fi

echo "smoke: all assertions passed"
exit 0
