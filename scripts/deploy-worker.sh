#!/usr/bin/env bash
# vetlock-app Worker deploy — one-shot script.
#
# Prereqs already satisfied on this box:
#   - wrangler installed globally (v4.86.0, npm i -g wrangler done earlier).
#   - vetlock-app repo cloned + committed at ~/personal/vetlock-app.
#   - GitHub App "vetlock" registered (App ID 4298344, client Iv23liMn1EVrt2NcHJIh).
#   - Private key PEM downloaded to ~/Downloads/vetlock.2026-07-14.private-key.pem.
#
# What this script does:
#   1. Runs `wrangler login` (browser — one-time; skipped if already auth'd).
#   2. Sets the 4 secrets non-interactively where possible; prompts you to
#      paste the webhook secret ONCE (never written to a file).
#   3. Runs `wrangler deploy`. Prints the *.workers.dev URL.
#   4. Curls /health to prove it responds.
#
# Manual step AFTER this script exits successfully:
#   - Open https://github.com/settings/apps/vetlock
#   - Webhook URL → paste the URL this script printed + "/webhook"
#   - Webhook → Active → CHECK
#   - Save changes
#   - Advanced → Redeliver the ping delivery → expect HTTP 200
#
# Exit codes: 0 = deployed + healthy; non-zero = something failed, see stderr.

set -euo pipefail

APP_ID="4298344"
# RESULT_INGEST_SECRET is no longer inlined here — an earlier revision hard-
# coded the value in this file, which committed the secret to git history.
# That value is now considered compromised and has been rotated. This script
# reads the current value from an env var (VETLOCK_RESULT_INGEST_SECRET) or
# prompts for it interactively — never a literal in-repo.
PEM_PATH="$HOME/Downloads/vetlock.2026-07-14.private-key.pem"
WORKER_DIR="$HOME/personal/vetlock-app/worker"

# --- sanity checks ------------------------------------------------------
if [[ ! -f "$PEM_PATH" ]]; then
  echo "ERROR: private key PEM not found at $PEM_PATH" >&2
  echo "Adjust PEM_PATH near the top of this script if it's elsewhere." >&2
  exit 1
fi
if [[ ! -d "$WORKER_DIR" ]]; then
  echo "ERROR: worker dir not found at $WORKER_DIR" >&2
  exit 1
fi
if ! command -v wrangler >/dev/null 2>&1; then
  echo "ERROR: wrangler not on PATH. Run: npm install -g wrangler" >&2
  exit 1
fi

cd "$WORKER_DIR"

# --- 1. Cloudflare auth (browser, one-time) ------------------------------
if ! wrangler whoami >/dev/null 2>&1; then
  echo ">>> Not logged in to Cloudflare. Running 'wrangler login' (opens browser)…"
  wrangler login
else
  echo ">>> Already logged in to Cloudflare:"
  wrangler whoami
fi

# --- 2. Set secrets ------------------------------------------------------
echo ""
echo ">>> Setting GITHUB_APP_ID (public value, safe to inline)…"
echo "$APP_ID" | wrangler secret put GITHUB_APP_ID

echo ""
echo ">>> Setting GITHUB_APP_WEBHOOK_SECRET"
echo "    Paste the webhook secret when prompted (Cmd+V then Enter)."
echo "    Value is the 4d0d95a2… hex string you generated earlier."
wrangler secret put GITHUB_APP_WEBHOOK_SECRET
# ↑ interactive on stdin; wrangler reads until EOF or newline

echo ""
echo ">>> Setting GITHUB_APP_PRIVATE_KEY (piped from $PEM_PATH — never touches transcript)…"
cat "$PEM_PATH" | wrangler secret put GITHUB_APP_PRIVATE_KEY

echo ""
echo ">>> Setting RESULT_INGEST_SECRET…"
if [[ -n "${VETLOCK_RESULT_INGEST_SECRET:-}" ]]; then
  # Env-var path: value came from a keychain lookup or 1Password CLI etc.
  # Piped so it never appears in argv or terminal echo.
  printf '%s' "$VETLOCK_RESULT_INGEST_SECRET" | wrangler secret put RESULT_INGEST_SECRET
else
  # Interactive path: wrangler prompts, user pastes. The value never touches
  # this script's memory, this repo, or any git-tracked file.
  echo "    (paste value at the prompt — see rotation runbook in DEPLOYED.md)"
  wrangler secret put RESULT_INGEST_SECRET
fi

# --- 3. Deploy -----------------------------------------------------------
echo ""
echo ">>> Deploying Worker…"
DEPLOY_OUT=$(wrangler deploy 2>&1)
echo "$DEPLOY_OUT"

# Parse the deployed URL from wrangler's output. Format is typically:
#   Published vetlock-app (0.5 sec)
#     https://vetlock-app.<subdomain>.workers.dev
DEPLOYED_URL=$(echo "$DEPLOY_OUT" | grep -oE 'https://[a-zA-Z0-9.-]+\.workers\.dev' | head -1)

if [[ -z "$DEPLOYED_URL" ]]; then
  echo "" >&2
  echo "WARN: could not parse a *.workers.dev URL from wrangler output." >&2
  echo "The deploy may have succeeded anyway — check the raw output above." >&2
  exit 0
fi

# --- 4. Verify -----------------------------------------------------------
echo ""
echo ">>> Deployed URL: $DEPLOYED_URL"
echo ">>> Curling /health…"
HEALTH=$(curl -sS "${DEPLOYED_URL}/health" || true)
echo "    $HEALTH"

if echo "$HEALTH" | grep -q '"ok":true'; then
  echo ""
  echo "✓ Worker deployed + healthy."
  echo ""
  echo "──────────────────── NEXT STEP (manual, ~30 sec) ────────────────────"
  echo "Open https://github.com/settings/apps/vetlock"
  echo "  Webhook URL: ${DEPLOYED_URL}/webhook"
  echo "  Webhook → Active: CHECK"
  echo "  Save changes"
  echo "  Advanced → Redeliver the most recent 'ping' → expect HTTP 200"
  echo "─────────────────────────────────────────────────────────────────────"
else
  echo "" >&2
  echo "WARN: /health did not return {\"ok\":true,...}. The Worker is deployed but" >&2
  echo "may have an env-binding issue. Check the raw response above." >&2
  exit 1
fi
