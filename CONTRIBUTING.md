# Contributing to vetlock-app

`vetlock-app` is the hosted GitHub App wrapper around the [vetlock](https://github.com/OJ-Uday/vetlock)
scanning engine: a Cloudflare Worker that receives GitHub webhooks, dispatches scans, and writes
results back to GitHub, plus the App manifest and a workflow template for consumers who prefer the
per-repo Action instead of the App.

This repo is small and deliberately low-dependency. Please keep it that way.

## Dev loop

```bash
cd worker
wrangler dev
```

This serves the Worker locally at `http://127.0.0.1:8787`.

Create `worker/.dev.vars` (gitignored — never commit it) with the four secrets the Worker needs
for a local run:

```
GITHUB_APP_WEBHOOK_SECRET=test-secret-123
RESULT_INGEST_SECRET=test-ingest-secret-456
GITHUB_APP_ID=<your test App's ID>
GITHUB_APP_PRIVATE_KEY=<your test App's private key, PEM, one line with \n escapes>
```

If you skip this step, `pnpm smoke` will create a `.dev.vars` with the two secrets it needs
(`GITHUB_APP_WEBHOOK_SECRET`, `RESULT_INGEST_SECRET`) automatically, using its own defaults —
fine for exercising the webhook/result endpoints, not sufficient if you need a real GitHub App
identity (e.g. to test the PATCH-back-to-GitHub leg of `/result`).

## Test the Worker

```bash
pnpm smoke
```

from the repo root. This assumes `wrangler dev` (or `wrangler dev --local`) is already running
on `http://127.0.0.1:8787`. If you'd rather have one command spin the Worker up, run the tests,
and tear it down, use `pnpm test` instead (it backgrounds `wrangler dev --local`, waits a few
seconds for it to bind, runs the smoke suite, then kills it).

The smoke suite (`smoke/smoke.sh`) is bash + `curl` + `openssl` only — no `jq`, no Python, no
Node dependency beyond what you already need to run `wrangler`. It covers signature
verification, replay protection, ingest-secret auth, and the 404 fallback. See the script itself
for the full list of cases before you touch webhook or ingest handling — any change there should
keep every case green.

## Deploy

1. `wrangler secret put GITHUB_APP_WEBHOOK_SECRET`
2. `wrangler secret put GITHUB_APP_PRIVATE_KEY`
3. `wrangler secret put GITHUB_APP_ID`
4. `wrangler secret put RESULT_INGEST_SECRET`
5. `wrangler deploy`

Run these from `worker/`. Secrets are per-environment (`wrangler secret put --env <name>` if
you're deploying to a non-default environment) — set them for every environment you deploy to.

## PR checklist

Before opening a PR, confirm all four of these locally. A reviewer will re-check them; save
everyone a round trip.

1. **No NEVER-EXECUTE regression.** The Worker must never shell out or eval.

   ```bash
   grep -E '(child_process|spawn|exec\(|eval\(|new Function)' worker/worker.js
   ```

   This must return **zero hits**. If your change legitimately needs a new capability that
   looks like this pattern, it almost certainly doesn't belong in this Worker — raise it as an
   issue first.

2. **No secret in a log line.** Grep your diff for the four sensitive names used in a string
   concatenation or template literal (as opposed to a plain env-var reference, which is fine):

   ```
   GITHUB_APP_WEBHOOK_SECRET
   GITHUB_APP_PRIVATE_KEY
   RESULT_INGEST_SECRET
   installation.*token
   ```

   Reading `env.GITHUB_APP_WEBHOOK_SECRET` to verify a signature is fine. Putting any of those
   values into a `console.log(...)`, an error message returned to the client, or a template
   literal that could end up in a log line is not.

3. **HMAC verification stays constant-time.** Don't replace the signature check with a plain
   `===` string comparison, and don't short-circuit early on a byte mismatch. Smoke test cases
   2-4 (no signature, wrong signature, correct signature) must all still pass — run `pnpm smoke`
   after any change to `worker/worker.js`'s webhook handler.

4. **Manifest permissions stay minimal.** The GitHub App manifest requests exactly four scopes:
   `contents:read`, `pull_requests:write`, `checks:write`, `metadata:read`. Any PR that widens
   this needs its own written justification in `app/scopes-rationale.md` — "it was convenient"
   is not sufficient; the minimal-scope posture is a security/marketing commitment, not an
   implementation detail.

## Code style

- Standard JS. No build step in the Worker — what you write in `worker/worker.js` is what
  `wrangler dev`/`wrangler deploy` runs.
- No external dependencies in the Worker. Cloudflare Workers already give you `fetch`,
  `crypto.subtle`, and the standard Web APIs — reach for those before reaching for npm.
- All logs are JSON-shaped (one `console.log(JSON.stringify({...}))` per event), so they're
  greppable and structured in the Cloudflare dashboard. No bare string logs.
