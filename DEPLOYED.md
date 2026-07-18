# DEPLOYED — vetlock-app

Snapshot of the live deployment as of the end of this session. This file
records *state*, not procedure — for how to redeploy, see the last section
below and `scripts/deploy-worker.sh`, which is idempotent.

## Cloudflare Worker

| Field | Value |
|---|---|
| URL | https://vetlock-app.oj-uday.workers.dev |
| Version ID | `5ed5b3f1-e708-449e-b9ab-c7597d27e40c` |
| CF account | udayojha129 |
| Cost/mo | $0 |
| Worker size | 26.98 KiB (gzip 6.81 KiB) |

### Bindings

| Binding | Type | Detail |
|---|---|---|
| `env.APP_NAME` | var | — |
| `env.HOSTED_SCANS` | KV namespace | id `1102bf1a92b04b939985954a0b90e905` |

### Secrets

Set via `wrangler secret put <NAME>`. Values are never recorded here or
anywhere else in this repo — only names, so a future session (or another
engineer) knows what to rotate and where it's consumed.

- `GITHUB_APP_ID`
- `GITHUB_APP_WEBHOOK_SECRET`
- `GITHUB_APP_PRIVATE_KEY`
- `RESULT_INGEST_SECRET`
- `HOSTED_SCAN_DISPATCH_TOKEN`
- `HOSTED_SCAN_INGEST_SECRET`

## GitHub App

| Field | Value |
|---|---|
| App ID | `4298344` |
| Slug | `vetlock` |
| Client ID | `Iv23liMn1EVrt2NcHJIh` |
| Permissions | `contents:read`, `pull_requests:write`, `checks:write`, `metadata:read` |
| Events | `pull_request` |
| Webhook URL | https://vetlock-app.oj-uday.workers.dev/webhook |
| Webhook | Active ✓ |
| Install URL | https://github.com/apps/vetlock/installations/new |

## Verified working (2026-07-15)

All checks below were exercised end-to-end against the live Worker, not
mocked or run locally.

- `GET /health` → `200`
- `POST /webhook` with a correctly signed `ping` → `200 {"pong":true}`
- `POST /webhook` with a bad signature → `401`, empty body
- `POST /scan` → `202` + `scanId`, dispatches the `hosted-scan.yml` GHA
  workflow in `vetlock-web-scans`
- Full hosted-scan lifecycle — `POST /scan` → GHA run → `POST /result-scan`
  → `GET /scan/:id` terminal state — proven end-to-end at **t=59s**
  - Currently returns verdict `"failed"`, because the `@oj-uday/vetlock` npm package
    isn't published yet (tracked in `vetlock`'s own TODO, not this repo's).
    The plumbing is proven; the payload is a placeholder until that lands.
- CSRF protection: `POST /result-scan` without the ingest secret → `401`
- Rate limiting: `POST /scan` at 5 requests/60s/IP → `429` after the 5th

## Redeploy procedure

Exactly the steps in [`scripts/deploy-worker.sh`](scripts/deploy-worker.sh)
— that script is idempotent (safe to re-run; it no-ops or re-confirms
already-satisfied prerequisites like Cloudflare auth). Do not hand-roll a
different sequence; if the deploy steps need to change, change the script
and let this file continue to just describe outcomes.
