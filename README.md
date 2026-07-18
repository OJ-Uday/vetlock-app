# vetlock-app — GitHub App for the vetlock supply-chain scanner

`vetlock-app` is the GitHub App wrapper around [vetlock](https://github.com/OJ-Uday/vetlock),
a static analyzer that answers "what does this dependency update *do* now
that it didn't before?" Install the App once on a GitHub org and every repo
gets automatic PR checks — no per-repo Action YAML to write or maintain, no
CI minutes billed to our infrastructure, and no code of ours ever touches
the packages being analyzed. The scan itself runs on the user's own GitHub
Actions runner, in the user's own account, using the same open-source
detection engine that powers `npx @oj-uday/vetlock` locally. This repo is the thin
routing layer that makes that one-click experience possible — it is
deliberately *not* where the detection logic lives (see "Why this shape"
below, and [vetlock's ADR 0006](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0006-open-core-boundary.md)).

If you're looking for the CLI, the detectors, the lockfile parsers, or the
test corpus, that's all in the core repo: **https://github.com/OJ-Uday/vetlock**.

## Architecture

```
                              ┌─────────────────────────┐
   github.com/apps/vetlock   │                          │
   (install / webhooks)  ───▶│   GitHub  (repo events)  │
                              │                          │
                              └────────────┬─────────────┘
                                           │ pull_request webhook
                                           │ (HMAC-signed)
                                           ▼
                              ┌─────────────────────────┐
                              │   CF Worker              │
                              │   (webhook receiver)     │
                              │   worker/                │
                              │                          │
                              │  1. verify HMAC          │
                              │  2. dedupe delivery id   │
                              │  3. create check-run     │
                              │     (status: queued)     │
                              └────────────┬─────────────┘
                                           │ repository_dispatch
                                           │ (installation token, scoped)
                                           ▼
                              ┌─────────────────────────┐
                              │  User's own GHA runner   │
                              │  (their org, their quota)│
                              │                          │
                              │  - checkout base SHA     │
                              │  - checkout head SHA      │
                              │  - npx @oj-uday/vetlock   │
                              │    diff                   │
                              │    lockfile.base.json    │
                              │    lockfile.head.json    │
                              └────────────┬─────────────┘
                                           │ POST /result
                                           │ (RESULT_INGEST_SECRET)
                                           ▼
                              ┌─────────────────────────┐
                              │   CF Worker              │
                              │                          │
                              │  4. verify secret        │
                              │  5. PATCH check-run      │
                              │     (completed + verdict)│
                              │  6. PR comment (findings)│
                              └─────────────────────────┘
```

The Worker is a **router**, not a scanner. It never sees lockfile content
beyond what the user's own workflow chooses to send back in the result
payload (findings JSON, not source). The actual `vetlock diff` invocation
happens on infrastructure we don't own, pay for, or have access to.

## Why this shape

- **$0/mo at launch.** The CF Worker lives comfortably inside Cloudflare's
  free tier (100k requests/day is far more than any realistic webhook
  volume at this stage). The scan itself runs on the *user's* GitHub
  Actions quota — unlimited minutes on their public repos, a generous
  included tier on private repos. We pay for routing, they pay (or don't)
  for compute.
- **No per-tenant compute in our infrastructure.** Scale here means
  "installs," not "scans." Whether one org or ten thousand orgs run vetlock
  on every PR, the Worker's job is identical and cheap: verify a signature,
  create a check-run, forward a dispatch, ingest a result. We never queue,
  schedule, or execute a scan ourselves.
- **Ephemeral tenant isolation, for free.** Every GitHub Actions job runs on
  a fresh Ubuntu VM that GitHub tears down after the job finishes. That
  satisfies [vetlock ADR 0008](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0008-ephemeral-analysis.md)'s
  ephemeral, isolated-analysis invariant without us writing a single line of
  sandboxing code — GitHub's runner fleet is the sandbox.
- **NEVER-EXECUTE holds, unchanged.** [vetlock ADR 0005](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0005-never-execute.md)
  says the analyzer never runs code from an analyzed package — it reads
  lockfiles and tarball contents as text/AST, never as executable input.
  That invariant lives in vetlock's core and is untouched by this repo;
  `npx @oj-uday/vetlock diff` on the user's runner is the exact same code path as
  the CLI, run against the exact same restriction.

## Install

1. Install the App: **https://github.com/apps/vetlock**
2. Add the one required workflow step to your repo (or org-wide via a
   reusable workflow) — see [`workflows/README.md`](workflows/README.md)
   for the exact YAML and the two required secrets.

That's it. Once both are in place, every PR that touches a lockfile gets a
vetlock check.

## Directory layout

| Path | What lives here |
|---|---|
| `worker/` | The Cloudflare Worker: webhook receiver, HMAC verification, check-run lifecycle, result ingest endpoint. |
| `app/` | The GitHub App manifest and any App-level metadata (permissions, event subscriptions, setup URL). |
| `workflows/` | The reusable workflow / composite action users add to their own repos to run `npx @oj-uday/vetlock diff` and report back. |
| `docs/` | Architecture, security, and threat-model documentation for this repo specifically (see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/SECURITY.md`](docs/SECURITY.md)). |

## Deploy the CF Worker

### Currently deployed

- Live at: https://vetlock-app.oj-uday.workers.dev
- Verified 2026-07-15 (end-of-session)
- See [DEPLOYED.md](DEPLOYED.md) for the full snapshot + verification commands

```bash
cd worker
wrangler deploy
```

This assumes the required secrets (`GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`,
`GITHUB_APP_WEBHOOK_SECRET`, `RESULT_INGEST_SECRET`) are already set via
`wrangler secret put <NAME>` — see the comments at the top of
`worker/wrangler.toml` for the full list and how each one is used.

## Hosted scan API

A "shape B" alternative to installing the App: `POST` a lockfile pair
directly and poll for the result. No install, no webhook, no check-run —
just a scan_id and a verdict.

```bash
curl -X POST https://vetlock-app.oj-uday.workers.dev/scan \
  -H 'content-type: application/json' \
  -d '{"lockfile_before": "...", "lockfile_after": "...", "ecosystem": "npm"}'
# → 202 { "scanId": "...", "statusUrl": "/scan/..." }

curl https://vetlock-app.oj-uday.workers.dev/scan/<scanId>
# → 202 { "stage": "queued", "elapsed_ms": 1234 }  (while running)
# → 200 { "verdict": "CLEAN", "findings": [...], "elapsed_ms": 5678 }  (when done)
```

Same $0/mo architecture as the App flow above — the scan itself still runs
on a GitHub Actions runner (this time on `vetlock-web-scans`, a repo we
control), not on infrastructure we pay for by the minute.

## Cost curve

Same $0/mo-at-launch story as vetlock's hosted API — see
[`../vetlock/packages/api/docs/DEPLOY.md`](https://github.com/OJ-Uday/vetlock/blob/main/packages/api/docs/DEPLOY.md#cost-curve)
for the underlying numbers. The difference here is that this repo's cost
curve is *flatter*: because scans run on the user's own GHA runner instead
of our compute, the Worker's cost is a function of webhook + dispatch
volume, not scan volume or scan duration. A user running vetlock on every
PR across a thousand-repo org costs us the same few cents/month as a user
running it on one repo — the compute-hungry part of the job never touches
our infrastructure.

The Fly.io-hosted API (`vetlock/packages/api`) exists as an **enterprise
fallback only** — for buyers whose GHA quota is exhausted, who want scans to
run on infrastructure we operate under a support contract, or who need
scans to happen without depending on the customer's own runner fleet being
available. It is not part of the default install path described in this
README.

## License

Apache-2.0 — same license as vetlock core. See [`LICENSE`](LICENSE).
