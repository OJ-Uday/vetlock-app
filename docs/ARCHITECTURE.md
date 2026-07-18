# Architecture — vetlock-app

This document walks through the six sequences that make up this repo's
runtime behavior — install, PR opened, workflow run, result ingest, app
update/uninstall, and secret rotation — plus the failure modes each
sequence can hit and how they recover. For the "why this shape" argument
(cost, isolation, NEVER-EXECUTE), see the top-level [`README.md`](../README.md).
For the security invariants referenced throughout, see
[`SECURITY.md`](SECURITY.md).

## 1. App install

1. A user visits **https://github.com/apps/vetlock** and clicks Install,
   choosing an org (or personal account) and either "all repositories" or a
   specific subset.
2. GitHub redirects to the App's configured `setup_url` after the user
   consents to the requested permissions (`contents:read`,
   `pull_requests:write`, `checks:write`, `metadata:read` — see
   [vetlock ADR 0007](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0007-github-app.md)
   for why this exact set and nothing more).
3. GitHub also fires an `installation` (`created`) webhook to the Worker.
   The Worker's handling of this event is intentionally minimal: it does
   **not** need to persist anything, because installation state (which
   repos, which permissions) is always re-derivable from GitHub's API at
   the moment it's needed — there is no local "installations" table to
   keep in sync or let drift.
4. The `setup_url` page (a static page, not part of this repo's runtime
   surface) links to [`workflows/README.md`](../workflows/README.md) so the
   user's very next action is copying the workflow snippet into their repo.

At the end of this sequence, the App is installed but produces no visible
behavior yet — nothing happens until a PR touches a lockfile.

## 2. PR opened

1. A contributor opens (or updates) a PR that touches
   `package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`. GitHub fires a
   `pull_request` webhook (`opened`, `synchronize`, or `reopened`) to the
   Worker's webhook endpoint.
2. **HMAC verify.** The Worker computes HMAC-SHA256 over the raw request
   body using `GITHUB_APP_WEBHOOK_SECRET` and compares it (constant-time)
   against the `X-Hub-Signature-256` header. Any mismatch → `401`,
   request discarded, nothing downstream runs.
3. **Replay check.** The Worker looks up `X-GitHub-Delivery` in its
   5-minute in-memory cache. If seen before, respond `200` immediately
   (idempotent — GitHub sees success, no duplicate work happens) and stop.
4. **Dispatch.** The Worker mints (or reuses a cached, ≤55-minute-old)
   installation access token, then calls
   `POST /repos/{owner}/{repo}/dispatches` (`repository_dispatch`) with a
   payload carrying the PR's base SHA, head SHA, PR number, and an opaque
   scan token the workflow will echo back on `/result`.
5. **Check-run create.** In parallel, the Worker calls
   `POST /repos/{owner}/{repo}/check-runs` with `status: "queued"`,
   `name: "vetlock"`, and the head SHA. This is what shows up as a pending
   check in the PR's UI immediately — before the scan has even started.
6. The Worker responds `202 Accepted` to GitHub's original webhook
   delivery. GitHub considers the webhook handled at this point; everything
   from here on is asynchronous from GitHub's perspective.

## 3. Workflow run

1. The `repository_dispatch` event triggers the workflow the user added
   from `workflows/` (see [`workflows/README.md`](../workflows/README.md)).
   This runs on the user's own GitHub Actions runner — `ubuntu-latest` by
   default — which GitHub provisions as a fresh, isolated VM for this job
   and destroys when the job ends.
2. The workflow checks out the repo twice: once at the PR's **base** SHA,
   once at the **head** SHA (the two commits vetlock diffs between).
3. It runs `npx @oj-uday/vetlock diff <base-lockfile> <head-lockfile> --json` —
   the exact same OSS code path a local `npx @oj-uday/vetlock` invocation
   uses. No code
   in this repo re-implements or forks any detection logic
   ([ADR 0006](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0006-open-core-boundary.md)).
   NEVER-EXECUTE holds here exactly as it does locally: vetlock parses and
   AST-walks the lockfile and any fetched package tarballs as text/AST,
   never as executable code.
4. The workflow `POST`s the JSON result (verdict + findings) to the
   Worker's `/result` endpoint, authenticated with `RESULT_INGEST_SECRET`
   and carrying the scan token issued at dispatch time.

## 4. Result ingest

1. `POST /result` arrives at the Worker.
2. **Secret verify.** The Worker checks `RESULT_INGEST_SECRET` against the
   request's auth header. Mismatch → `401`, no further action — the check
   run stays exactly where it was (see failure modes below).
3. **Scan token match.** The Worker confirms the scan token in the payload
   matches one it issued at dispatch time (and hasn't already been
   consumed — each token is single-use, closing off a duplicate-POST
   replay of a valid result).
4. **Check-run update.** The Worker calls
   `PATCH /repos/{owner}/{repo}/check-runs/{id}` with `status: "completed"`
   and a `conclusion` derived from vetlock's verdict (`CLEAN` → `success`,
   `WARN` → `neutral`, `BLOCK` → `failure`), plus a summary built from the
   findings JSON.
5. **PR comment (optional).** If the verdict carries findings worth
   surfacing inline (i.e. not a clean scan), the Worker posts or updates a
   single sticky PR comment — `PATCH`ing the existing comment on
   subsequent pushes rather than adding a new one each time, keeping the
   PR timeline from being spammed by successive Worker rounds.

At this point the loop is closed: the PR shows a completed check and,
where relevant, a comment — with zero durable state remaining anywhere in
this repo's infrastructure.

## 5. App update / uninstall

Nothing in this repo needs to do anything special here — that's a
deliberate design outcome, not an oversight. Because the Worker holds no
durable per-installation state (no database row keyed on `installation_id`
that would need cleanup), the normal GitHub flows apply with no
custom handling required:

- **Permission update** (e.g. GitHub prompts the user to accept an updated
  permission set after an App manifest change): handled entirely by GitHub's
  UI; the Worker's next webhook after acceptance just works, because it was
  never relying on caching which permissions were granted.
- **Uninstall**: GitHub fires an `installation` (`deleted`) webhook. The
  Worker doesn't need to react to it for correctness — there's no local
  state to tear down — though it's good practice to evict that
  installation's cached token immediately rather than waiting for its
  natural TTL to expire, which the Worker does on this event as a courtesy
  (not a security requirement, since the token would simply 404 on next
  use against an uninstalled app anyway).
- **Repo added/removed from an existing install**
  (`installation_repositories`): same story — no state to reconcile.

## 6. Secret rotation

Covered in full in [`SECURITY.md`](SECURITY.md#secret-rotation); summarized
here for the sequence view:

1. Rotate `GITHUB_APP_WEBHOOK_SECRET` in the App's GitHub settings and in
   the Worker's `wrangler secret put` in the same sitting — there's no safe
   overlap window, so treat this as one atomic operator action even though
   it's technically two commands.
2. Rotate `GITHUB_APP_PRIVATE_KEY` by generating a new key in GitHub
   settings (old key stays valid briefly), updating the Worker secret,
   confirming a token mint succeeds, then revoking the old key.
3. Rotate `RESULT_INGEST_SECRET` by updating the Worker secret and cutting
   a new `workflows/` template version — accepting that any scan currently
   in flight will fail its result POST (intended: see SECURITY.md).

## Failure modes

| Failure | Symptom | Recovery |
|---|---|---|
| **GitHub API rate limit hit** (on check-run create/update, or on minting an installation token) | Worker's call to the GitHub API returns `403`/`429` | Worker returns `503` to whatever triggered the call. For webhook-triggered paths, GitHub's own webhook retry policy (exponential backoff, several attempts over ~24h for persistent failures) re-delivers and the Worker's replay guard correctly treats it as a fresh attempt (the delivery id is the *same* on GitHub's retries, so if the Worker's first attempt never got far enough to cache the id, the retry is processed normally). For the `/result` → check-run-update path, there is currently no Worker-side retry — a rate-limited PATCH is dropped, meaning **v2 work item**: add a retry-with-backoff for the check-run-update call specifically, since that path has no GitHub-side retry safety net the way inbound webhooks do. |
| **Workflow run exceeds a reasonable timeout** (default assumed ceiling: 5 minutes for a lockfile diff) | Nothing POSTs to `/result`; the check-run sits at `status: "in_progress"` indefinitely — GitHub does not time out check-runs on its own. | **Not yet handled — noted as a v2 issue.** The fix is a scheduled sweep (e.g. a Cloudflare Cron Trigger every N minutes) that lists check-runs created more than some threshold ago and still `in_progress`, and marks them `completed`/`conclusion: timed_out` with a comment pointing at the Actions run. Until that sweep exists, a stuck check is a manual fix (re-run the PR's checks, or the user's own workflow's job-level `timeout-minutes` failing loudly enough that they notice and re-push). |
| **User uninstalls the App mid-scan** (dispatch already sent, workflow still running or about to `POST /result`) | The Worker's later `PATCH` to the check-run (or even the initial check-run `POST`, if uninstall raced ahead of dispatch) returns `404` — the installation token no longer has access. | Worker logs the `404` (installation id, repo, scan token — no PII per SECURITY.md's logging invariant) and moves on. There is nothing to retry: the check-run's home no longer exists from this App's perspective. The user's own workflow run still completes on their runner (GitHub Actions doesn't get torn down by an App uninstall), it just has nowhere on the GitHub side left to report its result. This is treated as an acceptable, self-resolving edge case rather than something requiring compensating code. |

## Related architecture

The [`vetlock-web-scans`](https://github.com/OJ-Uday/vetlock-web-scans) repo
implements the same shape — webhook/dispatch → ephemeral GHA runner →
`npx @oj-uday/vetlock diff` → result written back — for a different front door: the
public lockfile-paste demo at oj-uday.github.io, instead of a GitHub App
listening for PR events. Comparing the two is a useful sanity check that
the "ephemeral compute we don't own, cheap router we do" shape generalizes:

| | `vetlock-app` (this repo) | `vetlock-web-scans` |
|---|---|---|
| Front door | GitHub App webhook (`pull_request`) | Public web form → CF Worker |
| Trigger | `repository_dispatch` to the *installed repo's* own Actions | `workflow_dispatch` on the *demo repo's own* Actions |
| Runner owned by | The end user (their org's GHA quota) | The vetlock project itself (public-repo GHA is free/unlimited) |
| Result delivery | `POST /result` to the Worker, which PATCHes a check-run | Workflow commits `results/<scan_id>.json` directly to the repo; Worker polls the raw file URL |
| Result durability | None — GitHub's check-run/comment is the only record | Ephemeral — a daily cleanup workflow purges files older than 24h |

## Cost curve

Repeated from the [README](../README.md#cost-curve) for convenience: this
repo's cost is a function of **webhook and dispatch volume**, not scan
volume or scan duration, because the compute-heavy `npx @oj-uday/vetlock diff` step
never runs on infrastructure we operate.

| Load | Where the cost lands | Approx. cost to us/mo |
|---|---|---|
| 0 installs (idle) | — | **$0** |
| 100 installs, occasional PRs | CF Worker free tier (100k req/day) | **$0** |
| 10k installs, active org-wide usage | Still well inside CF Worker free tier for routing; scan compute is 100% on user GHA runners | **$0–low single digits** |
| Enterprise buyer whose GHA quota is exhausted or who wants scans off their own runner fleet | Routed instead to the Fly.io-hosted API (`vetlock/packages/api`) under a support contract — see [`vetlock/packages/api/docs/DEPLOY.md`](https://github.com/OJ-Uday/vetlock/blob/main/packages/api/docs/DEPLOY.md#cost-curve) | Priced per that doc's cost curve, billed to the enterprise plan, not absorbed here |

The enterprise fallback exists precisely because "run it on your own GHA
runner" stops being viable at some scale or compliance posture — but it's
an explicit, separate opt-in, not the default path this repo implements.
