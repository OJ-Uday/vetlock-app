# Security policy — vetlock-app

This document covers the security posture of **this repo**: the GitHub App,
the Cloudflare Worker that receives its webhooks, and the workflow template
users add to their own repos. For the security posture of the scanning
engine itself (safe extraction, parser resilience, the NEVER-EXECUTE
invariant), see [vetlock's SECURITY.md](https://github.com/OJ-Uday/vetlock/blob/main/SECURITY.md)
— that document covers the code that actually reads and analyzes package
contents. This document covers the routing layer around it.

## Threat model

### a. What the App has access to

The GitHub App requests the minimum permission set required to do its job,
and the Worker's code only ever exercises that set:

- **Read** lockfile blobs (`package-lock.json`, `yarn.lock`,
  `pnpm-lock.yaml`) at the PR's base SHA and head SHA, via the Contents API.
  Nothing else in the repo tree is fetched.
- **Write** PR comments (a single sticky comment per PR, updated on each
  push — never a new comment per run).
- **Write** check-run status (create at `queued`, update through
  `in_progress`, complete at `completed` with a conclusion).

This access is scoped **per installation** — only repos where an org or user
has explicitly installed the App. There is no cross-installation visibility;
the Worker's code never queries "all installations" or "all repos" as a
side channel.

### b. What the App does NOT have access to

- **Secrets.** The App has no `secrets` permission. It cannot read, list, or
  set repository/org/environment secrets. It never sees the values of any
  secret the user's workflow uses to run `npx @oj-uday/vetlock diff`.
- **Private keys.** The App's own private key (used to mint installation
  tokens) lives only in the Worker's encrypted secret store
  (`GITHUB_APP_PRIVATE_KEY`, set via `wrangler secret put`). It is never
  logged, never returned in any response, and never forwarded to a
  third-party endpoint.
- **Non-lockfile files.** The App does not request `contents:read` at a
  scope broader than "fetch this one file." Practically, the underlying
  Contents API grant *could* technically be used to read any file in the
  repo — that's how GitHub scopes the `contents` permission — but the
  Worker's code (`worker/src/*` — see `worker.js`'s webhook handler) only
  ever calls the Contents API with the three known lockfile paths. This is
  a **code-level commitment, not a GitHub-enforced one**, and it's exactly
  why the code is small, reviewable, and open — anyone can grep `worker.js`
  for every outbound GitHub API call and confirm the claim. There is no
  hidden second permission being used silently.
- **Actions logs.** The App does not have the `actions` permission. It
  cannot read workflow run logs, cannot see step output, cannot inspect
  what happened inside the user's runner beyond what the runner's workflow
  explicitly `POST`s back to `/result`.
- **Environments.** No `environments` permission — no visibility into
  environment-scoped secrets, protection rules, or deployment history.
- **Workflows-as-files.** The App does not read `.github/workflows/*.yml`
  from the repo. It has no opinion on, and no visibility into, any workflow
  the user has beyond the one dispatch it triggers and the one result it
  receives back. It cannot modify a workflow file, and it never opens a PR
  that would.

## Invariants

- **NEVER-EXECUTE holds ([vetlock ADR 0005](https://github.com/OJ-Uday/vetlock/blob/main/docs/adr/0005-never-execute.md)).**
  No scan artifact — tarball, extracted file, lockfile content — is ever run
  in this repo's control plane (the Worker). All scanning happens inside
  `npx @oj-uday/vetlock diff`, executing on the user's own GitHub Actions runner,
  which GitHub provisions as an isolated, ephemeral Ubuntu VM per job and
  tears down when the job ends. The Worker itself never parses a lockfile,
  never fetches a tarball, and never runs a subprocess against untrusted
  input.
- **HMAC verification before any action.** Every inbound webhook is verified
  against `GITHUB_APP_WEBHOOK_SECRET` using HMAC-SHA256
  (`X-Hub-Signature-256`) before a single line of handler logic runs. The
  comparison is constant-time (no early-exit byte comparison, which would
  leak timing information about how many leading bytes matched).
- **HMAC is computed over the raw body, before `JSON.parse`.** Verification
  happens against the exact bytes GitHub sent, prior to any parsing or
  normalization. This matters: if the signature were checked against a
  re-serialized object, an attacker could craft a payload that parses
  identically but has a different byte representation, potentially
  defeating the signature check. Raw-body-first closes that door entirely.
- **Replay guard.** Each webhook carries a unique `X-GitHub-Delivery` id.
  The Worker caches seen delivery ids for 5 minutes; a retry (GitHub retries
  on non-2xx, and operators sometimes manually redeliver from the App's
  Advanced settings) within that window is recognized and dropped rather
  than re-processed. This prevents duplicate check-runs and duplicate
  dispatches from a single logical event.
- **JWT lifetime is short and fixed.** The JWT used to authenticate as the
  App (to mint installation tokens) is minted with `iat = now - 60` (a
  60-second clock-skew buffer, GitHub's documented recommendation) and
  `exp = now + 540` (9 minutes) — comfortably under GitHub's 10-minute cap.
  This window is never extended. A leaked JWT is useless within minutes of
  capture.
- **Installation tokens are capped, not trusted at face value.** GitHub
  returns an `expires_at` for each installation access token (nominally up
  to 1 hour). The Worker caches tokens for at most 55 minutes regardless of
  what GitHub returns, and re-mints proactively rather than waiting for a
  401. This is a deliberate margin against clock drift and against ever
  serving a token GitHub itself considers already expired.
- **Result ingest requires its own secret.** `POST /result` (the endpoint
  the user's GHA runner calls to report findings) is authenticated with
  `RESULT_INGEST_SECRET` — a value distinct from the webhook secret, known
  only to the Worker and to the workflow template it hands out. This is a
  deliberate secret, separate from the webhook secret, because the two
  endpoints have different trust boundaries: the webhook secret proves
  "this request came from GitHub"; the ingest secret proves "this request
  came from a dispatch we ourselves issued." Rotating one never silently
  weakens the other.
- **Per-scan binding: `scan_token`.** `RESULT_INGEST_SECRET` on its own
  authenticates the *endpoint*, not the specific scan. To prevent a
  caller who holds the ingest secret from PATCHing an arbitrary check-run
  on an arbitrary repo (which would be catastrophic if the ingest secret
  is shared across customers, and is a serious defense-in-depth gap even
  if it isn't), every `/result` POST is bound to a specific dispatch via
  a `scan_token`: a 256-bit random value the Worker mints at dispatch
  time, keyed in `caches.default` against the exact
  `{ owner, repo, pr_number, installation_id, check_run_id }` tuple for
  that dispatch. When the workflow POSTs `/result` it echoes the token
  back; the Worker looks the tuple up from cache and uses the *stored*
  values (never anything the caller supplies) to make its `PATCH
  /check-runs/…` and `POST /issues/…/comments` calls. Consequences:
    * A caller with only the ingest secret and no valid `scan_token`
      cannot reach any real check-run: `/result` fails closed with 404.
    * The token is single-use: consumed (evicted from cache) as soon as
      `/result` accepts it, so a replay of the same POST fails as
      404.
    * The token expires after 10 minutes — well past the workflow's
      5-minute timeout, so legitimate runs always have headroom, but
      stolen tokens from a much older run always fail as cache-miss.
    * A caller who supplies a valid `scan_token` for repo A cannot use
      it to PATCH a check-run on repo B: the tuple stored against the
      token specifies repo A, and the Worker ignores anything the caller
      supplies for owner/repo/etc.
- **Rotating `RESULT_INGEST_SECRET` has an intended blast radius.** Any scan
  currently in flight (dispatched but not yet reported) will fail its
  `/result` POST after a rotation, because the workflow run captured the
  *old* secret value at dispatch time. This is accepted, not a bug: a
  rotation is a deliberate "invalidate everything in flight" action, and
  the failure mode is safe — the check-run simply stays `in_progress` (see
  `docs/ARCHITECTURE.md`'s failure-modes section) rather than accepting a
  forged result.
- **No PII in logs.** The Worker's structured logs never include: PR
  title/description/body, PR author's username or email, repo owner's
  organization name beyond what's needed for the installation-token cache
  key, lockfile file contents, finding evidence snippets, commit messages,
  or any header value from the inbound request other than the delivery id
  and event type. Logs are shaped like
  `{ ts, level, msg, installation_id, delivery_id, event }` — enough to
  debug routing, never enough to reconstruct what a scan found.
- **No persisted source.** Neither the Worker nor the App stores lockfile
  content or finding detail anywhere. There is no database, no KV
  namespace, no R2 bucket holding scan data in this architecture — the
  only two caches are the in-memory delivery-id replay guard (5-minute TTL)
  and the in-memory installation-token cache (≤55-minute TTL), both
  ephemeral and both empty of anything the user submitted. GitHub itself —
  the check-run and the PR comment — is the canonical, durable record of
  every scan's outcome. If a customer deletes the check-run or the comment,
  there is no second copy anywhere in this system.

### Hosted scan endpoints (POST /scan, GET /scan/:id, POST /result-scan)

- `POST /scan` is the public "shape B" entry point — no GitHub App install
  required — rate-limited to 5 requests / 60s / IP (`cf-connecting-ip`, own
  bucket, separate from the webhook rate limiter's installation_id keying).
- Lockfiles are capped at 500 KB each / 1 MB total body, then gzip+base64'd
  before going into the `repository_dispatch` `client_payload` sent to
  `vetlock-web-scans` (GitHub's 65 KB cap; the Worker enforces a 60 KB
  margin and returns 413 if compression doesn't clear it).
- `POST /result-scan` is authenticated with `HOSTED_SCAN_INGEST_SECRET`
  (distinct from `RESULT_INGEST_SECRET`) and requires a pre-existing
  `scan_id` cache entry minted by `/scan` — fails closed with 404 on any
  scan_id we never dispatched.
- `GET /scan/:id` only accepts ids matching `[a-f0-9-]{16,}`; anything else
  is a 400 before any cache lookup.

## Secret rotation

| Secret | Where it's used | Rotation procedure |
|---|---|---|
| `GITHUB_APP_WEBHOOK_SECRET` | Verifies inbound GitHub webhooks | 1. Generate a new random value. 2. Set it in the GitHub App's settings (Settings → General → Webhook secret) — GitHub supports this as a direct update, no downtime window. 3. `wrangler secret put GITHUB_APP_WEBHOOK_SECRET` with the same value. 4. Confirm a test webhook (e.g. re-deliver a recent delivery from the App's Advanced tab) verifies successfully. Old value stops working the moment both sides are updated — there's no overlap window, so do step 2 and step 3 back-to-back. |
| `GITHUB_APP_PRIVATE_KEY` | Signs JWTs to mint installation tokens | 1. Generate a new private key from the App's settings (Settings → General → Private keys → Generate a private key). GitHub allows multiple active keys briefly, so this is safe to do without downtime. 2. `wrangler secret put GITHUB_APP_PRIVATE_KEY` with the new PEM (escape newlines as `\n` if setting via CLI arg; prefer piping from a file). 3. Confirm the Worker can mint a token (any inbound webhook exercises this path). 4. Revoke the old key from the App's settings once confirmed. |
| `RESULT_INGEST_SECRET` | Authenticates `POST /result` from user workflows | 1. Generate a new random value. 2. `wrangler secret put RESULT_INGEST_SECRET`. 3. Update the value baked into `workflows/` (the template users copy into their own repos) and cut a new template version. **Any scan dispatched before this rotation and still in flight will fail its result POST** — this is the intended blast radius (see Invariants above). Existing users must re-sync their workflow file to pick up the new secret; document this clearly in the release notes for any rotation. |

Rotate on any suspected leak (secret pasted somewhere public, a departing
collaborator had access, a Cloudflare account compromise) — err on the side
of rotating early; the cost of rotation is a few in-flight scans failing
loudly, which is a strictly better outcome than a forged signature or a
forged result being accepted.

## How to report a vulnerability

Email **security@vetlock.dev**.

> Note (for Uday): this address needs to actually be set up — it isn't live
> yet as of this writing. Until it is, route reports through the same
> channel as vetlock core: https://github.com/OJ-Uday/vetlock/security/advisories/new,
> and note in the report that it concerns `vetlock-app` specifically.

Please do not open a public issue for anything security-sensitive — that
includes anything touching webhook verification, token handling, or the
permission boundary described above. We'll acknowledge receipt within 3
business days.

## Disclosure policy

We follow **90-day coordinated disclosure**: once a report is confirmed, we
aim to ship a fix (or a documented mitigation) within 90 days, after which
the reporter is free to publish regardless of fix status, and we'll
coordinate a mutual disclosure date if a fix lands sooner. There is
currently **no bug bounty program** — reports are welcomed and credited
(with the reporter's permission) in release notes, but not compensated.
