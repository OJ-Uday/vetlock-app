# vetlock App — permission scopes rationale

This document exists because the GitHub App Marketplace review reads the
permission list on the listing page as a first-line evaluation criterion, and
because security-team buyers do the same thing before they let anyone install
us on their org. It walks through every permission we request — why we need
it, exactly which API calls it unlocks, and what we deliberately do NOT do
with it — then lists every adjacent permission we did NOT request and why.

The App requests exactly **four** permissions. No more, no less. Any PR that
adds a fifth permission to `app/manifest.json` needs to update this file in
the same diff, or it should be rejected in review.

---

## 1. `contents: read`

**Why it's needed.** vetlock's entire product is a diff between two
lockfiles — the one at the PR's base SHA and the one at the PR's head SHA.
We cannot compute that diff without reading those two file blobs.

**What we read.** Exactly one of `package-lock.json`, `pnpm-lock.yaml`, or
`yarn.lock` (whichever the repo uses), fetched twice:

- `GET /repos/{owner}/{repo}/contents/{lockfile_path}?ref={base_sha}`
- `GET /repos/{owner}/{repo}/contents/{lockfile_path}?ref={head_sha}`

(Equivalently via the Git Data API — `GET /repos/{owner}/{repo}/git/blobs/{sha}`
— when the lockfile is large enough that the Contents API's base64 wrapping
gets unwieldy. Either way, the byte range fetched is scoped to the lockfile
path we already know from the webhook diff, not a repo tree walk.)

**What we write.** Nothing. This permission is read-only by declaration in
the manifest (`"contents": "read"`), and there is no code path that attempts
a write — `contents: write` isn't in the token, so any accidental attempt
(e.g. a bug that tries to push a fix commit) fails closed with a 403 rather
than silently succeeding.

**What we don't do with it.**
- We never fetch source files — no `.js`, `.py`, `.ts`, no `Dockerfile`, no
  CI config, nothing outside the one lockfile path per ecosystem.
- We never walk the repo tree (`GET /repos/{owner}/{repo}/git/trees/{sha}`)
  looking for "anything interesting." The lockfile path is known in advance
  (from the PR's changed-files list in the webhook payload), so there's no
  reason to enumerate the tree.
- We never clone the repo or run `git`. We never run `npm install`,
  `pnpm install`, or any package manager against the fetched content — this
  is the NEVER-EXECUTE invariant from the OSS engine (vetlock ADR 0005) and
  it holds server-side too (vetlock ADR 0008, invariant 4). The lockfile
  bytes are parsed as text/YAML/JSON, never executed.
- We never persist the raw lockfile bytes past the scan. Findings + a content
  hash (for dedup) are what land in durable storage — see ADR 0008 §2.

---

## 2. `pull_requests: write`

**Why it's needed.** The whole point of the App is to tell a human reviewer
"here's what changed behaviorally" on the PR they're already looking at.
That requires posting a comment, and it requires it to be a *sticky* comment
(update in place across pushes) rather than a new comment on every push —
which requires write access to list and patch existing comments, not just
create new ones.

**What we read / write.**
- `GET /repos/{owner}/{repo}/issues/{pr_number}/comments` — to find our own
  prior comment (matched by a hidden `<!-- vetlock-sticky-comment -->`
  marker) so we update it instead of spamming a new one per push.
- `POST /repos/{owner}/{repo}/issues/{pr_number}/comments` — first comment
  on a PR.
- `PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}` — subsequent
  updates to that same comment.
- `GET /repos/{owner}/{repo}/pulls/{pr_number}` — to resolve base/head SHAs
  and the PR number itself when the webhook payload needs corroboration.

**What we don't do with it.**
- We never merge, close, or reopen a PR (`PATCH .../pulls/{pr_number}` with
  a `state` change) — that's a `pull_requests: write`-gated action we simply
  never call.
- We never request reviewers, add/remove labels, or touch PR metadata
  beyond posting our own comment.
- We never read or store the PR title, description, or other participants'
  comments. The only PR-scoped data we persist is the PR number, base/head
  SHA, and our own verdict — never third-party comment text (ADR 0007,
  "What the App does NOT do").
- We never open a PR ourselves (e.g. an "auto-fix" PR). That's a
  deliberately deferred feature (ADR 0007 Consequences) that would need a
  separate, explicitly-scoped opt-in App if it ever ships.

---

## 3. `checks: write`

**Why it's needed.** A sticky comment is easy to miss; the PR merge-gate
signal reviewers and branch-protection rules actually look at is the Checks
API. We need to post (and update) a Check Run so `BLOCK` can be wired into
required-status-checks the same way any other CI gate is.

**What we read / write.**
- `POST /repos/{owner}/{repo}/check-runs` — create the Check when the scan
  starts (`status: in_progress`).
- `PATCH /repos/{owner}/{repo}/check-runs/{check_run_id}` — complete the
  Check with a conclusion (`success` / `neutral` / `failure`, mapped from
  vetlock's `CLEAN` / `INFO`+`WARN` / `BLOCK` verdicts) and the findings
  summary as the Check's output text.
- `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` — only to detect and
  reuse an existing in-flight Check Run for the same head SHA if the webhook
  redelivers (avoids duplicate Check Runs on retry).

**What we don't do with it.**
- We never touch Check Suites for other Apps' Checks — this permission is
  scoped to Check Runs *we* create; we don't read or rewrite CI results
  posted by other tools (e.g. we don't flip a failing test suite to green).
- We never use Checks to gate anything other than the vetlock verdict itself
  — no "also fail the build if the README is stale" scope creep.
- We never attach annotations that reference file contents outside the
  lockfile diff (e.g. no inline annotations on arbitrary source lines).

---

## 4. `metadata: read`

**Why it's needed.** This is the one GitHub does not let any App omit — it's
implicitly required for the App to resolve basic repo identity (name, default
branch, whether the repo is private) needed to route a webhook to the right
installation and record which repo a scan belongs to.

**What we read.**
- `GET /repos/{owner}/{repo}` — repo id, name, default branch, visibility.
- `GET /app/installations/{installation_id}` and
  `GET /installation/repositories` — to resolve which repos an installation
  covers (used only for the setup/dashboard flow, not per-scan).

**What we write.** Nothing — `metadata` has no write mode; it is read-only
by definition in GitHub's permission model.

**What we don't do with it.**
- We don't use `metadata: read` as a backdoor to read repo content — it
  exposes repo *identity* fields only (name, owner, default branch,
  visibility, topics), never file contents. File contents come exclusively
  from the `contents: read` grant above, fetched for the one lockfile path.
- We don't enumerate a user's full installation/repo list beyond what's
  needed to render "which repos is vetlock active on" in our own dashboard.

---

## Denied permissions

Every permission below was considered and explicitly NOT requested. Listed
so a reviewer doesn't have to wonder whether we forgot them.

| Permission | Why we don't need it |
|---|---|
| `contents: write` | We never push commits, never open PRs, never touch branches. The App only reads two lockfile blobs and writes a comment + a Check. Granting write here would let us — or an attacker who compromises our infra — modify customer source. There is no feature on our roadmap that needs it; see ADR 0007 "What the App does NOT do." |
| `actions` (read or write) | We don't dispatch, cancel, or read the customer's own Actions runs from the App's installation token. (Note: the *separate* per-repo `vetlock.yml` workflow template in this repo is triggered by `repository_dispatch`, which the customer's own workflow permissions handle — that's the repo owner's `GITHUB_TOKEN`/workflow config, not an App-installation-token capability, and it is opt-in per repo, not part of the App's requested scopes.) |
| `secrets` | We never read, write, or list Actions secrets, Dependabot secrets, or Codespaces secrets. The `VETLOCK_INGEST_SECRET` used by the companion workflow template is set manually by the repo owner in their own repo settings — the App never touches it. |
| `workflows` | We never create, modify, or approve `.github/workflows/*` files. Users copy the provided template in themselves (see `workflows/README.md`); the App does not have `workflows: write` and cannot silently rewrite CI config on their behalf. |
| `environments` | No deployment-environment concept in the product. Not requested. |
| `deployments` | We don't create deployment statuses or interact with GitHub Deployments at all. |
| `packages` | We don't publish, read, or delete GitHub Packages registry artifacts. Irrelevant to lockfile diffing. |
| `administration` | We never change repo settings, branch protection rules, or collaborator access. If a customer wants vetlock's Check wired into required status checks, they do that themselves in their own branch-protection UI — we don't automate it for them. |
| `security_events` (code scanning alerts) | The OSS CLI can *emit* SARIF (`vetlock diff --sarif`) for users who want to self-upload to code scanning via their own `github/codeql-action/upload-sarif` step, but the hosted App itself never reads or writes code-scanning alerts — that upload is entirely the user's own workflow's `security-events: write`, not ours. |
| `issue_comment` events / `issues: write` | We only post on pull requests via the Issues-comments-on-PRs API surface already covered by `pull_requests: write`; we don't touch standalone Issues, and we don't subscribe to `issue_comment` webhook events (only `pull_request` is in `default_events`). |
| `push` event | Not subscribed. The App reacts to PR lifecycle, not every push to every branch — this also keeps webhook volume (and thus scan volume/cost) proportional to review activity, not raw commit activity. |
| `members` / `organization_administration` | We don't need to see or manage org membership, teams, or org-level settings beyond what `installation`/`installation_repositories` events already give us (which repos are covered) — no separate org permission requested. |

**The pattern:** every permission we hold maps to one concrete, auditable API
call sequence documented above. Every permission we don't hold is a
capability we structurally cannot exercise, even if our own code had a bug —
the token itself would reject the call with a 403. That's the enforceable
version of "we only read your lockfiles" (vetlock ADR 0007's headline
privacy claim), not just a policy promise.
