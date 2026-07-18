# Installing vetlock

Two steps.

## 1. Install the App

Install vetlock from the GitHub Marketplace listing:

**<https://github.com/apps/vetlock>**

*(Placeholder — Uday publishes the actual App listing at this URL later.
Until then this link 404s; don't ship it externally.)*

Pick "All repositories" or "Only select repositories" during install — either
is fine, vetlock only ever reads the lockfile from PRs in repos you grant it.

## 2. Add the workflow file

Copy [`vetlock.yml`](./vetlock.yml) from this directory into each repo you
want scanned, at:

```
.github/workflows/vetlock.yml
```

That's it — the App triggers this workflow via `repository_dispatch` when it
sees a `pull_request` that touches a lockfile; you don't call it directly.

> The App can optionally open a first-time-install PR that adds this file
> for you automatically, so you don't have to copy it by hand into every
> repo. If you get that PR, just review and merge it instead of doing this
> step manually.

### Required secret

The workflow posts its findings back to
`https://vetlock-app.oj-uday.workers.dev/result`,
authenticated with a shared secret + a per-scan single-use `scan_token`
the App issues at dispatch time. You must add the shared secret to your
repo (or org) secrets:

```
Settings → Secrets and variables → Actions → New repository secret
Name:  VETLOCK_INGEST_SECRET
```

Eventually the App will auto-populate this secret on install so this manual
step goes away. For now, ask in the usual channel to get set up — the
secret is a low-value credential on its own (it only authenticates the
`/result` endpoint; it does NOT let its holder forge results on other
repos, because the `/result` handler binds each POST to the specific
check-run + repo via the per-scan `scan_token` the App issued at dispatch
time, which the workflow above echoes back).

---

## Troubleshooting

**How do I check the workflow actually ran?**
Go to the repo's **Actions** tab → filter by workflow name `vetlock`. You
should see a run per PR that touched a lockfile, triggered by
`repository_dispatch`. If you don't see a run at all, the App never
dispatched — check that the App is installed on this specific repo (Step 1)
and that `.github/workflows/vetlock.yml` exists on the repo's default branch
(dispatch-triggered workflows only fire from the version on the default
branch, not from a PR branch).

**How do I see the vetlock result on my PR?**
Open the PR → **Checks** tab. Look for a check run named `vetlock`. Its
conclusion (`success` / `neutral` / `failure`) maps to vetlock's verdict
(`CLEAN` / `INFO`+`WARN` / `BLOCK`). There's also a sticky PR comment with
the top findings — same source, more detail.

**The check has been "in progress" for a while — what do I do?**
The workflow has a 5-minute timeout (`timeout-minutes: 5`), so it can't hang
forever, but a stuck run usually means one of:
- `VETLOCK_INGEST_SECRET` isn't set → the final POST step fails silently
  from the App's point of view (it never hears back). Check the workflow's
  own logs (Actions tab → the run → `Post result to vetlock` step) for a
  non-2xx response.
- Neither `package-lock.json`, `pnpm-lock.yaml`, nor `yarn.lock` was found
  on one side of the diff → `BASE_LOCKFILE`/`HEAD_LOCKFILE` never got set,
  and the `vetlock diff` step fails. Check the `Stage base lockfile` /
  `Stage head lockfile` step logs.
- GitHub Actions itself is degraded — check
  <https://www.githubstatus.com/> before assuming it's vetlock.

If the run finished (success or failure) but the Check on the PR never
updated, that's an App-side ingest problem, not a workflow problem — ping
Uday with the run URL and the PR link.
