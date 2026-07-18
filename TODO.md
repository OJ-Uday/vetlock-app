# TODO — vetlock-app

## Next session
- [ ] Real-repo test: install the App on ANY repo, add
      `.github/workflows/vetlock.yml` (see `workflows/vetlock.yml` in this
      repo), set the `VETLOCK_INGEST_SECRET` repo secret, open a PR, watch
      the check-run land. This is the P6 done-gate from the original packet.
- [ ] Once the `@oj-uday/vetlock` npm package is published (blocked in the `vetlock`
      repo's own TODO), the hosted-scan API will start returning real
      verdicts instead of `"failed"`.
- [ ] Custom domain: `app.vetlock.dev` — needs the domain registered first
      (Cloudflare Registrar). Then uncomment the `routes` block in
      `wrangler.toml` and run `wrangler deploy`.

## Nice-to-have
- [ ] Add a `wrangler tail` dashboard for monitoring (currently only
      reachable via CLI).
- [ ] Automate the secret rotation runbook — a make target or script that
      rotates each of the 6 secrets end-to-end (both Worker + downstream
      config).
- [ ] Test coverage: `worker.js` has no automated tests.
      `smoke/smoke.sh` exists but wasn't updated for the `/scan` routes.
- [ ] Fine-grained PAT expiry: `HOSTED_SCAN_DISPATCH_TOKEN` was issued
      without expiration. Consider a 90-day rotation. Add a reminder.
- [ ] Wire up a public status page (statuspage.io free tier) referencing
      `/health`.

## Deferred
- [ ] SSO for App install — GitHub Apps don't support this natively; would
      be an Auth0-shape overlay if desired.
- [ ] KV eviction policy — the 24h TTL is fine for launch; if scans grow
      past 100k/day may need an explicit eviction sweep.
