# Fun Backend Performance Gates

This document records the local performance gates for auth, Warden admin
search, and Warden artifact upload. Values here are calibration points for
review, not production SLOs. Capture them on disposable data with fake accounts,
redacted tickets, and synthetic artifacts only.

## Load-Test Harness

k6 scripts live under `load-tests/`:

| script | route family | primary risk checked |
| --- | --- | --- |
| `load-tests/auth-smoke.js` | register, login, ticket, readiness, metrics | password-worker saturation must not starve tickets or readiness |
| `load-tests/warden-admin-search.js` | Warden admin list/detail | admin search should stay indexed and paginated |
| `load-tests/artifact-upload.js` | Warden artifact upload | payload caps, encryption/write cost, and `413` behavior |

See `load-tests/README.md` for installation, environment variables, and exact
commands.

## Explain-Plan Gates

Run against a migrated disposable PostgreSQL database:

```powershell
psql "$env:DATABASE_URL" -f scripts/explain-auth-lookups.sql
psql "$env:DATABASE_URL" -f scripts/explain-admin-search.sql
```

`scripts/explain-auth-lookups.sql` seeds fake auth rows, runs
`EXPLAIN (ANALYZE, BUFFERS)` for email, session, ticket, verification, and rate
counter paths, then rolls back.

`scripts/explain-admin-search.sql` reuses `tools/warden_admin_perf_smoke.sql`,
which defaults to 1,000 accounts, 1,000 device subjects, 10,000 attestations,
and 25,000 flags, runs admin list/detail explain plans, records timing samples,
then rolls back. Override `PASS17_ACCOUNT_COUNT`,
`PASS17_ATTESTATION_COUNT`, `PASS17_FLAG_COUNT`, and
`PASS17_PROBE_ORDINAL` with `psql -v` for the 10k or larger scale gate.

## Baseline Capture

Environment:

| field | value |
| --- | --- |
| date | 2026-05-05 |
| database | disposable PostgreSQL 16 container |
| backend commit | pass-17 local candidate before commit |
| data | fake local seed data from explain scripts |

SQL baseline:

| gate | dataset | p50 | p95 | notes |
| --- | ---: | ---: | ---: | --- |
| auth email lookup | 1,000 accounts | 0.092 ms | 0.131 ms | exact HMAC lookup through `accounts_active_email_idx` |
| auth session lookup | 1,000 sessions | 0.089 ms | 0.128 ms | exact token hash lookup through `sessions_session_token_hash_key` |
| auth ticket lookup | 1,000 tickets | 0.089 ms | 0.155 ms | exact token hash lookup through `auth_tickets_ticket_hash_key` |
| auth verification lookup | 1,000 verification rows | 0.059 ms | 0.088 ms | exact token hash lookup through `email_verifications_token_hash_key` |
| Warden admin list | 1k accounts, 10k attestations, 25k flags | 2.603 ms | 3.388 ms | seeded admin query gate |
| Warden detail lookup | 1k accounts, 10k attestations, 25k flags | 0.087 ms | 0.226 ms | latest attestation detail gate |
| Warden admin list | 10k accounts, 100k attestations, 250k flags | 26.590 ms | 32.021 ms | scale gate stayed below 100 ms local target |
| Warden detail lookup | 10k accounts, 100k attestations, 250k flags | 0.398 ms | 0.675 ms | used `warden_attestations_account_idx` |

k6 smoke baseline:

| gate | local command shape | current calibration |
| --- | --- | --- |
| auth ticket p95 | 8 users, 6 auth iterations/s, 20 s | 28.42 ms |
| auth login p95 | 8 users, 6 auth iterations/s, 20 s | 374.73 ms |
| auth readiness p95 during burst | 1 readiness probe/s during auth burst | 4.96 ms |
| auth limiter rate | same auth burst, includes invalid logins | 23.14 percent |
| Warden admin list p95 | 3 iterations/s, 15 s, fake local admin | 22.47 ms |
| Warden admin detail p95 | 3 iterations/s, 15 s, fake local admin | 4.61 ms |
| artifact upload 1 MiB p95 | 1 upload/s, 5 s phase | 339.25 ms |
| artifact upload 4 MiB p95 | 1 upload/s, 5 s phase | 1.18 s |
| artifact upload 8 MiB p95 | 1 upload/s, 5 s phase | 2.40 s |
| oversized artifact | decoded size 16 MiB + 1 byte | returned expected `413` path; over-limit p95 486.44 ms |

k6 command notes:

```powershell
Get-Content -Raw load-tests/auth-smoke.js | docker run --rm -i -e FUN_BACKEND_BASE_URL=http://host.docker.internal:18787 -e FUN_BACKEND_AUTH_USERS=8 -e FUN_BACKEND_AUTH_RATE=6 -e FUN_BACKEND_AUTH_DURATION=20s -e FUN_BACKEND_AUTH_PREFIX=pass17-auth3 grafana/k6:0.53.0 run -
Get-Content -Raw load-tests/warden-admin-search.js | docker run --rm -i -e FUN_BACKEND_BASE_URL=http://host.docker.internal:18787 -e FUN_BACKEND_ADMIN_EMAIL=pass17-admin@load.fun.test -e FUN_BACKEND_ADMIN_PASSWORD="<redacted fake local password>" -e FUN_BACKEND_WARDEN_SEARCH_RATE=3 -e FUN_BACKEND_WARDEN_SEARCH_DURATION=15s -e FUN_BACKEND_WARDEN_DISPLAY_QUERY="Pass 17" -e FUN_BACKEND_WARDEN_EMAIL_QUERY=pass17-admin@load.fun.test grafana/k6:0.53.0 run -
Get-Content -Raw load-tests/artifact-upload.js | docker run --rm -i -e FUN_BACKEND_BASE_URL=http://host.docker.internal:18787 -e FUN_BACKEND_ADMIN_EMAIL=pass17-admin@load.fun.test -e FUN_BACKEND_ADMIN_PASSWORD="<redacted fake local password>" -e FUN_BACKEND_ARTIFACT_RATE=1 -e FUN_BACKEND_ARTIFACT_DURATION=5s -e FUN_BACKEND_ARTIFACT_OVER_LIMIT_BYTES=16777217 grafana/k6:0.53.0 run -
```

The auth burst kept the opaque ready health route below 5 ms p95 while login and
registration performed Argon2 work, which is the regression signal for
readiness starvation.

Update this table with command output after each remediation pass that changes
auth, rate limiting, DB pooling, Warden admin search, artifact storage, or
request-body limits.
