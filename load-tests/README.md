# Fun Backend Load Tests

These scripts are k6 smoke and regression gates for `fun-backend` auth,
Warden admin search, and Warden artifact upload paths. They are intended for
local disposable environments and controlled staging only. Do not run them
against production without an explicit capacity window and test accounts.
The scripts use the same opaque wire route contract as production clients; keep
`load-tests/wire-api.js` limited to static bootstrap routes. Warden admin and
artifact paths are fetched from `/p8/w9` at setup time and are derived
per account/session token by the backend.

## Tool

Install k6 locally:

```powershell
winget install k6.k6
k6 version
```

Docker fallback:

```powershell
docker pull grafana/k6:0.53.0
Get-Content -Raw load-tests/auth-smoke.js | docker run --rm -i -e FUN_BACKEND_BASE_URL=http://host.docker.internal:8787 grafana/k6:0.53.0 run -
```

When using Docker, point `FUN_BACKEND_BASE_URL` at
`http://host.docker.internal:<port>` so the container can reach the host
server. When using native k6, `http://127.0.0.1:<port>` is correct.

## Shared Environment

```powershell
$env:FUN_BACKEND_BASE_URL="http://127.0.0.1:8787"
```

The backend should use a disposable PostgreSQL database with migrations already
applied. Keep test credentials fake and local. The scripts never need real
customer emails, raw production tickets, or production artifacts.

## Auth Burst

`auth-smoke.js` exercises the post-hardening auth mix:

- 70 percent login.
- 20 percent ticket issuance.
- 10 percent registration.
- 15 percent of login attempts use an intentionally invalid password.
- The opaque ready health route is probed during the burst to catch starvation.
- `/metrics` is sampled for password worker and DB pool signals.

Setup creates and verifies disposable users through the development-only
verification token path, so the server must run on loopback with:

```powershell
$env:FUN_BACKEND_DEV_MODE="true"
$env:FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN="true"
k6 run load-tests/auth-smoke.js
```

Optional controls:

```powershell
$env:FUN_BACKEND_AUTH_USERS="24"
$env:FUN_BACKEND_AUTH_RATE="20"
$env:FUN_BACKEND_AUTH_DURATION="45s"
$env:FUN_BACKEND_AUTH_PREFIX="auth-smoke-local"
```

## Warden Admin Search

`warden-admin-search.js` exercises the admin list and detail paths:

- Empty list page.
- Display-name search.
- Exact email search when the dataset contains the supplied test email.
- Status filter.
- Detail endpoint for the first listed subject, or
  `FUN_BACKEND_WARDEN_SUBJECT_ID`.

Provide either a narrow Warden ticket plus a route-manifest bearer for the same
developer account, or fake local admin credentials:

```powershell
$env:FUN_BACKEND_WARDEN_TICKET_TOKEN="<redacted local warden_read ticket>"
$env:FUN_BACKEND_WARDEN_ROUTE_TOKEN="<redacted local developer session or ticket>"
k6 run load-tests/warden-admin-search.js
```

or:

```powershell
$env:FUN_BACKEND_ADMIN_EMAIL="admin@local.fun.test"
$env:FUN_BACKEND_ADMIN_PASSWORD="<redacted local password>"
k6 run load-tests/warden-admin-search.js
```

Optional controls:

```powershell
$env:FUN_BACKEND_WARDEN_SEARCH_RATE="8"
$env:FUN_BACKEND_WARDEN_SEARCH_DURATION="45s"
$env:FUN_BACKEND_WARDEN_DISPLAY_QUERY="Perf Operator 9"
$env:FUN_BACKEND_WARDEN_EMAIL_QUERY="admin@local.fun.test"
$env:FUN_BACKEND_WARDEN_STATUS_QUERY="active"
```

## Artifact Upload

`artifact-upload.js` uploads redacted synthetic base64 payloads:

- 1 MiB.
- 4 MiB.
- 8 MiB.
- One over-limit payload, expected to return `413` or `429`.

Provide either a narrow artifact upload ticket plus a route-manifest bearer for
the same developer account, or fake local admin credentials:

```powershell
$env:FUN_BACKEND_ARTIFACT_TICKET_TOKEN="<redacted local warden_artifact_upload ticket>"
$env:FUN_BACKEND_WARDEN_ROUTE_TOKEN="<redacted local developer session or ticket>"
k6 run load-tests/artifact-upload.js
```

or:

```powershell
$env:FUN_BACKEND_ADMIN_EMAIL="admin@local.fun.test"
$env:FUN_BACKEND_ADMIN_PASSWORD="<redacted local password>"
k6 run load-tests/artifact-upload.js
```

Optional controls:

```powershell
$env:FUN_BACKEND_ARTIFACT_RATE="1"
$env:FUN_BACKEND_ARTIFACT_DURATION="30s"
$env:FUN_BACKEND_ARTIFACT_OVER_LIMIT_BYTES="16777217"
```

## Result Capture

Save compact summaries under an untracked local artifact path, for example:

```powershell
k6 run --summary-export target/load-test-auth-smoke.json load-tests/auth-smoke.js
k6 run --summary-export target/load-test-warden-admin-search.json load-tests/warden-admin-search.js
k6 run --summary-export target/load-test-artifact-upload.json load-tests/artifact-upload.js
```

Record calibrated baseline and post-fix numbers in `docs/performance.md`.
