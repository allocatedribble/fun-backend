# Fun Backend

`fun-backend` is the account and hosted web surface for Fun. It is intentionally
separate from the Bevy runtime workspace so account state, hosted Svelte pages,
and future backend tools do not live inside the game runtime checkout.

## Security And Privacy Baseline

This service is account-facing, so it must follow the root
`docs/security-privacy.md` precedent before any real customer use. The core
account, ticket, role, Warden, rate-limit, data-key, and lifecycle safeguards
now default toward production-safe behavior, but this is not a deploy-by-default
artifact. A production deployment still requires non-development secrets,
HTTPS, reviewed email delivery, protected metrics, backups and restore proof,
and the deployment checklist in `docs/deployment-checklist.md`.

- Store the smallest account record possible.
- Prefer pseudonymous subject IDs over reusable public identifiers.
- Do not log passwords, auth tickets, session tokens, raw emails, profile
  images, IP addresses, or private user content.
- Password storage and verification uses the Rust `argon2` crate with Argon2id
  PHC password verifiers and per-account salts.
- Any future encryption key establishment must use hybrid X25519 + ML-KEM-768
  through the Rust `aws-lc-rs` crate.
- Tickets must stay short-lived, scoped, audience-bound, revocable, and stored
  hashed when persistence is added.
- Warden device subjects are pseudonymous backend subjects. Store only
  server-keyed digests, broad signal categories, confidence scores, account
  links, compact block audit rows, and explicitly authorized encrypted
  restricted evidence. Do not store raw stable hardware IDs, reusable device
  fingerprints, IP addresses, usernames, raw account identifiers in public
  Warden evidence, raw device keys, or raw local install secrets.
- Warden device-subject blocks revoke active sessions and auth tickets, mark
  linked accounts blocked, and deny future protected tickets through backend
  account status checks.
- The default local operator role grants read, diagnostics, runtime-control, and
  scene-patch capabilities only. Code-execution and persistence capabilities
  remain schema-defined but require a later explicit elevated role/policy.
- Hosted web traffic must use HTTPS with a current strong TLS configuration
  before leaving local development.
- Every durable customer field must have a data manifest with purpose,
  retention, access, deletion, log, and AI/context-sharing policies.
- Observer and Warden diagnostics use compressed protobuf bundles as canonical
  telemetry. Backend JSON responses are API views derived from decoded bundles
  or summaries. Retained artifacts must declare budget class, retention class,
  redaction class, byte cap, trust boundary, and lineage according to the
  umbrella hard-budget docs under `../docs/data-platform/`.

See [`docs/data-manifest.md`](docs/data-manifest.md) for the current stored data
contract.

Operator-facing security procedures live in
[`docs/security-runbook.md`](docs/security-runbook.md). Deployment gating lives
in [`docs/deployment-checklist.md`](docs/deployment-checklist.md). API rollout
notes live in [`docs/api-compatibility.md`](docs/api-compatibility.md). The
hardening acceptance matrix lives in
[`docs/final-acceptance-matrix.md`](docs/final-acceptance-matrix.md).

## Services

- Public client route paths are intentionally opaque. Code uses semantic route
  IDs from `src/wire_api.rs`. Bootstrap routes are committed in Rust/TypeScript;
  Warden routes are derived on demand per authenticated account token.
- The external bootstrap route set exposes account registration, email
  verification, login, ticket issue/verify/revoke, logout, profile/capability
  discovery, authenticated Warden route-manifest loading, health, metrics, and admin
  role mutation under nonsensical path segments. Warden challenge/attestation,
  variant catalog/ticket/unlock/bundle, runtime evidence, admin
  search/detail/action, and artifact routes are served only through
  account-specific Warden variant paths.
- Warden route variants are not pre-generated into a shared route catalog.
  The backend deterministically derives the active route family from the route
  variant seed, release epoch, backend-authoritative date bucket, package and
  runtime digests, account policy scope, token binding, and linked hardware
  subject. The authenticated manifest contains compact endpoint shape IDs,
  body-shape plans, codec/body/header shape IDs, dynamic protobuf descriptor
  commitments, validity windows, and a route-family digest; it never lists
  concrete Warden paths. The manifest payload is signed with Ed25519 over
  canonical Rust bytes and is delivered as a `WardenSignedRouteManifest`. The
  hosted UI bundles no Warden variant IDs, no Warden variant catalog, no
  concrete Warden variant paths, and no handwritten cryptographic route
  derivation; it loads the Rust/Wasm derive module on demand, verifies the
  pinned route-manifest public key, and asks that module to derive concrete
  paths, query names, header names, cookie-style route binding material, and
  protected POST body envelopes after capability discovery. Derived binding
  values carry only nonce/body/codec/
  family/date commitments and request-counter proofs, never bearer tokens, raw
  hardware IDs, full account IDs, or full digest material. Browser clients send
  the cookie-style binding envelope through a derived opaque header; non-browser
  clients may send equivalent cookie-style headers. Protected Warden bodies use
  the manifest-advertised JSON, MessagePack, or stable protobuf envelope codec;
  JSON varies field names, MessagePack varies slot order, and protobuf carries
  manifest-bound slots. All codecs preserve raw transport bytes, verify a raw
  transport digest, and canonicalize back to the same logical request digest
  before authorization or handler parsing. That bootstrap route currently
  requires the `developer` account role. Variant ticket, VM program bundle, and
  VM program unlock paths also bind a fresh per-request nonce carried in a
  derived header and rejected on replay. VM program bundle delivery uses an
  account-derived opaque `bundle_ref`, not raw package/strategy digest path
  segments.
- Protected Warden production traffic enters through the catch-all wire
  dispatcher, not static Warden route registrations. The dispatcher authenticates
  the actor, builds a compact route-variant cache key from release/date/policy/
  token/hardware context, serves or derives the route root and manifest on
  demand, validates path/query/header/cookie/body shape material, rejects nonce
  replay, and only then dispatches to the readable logical endpoint handler.
  Opaque route shapes are not an authorization substitute: logical handlers
  still enforce account tokens, Warden tickets and capabilities, package/runtime
  binding, signed variant catalogs, sealed-program gates, hardware proof where
  required, canonical request digests, and replay protection.
- The production Warden mental model is that there is no shared Warden HTTP
  surface. The only active protected surface is generated per account, release,
  backend date bucket, token generation, linked Warden hardware subject, package
  digest, and runtime digest; every generated route and code variant ties back
  to that same account variant root through separate derivation domains.
- The hosted client requests the Warden route manifest only after account
  authentication and sends its current Warden build ID. Stale or missing build
  IDs receive `update_required`, no new manifest, and no protected Warden
  material. Each protected Warden response is stamped with a compact response
  schema, SHA-256 body digest, and Ed25519 response signature that the client
  verifies before using the JSON.
- Every Warden release changes the manifest release epoch, client build ID,
  release salt digest, codec/body-shape epochs, and backend route policy epoch.
  Previous release paths, query names, cookie-style bindings, protobuf
  descriptors, and code variant requests fail closed with `update_required`
  unless the operator explicitly enables the rollback-only code variant flag.
  Emergency revocation floors can invalidate route seed versions, release
  epochs, token generation epochs, hardware revocation epochs, or specific
  account route-family digests.
- Readable semantic aliases are disabled by default. `FUN_BACKEND_ENABLE_READABLE_API_ROUTES=true`
  is accepted only with `FUN_BACKEND_DEV_MODE=true`, loopback bind, and loopback
  public base URL; unsafe combinations fail startup.
- Observer analytics routes mount into the backend as an admin bridge, separate
  from the standalone observer `/api/v1` host. Public backend paths remain
  opaque under the `o8/...` route family, while loopback-readable aliases use
  `api/admin/observer/...` when readable routes are explicitly enabled. Route
  discovery is authenticated and returns only routes backed by the caller's
  observer capabilities. The bridge includes compressed protobuf bundle ingest
  for telemetry, benchmark, diagnostics, and Warden workflow bundles; summary
  and paged-detail reads require `observer_artifacts_read`, ingest requires
  `observer_artifacts_write`, and raw `.funpb.zst` download requires
  `observer_artifacts_raw_read`.
- The observer bridge maps backend accounts, sessions, tickets, and
  capabilities into `fun_observer_core::AuthContext`; `fun-observer-core` does
  not parse backend bearer tokens. Raw artifacts require
  `observer_artifacts_raw_read`. Listing artifacts/reports requires
  `observer_artifacts_read` or `observer_reports_read`; registration and report
  generation require their write/generate capabilities. Default local operator
  grants do not include observer capabilities.
- Embedded observer storage uses the backend process-local object store rooted
  at `FUN_BACKEND_OBSERVER_STORAGE_ROOT`, defaulting to
  `target/fun-backend-observer`. PostgreSQL migrations install observer
  artifact, dataset, report, retention, and job catalog tables for the backend
  host adapter; account ownership stays in `fun-backend`. Canonical observer
  artifact refs point at `.funpb.zst`, `.funpb.live.zst`, or `.funpb.sum.zst`
  bundles; `.funpb.idx` files are regeneratable indexes only.
- `GET /metrics` remains a stable operator scrape path outside the opaque
  client route set.
- `/*path` serves `frontend/dist` with `index.html` fallback after the Svelte
  frontend is built.

The account registration semantic route intentionally returns the same
`registration_pending` response for new accounts and retained existing emails.
It does not return a profile, session, ticket, or account-existence conflict;
verification and login are the next authoritative steps.

Auth ticket responses expose the bearer secret as `ticket_token`. During the
compatibility rollout, responses also include the deprecated `ticket_id` alias
with the same value for old clients. New clients must use `ticket_token`, keep
it memory-only, send it only as an `Authorization: Bearer ...` value, and treat
both field names as secrets in logs and diagnostics.

The profile capability discovery semantic route lets the hosted UI discover the authenticated
actor's own effective capabilities before requesting scoped tickets. The
frontend uses that response to request narrow Warden tickets such as
`warden_read` for list/detail views, `warden_investigate` for flag and unblock
requests, `warden_artifact_upload` for artifact workflows, `warden_block` for
device blocks, and `admin_users_write` for account edits. It must not probe
broader backend capability sets until one succeeds.

Dangerous Warden admin mutations require a fresh, narrow backend ticket instead
of a broad browsing ticket. Account block, device-subject block, and
device-subject unblock require a `fun_backend` ticket issued within five
minutes whose only backend capability is `warden_block`; `admin_users_write`
cannot substitute for Warden blocking authority. These routes accept an
optional `Idempotency-Key` header, as do Warden artifact upload, ticket/session
revocation, and role grant/revoke routes. Idempotency records are keyed by
actor account, action/route target, and key, and completed retries replay the
first JSON response rather than creating duplicate block, artifact, role, or
audit rows. Warden admin requests use structured reason codes:
`compromised_device`, `suspicious_attestation`, `manual_review`,
`policy_violation`, and `false_positive_reversal`; optional notes are
length-limited and audit rows store the actor, request ID, reason code, and
whether a note was present.

The Warden variant endpoints are policy and catalog control-plane APIs. The
backend refuses VM-equivalent unlocks unless the protected function has a stored
equivalence certification, the variant strategy was issued through a signed
catalog, the hardware proof is fresh, and the unlock material expires before
the Warden ticket. Native-region and process-measured variants can be selected
only when backend policy explicitly allows that lower coverage class; they must
not carry function-contract or equivalence claims. Bundle and evidence APIs
reject public fields shaped like raw bytecode, raw hardware proof, raw key
material, selected variant seeds, raw memory, usernames, IP addresses, or
hardware identifiers.

Variant catalog issuance is the server-side code menu. Clients may provide
bounded request context, but the backend selects the code variant, signs the
catalog and ticket, binds the selection receipt to the selected sealed program,
and returns only a sealed bundle reference plus a redacted unlock policy
summary. Variant entries bind package/runtime/VM ABI, protection coverage,
optional function contract, sealed-program, handler-island, inflation,
opcode-numbering, register-remap, block-layout, and superinstruction strategy
digests. The backend now derives the authoritative codegen plan from the
account route variant root, covering handler island selection, opcode numbering,
register remap, block layout, function inflation, superinstruction strategy,
sealed-program selection, AOT artifact selection, and the strategy digest.
Catalog entries, variant tickets, VM unlock run gates, and bundle delivery must
match that account-derived plan, so account, hardware, token, date, and release
changes produce different protected VM program variants and sealed bundle
references. Runtime-policy JIT
variants are selectable only when the signed backend policy and platform gates
permit them; otherwise the service demotes to interpreter, quickened,
superinstruction, AOT, cathedral-inflated, or observation-only families.

## Production Readiness Summary

The production default is least privilege. Public self-registration creates the
account, credential, profile, and verification rows only; it does not grant
`local_operator` or any editor/Warden/admin capability. Real role assignment
uses the admin-only role endpoints and requires `admin_users_write`.
The production role hierarchy is `developer` above `admin` above `moderator`
above `user`; developers are the only account role currently allowed to load
the hosted Warden frontend route manifest. `local_operator` remains only as a
loopback development bootstrap role and is not part of the normal assignable
hierarchy.

The loopback-only development role escape hatch is intentionally hard to enable:
`FUN_BACKEND_REGISTRATION_DEFAULT_ROLE=local_operator_dev_only` or
`FUN_BACKEND_AUTO_GRANT_LOCAL_OPERATOR=true` requires
`FUN_BACKEND_DEV_MODE=true`, loopback `FUN_BACKEND_ADDR`, and loopback
`FUN_BACKEND_PUBLIC_BASE_URL`. Unsafe combinations fail startup and must never
be used for public traffic.

Production deployments must provide at least these settings from a secret
manager or deployment secret store:

- `FUN_BACKEND_ADDR` and an HTTPS `FUN_BACKEND_PUBLIC_BASE_URL`.
- `DATABASE_URL` plus tuned PostgreSQL pool settings.
- `FUN_BACKEND_TOKEN_HASH_KEY_BASE64`.
- `FUN_BACKEND_EMAIL_LOOKUP_KEY_BASE64`.
- `FUN_BACKEND_WARDEN_ROOT_KEY_BASE64`.
- `FUN_BACKEND_ACTIVE_DATA_KEY_ID`.
- One or more `FUN_BACKEND_DATA_KEY_<KEY_ID>_BASE64` values, including the
  active key and any old keys still needed for decryption.
- `FUN_BACKEND_OBSERVER_STORAGE_ROOT` when the embedded observer bridge should
  store local raw artifacts and generated reports outside the default target
  directory.
- `FUN_BACKEND_RATE_LIMITER_BACKEND=postgres` unless a future distributed
  backend is added and selected explicitly.
- Retention windows and request body limits appropriate for the deployment.

Development-only settings are clearly named and fail closed where possible:
`FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN`,
`FUN_BACKEND_AUTO_GRANT_LOCAL_OPERATOR`,
`FUN_BACKEND_REGISTRATION_DEFAULT_ROLE=local_operator_dev_only`,
`FUN_BACKEND_ENABLE_READABLE_API_ROUTES=true`,
`FUN_BACKEND_RATE_LIMITER_BACKEND=in_memory`, and
`FUN_BACKEND_ALLOW_IN_MEMORY_RATE_LIMITER=true`.

Data-key rotation is online-compatible when old and new key material are loaded
together. Set the new active key, keep old keys loaded, run
`rotate-data-keys --dry-run`, then run the rotation command before retiring old
key material. HMAC lookup secret rotation is not online-compatible yet; see the
security runbook for the forced-session-revocation maintenance path.

The local Compose database uses `postgres:16-alpine`, not `postgres:latest`.
It is a local development dependency, not a production deployment recipe.
Dependabot covers Cargo, npm, Docker, and GitHub Actions; CI runs dependency
review, RustSec/cargo-deny checks, clippy, tests, SQLx preparation, frontend
audit/build, and gitleaks.

## Development

Local PostgreSQL is provided by Docker Compose:

```text
copy .env.example .env
docker compose up -d postgres
```

Development Compose uses `postgres:16-alpine` instead of a mutable `latest`
tag. Update it through Dependabot Docker pull requests, or replace the tag with
a locally verified `postgres:16-alpine@sha256:...` digest for release locks.

The values in `.env.example` are fake local-only development values. Production
secrets must come from a secret manager, OS key store, deployment secret, or
encrypted CI secret. Never commit generated secrets or a live `.env`.
New registrations receive no operator role by default:
`FUN_BACKEND_REGISTRATION_DEFAULT_ROLE=none`. Supported values are `none`,
`user`, and `local_operator_dev_only`. The legacy `viewer` value is accepted as
an alias for `user`. The `local_operator_dev_only` setting,
or its explicit `FUN_BACKEND_AUTO_GRANT_LOCAL_OPERATOR=true` alias, requires
`FUN_BACKEND_DEV_MODE=true`, loopback bind, and loopback public base URL.
Production role assignment should use the audited admin-only role endpoints
after account verification and approval.

Password hashing and verification run on a bounded blocking work queue instead
of request async tasks. `FUN_BACKEND_PASSWORD_WORKERS` defaults to `4` and is
capped to prevent accidental unbounded worker counts. Argon2id parameters are
explicitly configured with `FUN_BACKEND_ARGON2_MEMORY_KIB`,
`FUN_BACKEND_ARGON2_TIME_COST`, and `FUN_BACKEND_ARGON2_PARALLELISM`; invalid
or extreme values fail startup.

Abuse controls use a shared PostgreSQL fixed-window backend by default:
`FUN_BACKEND_RATE_LIMITER_BACKEND=postgres`. The limiter checks explicit
endpoint dimensions such as subject lookup hash, client subnet hash, account,
session, ticket, deployment, byte budget, and global pressure. In-memory mode is
only for tests or explicit local development and requires
`FUN_BACKEND_ALLOW_IN_MEMORY_RATE_LIMITER=true`.

Client identity defaults to the socket peer address. `FUN_BACKEND_TRUSTED_PROXIES`
accepts comma-separated trusted proxy IPs or CIDRs; only requests from those
proxies may use `FUN_BACKEND_CLIENT_IP_HEADER` such as `x-forwarded-for`.
Limiter keys never use raw emails, raw tokens, or raw IP strings.

Warden keyed digests use `FUN_BACKEND_WARDEN_ROOT_KEY_BASE64` as a single
32-byte root secret. Runtime HMAC keys are HKDF-derived with explicit versioned
domains for device lookup, challenge ID, challenge nonce, admission-ticket
signatures, artifact lookup, and abuse discriminators. Domain key IDs such as
`warden:device_lookup:v1` are stored or returned where an envelope needs a
verifier label; raw Warden key material is never logged or returned.

Warden route manifests are signed by the backend with
`FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_BASE64` and labeled by
`FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID`. Hosted clients must pin the
corresponding Ed25519 public key in
`VITE_FUN_WARDEN_ROUTE_MANIFEST_PUBLIC_KEY_HEX`; without that pin the client
refuses protected Warden manifests. The client-side route/body derivation module
is loaded from `VITE_FUN_WARDEN_DERIVE_WASM_URL` or the default hosted Wasm
asset path.

Durable encrypted blobs load every configured data key whose environment name
matches `FUN_BACKEND_DATA_KEY_<KEY_ID>_BASE64`. Key IDs are normalized to
lowercase strict ASCII labels and `FUN_BACKEND_ACTIVE_DATA_KEY_ID` must match a
loaded key. New writes use the active key while old key IDs remain decryptable
as long as their key material is loaded.

Run a dry-run before changing or retiring data keys:

```text
cargo run --bin rotate-data-keys -- --from v1 --to v2 --dry-run
cargo run --bin rotate-data-keys -- --all-old --to active --batch-size 500
```

The rotation tool scans encrypted account email, account metadata/history,
restricted Warden evidence, and uploaded Warden code artifacts. Dry-runs report
row counts, malformed envelopes, missing keys, and decrypt failures without
mutating rows. Non-dry-run rotations re-encrypt matching rows with the active
key and write compact rows to `data_key_rotation_audit`.

PostgreSQL 18+ images store data under a major-versioned subdirectory, so the
compose volume mounts `/var/lib/postgresql` instead of the older
`/var/lib/postgresql/data` path.

PostgreSQL pool sizing and timeouts are explicit runtime configuration:
`FUN_BACKEND_DB_MAX_CONNECTIONS`, `FUN_BACKEND_DB_MIN_CONNECTIONS`,
`FUN_BACKEND_DB_CONNECT_TIMEOUT_SECONDS`,
`FUN_BACKEND_DB_ACQUIRE_TIMEOUT_SECONDS`,
`FUN_BACKEND_DB_IDLE_TIMEOUT_SECONDS`, and
`FUN_BACKEND_DB_MAX_LIFETIME_SECONDS`. Defaults keep local development at
eight max connections with a five-second acquire timeout. Startup rejects zero
or excessive values and `min_connections > max_connections`.

HTTP request bodies are size bounded before JSON parsing. Normal API JSON is
limited by `FUN_BACKEND_MAX_JSON_BODY_BYTES`, which defaults to 1 MiB. Warden
code artifacts use `FUN_BACKEND_MAX_ARTIFACT_BYTES`, which defaults to 16 MiB
of decoded artifact bytes; the JSON/base64 wire cap is derived from that value
with a small metadata envelope allowance. Oversized bodies return a generic
`413 payload_too_large` response and never echo submitted payload bytes.

Sensitive-data lifecycle is executable through `privacy-maintenance`.
Retention windows are explicit environment settings:
`FUN_BACKEND_SESSION_RETENTION_DAYS`, `FUN_BACKEND_TICKET_RETENTION_DAYS`,
`FUN_BACKEND_VERIFICATION_TOKEN_RETENTION_DAYS`,
`FUN_BACKEND_WARDEN_CHALLENGE_RETENTION_DAYS`,
`FUN_BACKEND_AUDIT_RETENTION_DAYS`, and
`FUN_BACKEND_ARTIFACT_RETENTION_DAYS`; completed retry metadata uses
`FUN_BACKEND_IDEMPOTENCY_RETENTION_DAYS`. Cleanup deletes terminal sessions,
tickets, verification tokens, Warden challenges, expired restricted evidence,
audit rows past policy, stale idempotency records, and stale code artifacts
that are not attached to an open investigation. Account anonymization is a maintenance command that
requires a confirmed subject ID and actor account ID; it soft-deletes the
account, revokes sessions/tickets, deletes credentials and verification tokens,
removes role/private-metadata/account-history rows, unlinks Warden devices, and
keeps only pseudonymous audit metadata.

```text
cargo run --bin privacy-maintenance -- cleanup
cargo run --bin privacy-maintenance -- delete-account --subject-id <subject_uuid> --confirm-subject-id <subject_uuid> --actor-account-id <actor_account_uuid>
```

Health endpoints are split by dependency depth. The live semantic route reports
only process liveness. The ready semantic route and compatibility health
semantic route check DB acquisition, DB reachability, applied migrations,
loaded crypto configuration, and the production rate-limiter backend.
`/metrics` and the opaque metrics route expose compact Prometheus-compatible
pool, abuse-control, auth, password worker, Warden, crypto, and admin-search
counters without account, email, token, or IP labels. HTTP middleware accepts a valid UUID
`x-request-id` or generates one, returns the normalized value, and emits
structured request logs with route, method, status, latency, bounded actor
context, and client subnet hash prefixes. Request logs do not include request
bodies, authorization headers, passwords, session tokens, ticket tokens,
verification tokens, admission ticket secrets, encrypted blob bytes, or raw
Warden evidence.

Performance regression gates live in `load-tests/` and `scripts/`. Use k6 for
auth burst, Warden admin search, and artifact upload smoke tests, and use the
SQL explain scripts for indexed auth lookup and admin-search query plans. The
current runbook and baseline table are in [`docs/performance.md`](docs/performance.md).

```text
$env:DATABASE_URL="postgres://fun_backend:fun_backend_dev_password@127.0.0.1:5432/fun_backend"
sqlx database create
sqlx migrate run
cargo sqlx prepare -- --all-targets --all-features
cargo run
```

```text
cd frontend
npm install
npm run check
npm run build
```

Frontend development and preview scripts bind to `127.0.0.1`. The Vite config
rejects `FUN_BACKEND_WEB_HOST=0.0.0.0` or `::` so local account pages do not
accidentally expose the development server on a LAN.

## Supply Chain And CI

GitHub Actions run with least-privilege read-only permissions by default. The
backend CI checks Rust formatting, RustSec advisories, `cargo-deny` policy,
SQLx metadata, clippy, tests, and database migrations against pinned
`postgres:16-alpine`. SQLx is compiled with default features disabled and
Postgres-only features enabled; the cargo-audit SQLx MySQL optional-dependency
false positive is ignored while `cargo-deny` remains the failing feature-aware
RustSec advisory gate. Frontend CI runs `npm ci`, `npm audit
--audit-level=high`, `npm run check`, and `npm run build`.

Dependabot is configured for Cargo, npm, Docker, and GitHub Actions updates.
Dependency Review fails pull requests that introduce high or critical
advisories, and the secret-scan workflow checks pushed and pull-request diffs
for committed tokens or keys.

Observer/data-platform integration participates in the umbrella shadow-mode
cutover rather than backend CI inventing its own analytics semantics. The root
workflow `Data Platform Shadow` uploads old/new governance, benchmark/report,
DX12 gate, and Warden admin artifacts under `target/data-platform-shadow/**`.
Backend changes that touch observer route mounting or admin docs should cite
the relevant shadow artifact path in `summary.md`; capability, opaque-route,
SQLx, and security tests remain the backend-owned gates.
