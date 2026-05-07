# Fun Backend Deployment Checklist

status: active
scope: production and production-like fun-backend deployments

Use this checklist before serving public traffic. Check boxes should be
answered with command output, CI links, dashboard screenshots, or incident
ticket references. Do not paste secrets into the checklist record.

## Mode And Network

- [ ] `FUN_BACKEND_DEV_MODE=false`.
- [ ] `FUN_BACKEND_ADDR` is the intended service bind address.
- [ ] `FUN_BACKEND_PUBLIC_BASE_URL` is HTTPS for non-loopback deployments.
- [ ] `FUN_BACKEND_ENABLE_READABLE_API_ROUTES=false` or unset.
- [ ] `FUN_BACKEND_WARDEN_VARIANT_SEED_BASE64` is present in the deployment
  secret store and is not reused across unrelated environments.
- [ ] `FUN_BACKEND_WARDEN_VARIANT_SEED_ID`,
  `FUN_BACKEND_WARDEN_VARIANT_SEED_VERSION`, and
  `FUN_BACKEND_WARDEN_ROUTE_RELEASE_EPOCH` match the release record.
- [ ] `FUN_BACKEND_WARDEN_ROUTE_RELEASE_SALT_BASE64`,
  `FUN_BACKEND_WARDEN_CLIENT_BUILD_ID`,
  `FUN_BACKEND_WARDEN_CODEC_SET_EPOCH`,
  `FUN_BACKEND_WARDEN_BODY_SHAPE_SET_EPOCH`, and
  `FUN_BACKEND_WARDEN_BACKEND_ROUTE_POLICY_EPOCH` match the release record and
  are bumped when their corresponding release surface changes.
- [ ] `FUN_BACKEND_WARDEN_ROUTE_PACKAGE_DIGEST_BASE64` and
  `FUN_BACKEND_WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_BASE64` match the deployed
  Warden package/runtime.
- [ ] `FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_BASE64` is present in the
  deployment secret store, `FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID`
  matches the release key record, and the matching Ed25519 public key is pinned
  in the hosted frontend as `VITE_FUN_WARDEN_ROUTE_MANIFEST_PUBLIC_KEY_HEX`.
- [ ] Emergency revocation floors are reviewed:
  `FUN_BACKEND_WARDEN_MIN_SEED_VERSION`,
  `FUN_BACKEND_WARDEN_MIN_RELEASE_EPOCH`,
  `FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH`,
  `FUN_BACKEND_WARDEN_MIN_HARDWARE_REVOCATION_EPOCH`, and
  `FUN_BACKEND_WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_BASE64`.
- [ ] `FUN_BACKEND_WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK=false`
  unless an explicitly approved rollback window is active.
- [ ] Hosted frontend bundles no Warden route variants, concrete Warden paths,
  or handwritten Warden crypto derivation; compact signed Warden route
  manifests load only after account authentication and `developer` role
  discovery, then the Rust/Wasm derive module loads on demand.
- [ ] Hosted frontend Warden build ID and release epoch match backend manifest
  policy; stale clients receive `update_required` and no new Warden manifest.
- [ ] Warden route manifests contain only shape IDs, validity windows, and
  derivation digests; they do not list a static route family shared across
  accounts, and clients verify the Ed25519 signature over the canonical Rust
  manifest bytes before deriving routes.
- [ ] Warden requests validate derived query names, header names, and
  cookie-style route binding material; no binding value contains raw auth
  tokens, raw hardware IDs, account IDs, selected variant IDs, or full digest
  material.
- [ ] Opaque route shapes are treated only as a transport hardening layer; all
  protected Warden handlers still require account authentication, exact Warden
  tickets/capabilities where applicable, hardware proof where applicable,
  package/runtime/VM ABI binding, signed variant catalogs, sealed-program
  gates, replay protection, and canonical request digest validation.
- [ ] Warden codegen plans are account-derived from the same route variant root
  and bind handler islands, opcode numbering, register remaps, block layout,
  function inflation, sealed-program selection, AOT selection, and strategy
  digest before catalog, ticket, bundle, or unlock material is accepted.
- [ ] VM program bundle requests use the account-derived opaque `bundle_ref`
  from the selected catalog response; no client route uses raw package/strategy
  digest path segments for bundle fetches.
- [ ] Warden logs and diagnostics contain only classes and short prefixes for
  route/security events, never raw tokens, raw hardware IDs, raw global seeds,
  account variant roots, raw route seeds, server unlock shares, device proof
  shares, full route-family digests, or full hardware-subject digests.
- [ ] Protected Warden POST bodies use the account manifest body-shape plan and
  are canonicalized before handler parsing; captured wire envelopes are not used
  as operator evidence.
- [ ] Protected Warden responses include schema, digest, Ed25519 public-key,
  and Ed25519 signature headers; hosted clients reject mismatches before using
  response JSON.
- [ ] Production hosted frontend builds set
  `VITE_FUN_WARDEN_RESPONSE_PUBLIC_KEY_HEX` to the backend Warden response
  signing public key for the deployed root-key generation.
- [ ] Dynamic protobuf descriptor commitments in the route manifest expire with
  the release epoch and date bucket and are not reused as a static descriptor
  catalog.
- [ ] Hosted frontend development servers are not exposed to the public
  internet.
- [ ] The opaque live health route succeeds from the process network.
- [ ] The opaque ready health route succeeds only after DB, migrations, crypto
  config, and rate-limiter readiness pass.

## Registration And Roles

- [ ] `FUN_BACKEND_REGISTRATION_DEFAULT_ROLE=none`.
- [ ] `FUN_BACKEND_AUTO_GRANT_LOCAL_OPERATOR=false`.
- [ ] `FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN=0` or unset.
- [ ] No production account bootstrap depends on public self-registration for
  role assignment.
- [ ] Account roles follow the `developer > admin > moderator > user`
  hierarchy; `local_operator` is not used outside loopback development.
- [ ] Role grants and revokes are performed through the admin role semantic
  routes from the opaque wire API table with `admin_users_write`.
- [ ] Account bootstrap and emergency operator accounts are documented outside
  the repository with owner, reviewer, and removal date.

## Secrets And Crypto

- [ ] `FUN_BACKEND_TOKEN_HASH_KEY_BASE64` is present and comes from the
  deployment secret store.
- [ ] `FUN_BACKEND_EMAIL_LOOKUP_KEY_BASE64` is present and comes from the
  deployment secret store.
- [ ] `FUN_BACKEND_WARDEN_ROOT_KEY_BASE64` is present and comes from the
  deployment secret store.
- [ ] `FUN_BACKEND_ACTIVE_DATA_KEY_ID` is set to the intended active key.
- [ ] At least one `FUN_BACKEND_DATA_KEY_<KEY_ID>_BASE64` value is loaded.
- [ ] During data-key rotation, both the active key and every still-decryptable
  old key are loaded.
- [ ] `rotate-data-keys --dry-run` has no missing-key, malformed-envelope, or
  decrypt failures.
- [ ] Old data keys are not retired until backup restore testing proves they
  are no longer required.
- [ ] HMAC lookup secret rotation is tracked as maintenance, not treated as
  zero-downtime rotation.

## Abuse Controls

- [ ] `FUN_BACKEND_RATE_LIMITER_BACKEND=postgres`.
- [ ] `FUN_BACKEND_RATE_LIMITER_BACKEND=in_memory` is not used in production.
- [ ] `FUN_BACKEND_ALLOW_IN_MEMORY_RATE_LIMITER=false` or unset.
- [ ] `FUN_BACKEND_TRUSTED_PROXIES` contains only owned proxy IPs or CIDRs.
- [ ] `FUN_BACKEND_CLIENT_IP_HEADER` is trusted only through configured
  proxies.
- [ ] 429 responses include `Retry-After` and `retry_after_seconds`.
- [ ] Rate-limit metrics are scraped:
  `fun_backend_rate_limit_allowed_total`,
  `fun_backend_rate_limit_denied_total`, and
  `fun_backend_rate_limit_backend_latency_ms`.

## Database And Migrations

- [ ] `DATABASE_URL` points at the intended PostgreSQL instance.
- [ ] The local Compose database image is not being used as the production
  deployment database.
- [ ] `sqlx migrate run` succeeded against the target database.
- [ ] `FUN_BACKEND_DB_MAX_CONNECTIONS` is sized for the database plan and app
  replica count.
- [ ] `FUN_BACKEND_DB_MIN_CONNECTIONS <= FUN_BACKEND_DB_MAX_CONNECTIONS`.
- [ ] DB connect, acquire, idle, and max-lifetime timeouts are explicitly set
  or accepted from documented defaults.
- [ ] Pool metrics are scraped:
  `fun_backend_db_pool_active_connections`,
  `fun_backend_db_pool_idle_connections`,
  `fun_backend_db_pool_last_acquire_latency_ms`, and
  `fun_backend_db_pool_acquire_timeout_total`.
- [ ] Backups are enabled.
- [ ] Restore has been tested with the same key material needed to decrypt the
  restored rows.

## HTTP And Payload Limits

- [ ] `FUN_BACKEND_MAX_JSON_BODY_BYTES` is set or accepted at 1 MiB.
- [ ] `FUN_BACKEND_MAX_ARTIFACT_BYTES` is set or accepted at 16 MiB.
- [ ] Ingress/proxy body limits do not exceed backend limits by an unsafe
  margin.
- [ ] `/metrics` and the opaque metrics route are internal-only or protected by
  the deployment edge.
- [ ] Request ID propagation is enabled at ingress with `x-request-id` or the
  backend-generated ID is captured in logs.

## Warden/Admin Policy

- [ ] Warden read paths require `warden_read`.
- [ ] Warden investigation paths require `warden_investigate`.
- [ ] Warden artifact upload requires `warden_artifact_upload`.
- [ ] Warden block/unblock/account block require a fresh narrow
  `warden_block` ticket.
- [ ] `admin_users_write` cannot substitute for `warden_block`.
- [ ] Operators know the allowed reason codes:
  `compromised_device`, `suspicious_attestation`, `manual_review`,
  `policy_violation`, and `false_positive_reversal`.
- [ ] Idempotency keys are used for dangerous retry-prone admin actions.

## Data Lifecycle

- [ ] Retention env vars are set or accepted from defaults:
  `FUN_BACKEND_SESSION_RETENTION_DAYS`,
  `FUN_BACKEND_TICKET_RETENTION_DAYS`,
  `FUN_BACKEND_VERIFICATION_TOKEN_RETENTION_DAYS`,
  `FUN_BACKEND_WARDEN_CHALLENGE_RETENTION_DAYS`,
  `FUN_BACKEND_AUDIT_RETENTION_DAYS`,
  `FUN_BACKEND_ARTIFACT_RETENTION_DAYS`, and
  `FUN_BACKEND_IDEMPOTENCY_RETENTION_DAYS`.
- [ ] `privacy-maintenance cleanup` is scheduled or manually run by an owner.
- [ ] Account deletion/anonymization process is documented with approver and
  actor account ID requirements.
- [ ] Security audit retention matches legal and investigation policy.

## CI And Supply Chain

- [ ] GitHub Actions are green for formatting, SQLx metadata, clippy, tests,
  migrations, dependency review, RustSec/cargo-deny, frontend audit/check/build,
  and secret scanning.
- [ ] GitHub Actions permissions remain least-privilege read-only unless a job
  explicitly requires more.
- [ ] Dependabot is enabled for Cargo, npm, Docker, and GitHub Actions.
- [ ] No `postgres:latest` references remain.
- [ ] Dependency audit findings are clean or documented with an explicit
  exception owner and expiry.
- [ ] Secret scanning and push protection are enabled where the hosting
  platform supports them.

## Final Gate

- [ ] `docs/security-runbook.md` has a current incident contact/process.
- [ ] `docs/api-compatibility.md` matches the deployed release.
- [ ] Operators can rotate data keys without reading source code.
- [ ] Operators can revoke auth, block Warden subjects, review denied
  capability audits, and investigate rate-limit spikes from the runbook.
- [ ] A rollback plan exists for the application version and database restore
  path.
