# Fun Backend Final Acceptance Matrix

status: accepted
scope: Passes 2-18 security, performance, operations, and documentation hardening
validated_on: 2026-05-06

This matrix records the final acceptance evidence for the `fun-backend`
hardening program. Evidence points are intentionally source, test, migration,
workflow, script, or runbook references that another agent can re-check.

## Validation Envelope

| validation | status | evidence |
| --- | --- | --- |
| Disposable PostgreSQL migrations | accepted | `sqlx migrate run` against `postgres:16-alpine` on `127.0.0.1:55441`; migrations `0001` through `0011` applied cleanly. |
| Backend formatting | accepted | `cargo fmt -- --check`. |
| SQLx compile surface | accepted | `SQLX_OFFLINE=true cargo check --all-targets`, followed by online `cargo test --all-targets` against disposable PostgreSQL. |
| Backend linting | accepted | `SQLX_OFFLINE=true cargo clippy --all-targets -- -D warnings`. |
| Backend tests | accepted | `cargo test --all-targets`: 163 library tests plus 4 bin parser tests passed. |
| Diff hygiene | accepted | `git diff --check`; staged checks were run in the publishing commits. |
| Frontend validation | not_run_docs_only | Pass 20 changed backend documentation only; frontend checks remain covered by CI and prior frontend-touching passes. |

## Security Acceptance

### Registration

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| SEC-REG-001 | Self-registration does not grant operator/admin/editor privileges. | accepted | `src/accounts.rs` `self_registration_persists_core_rows_without_local_operator`; `src/config.rs` dev-only role startup guards; `README.md` production readiness summary. |
| SEC-REG-002 | Duplicate registration does not reveal account existence. | accepted | `src/accounts.rs` `duplicate_registration_is_generic_and_skips_password_hash`, `duplicate_registration_shape_is_stable_for_retained_account_states`; `docs/api-compatibility.md` registration response contract. |
| SEC-REG-003 | Duplicate registration avoids password hashing. | accepted | `src/accounts.rs` duplicate-registration test asserts the password hash counter does not increment. |
| SEC-REG-004 | Verification flow remains functional. | accepted | `src/accounts.rs` verification/login coverage in `verified_ungranted_account_can_login_but_cannot_request_editor_caps` and pending resend tests. |

### Authentication

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| SEC-AUTH-001 | Argon2 runs through bounded blocking workers. | accepted | `src/passwords.rs` `PasswordWorkQueue` uses `Semaphore` and `spawn_blocking`; tests cover semaphore limit, async timer responsiveness, and queue timeout. |
| SEC-AUTH-002 | Session and ticket secrets remain hashed at rest. | accepted | `src/auth.rs` stores `session_token_hash` and `ticket_hash`; `migrations/0001_account_core.sql` has hash columns and length checks; `docs/data-manifest.md` marks raw tokens as not stored. |
| SEC-AUTH-003 | Ticket naming no longer disguises bearer tokens. | accepted | `src/model.rs` serializes `ticket_token` and temporary deprecated `ticket_id`; debug output redacts both; `docs/api-compatibility.md` marks `ticket_id` deprecated and secret. |
| SEC-AUTH-004 | Logout revokes sessions and active tickets. | accepted | `src/auth.rs` `logout_inner`; tests `ticket_cannot_be_used_after_logout`; `docs/security-runbook.md` revocation procedure. |

### Authorization

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| SEC-AZ-001 | Role assignment is admin-gated. | accepted | `src/admin_roles.rs` requires `admin_users_write` and enforces the `developer > admin > moderator > user` hierarchy; tests `admin_users_write_authorizes_role_mutation`, `admin_can_assign_and_revoke_moderator`, `admin_cannot_grant_peer_or_developer_roles`, and `non_admin_cannot_assign_role_to_account`. |
| SEC-AZ-002 | Warden mutating actions require precise capabilities. | accepted | `src/authorization.rs` `require_fresh_backend_ticket_capability`; `src/warden/admin.rs` account/device block and unblock require fresh `warden_block`; tests `dangerous_warden_action_requires_fresh_narrow_ticket`. |
| SEC-AZ-003 | Denied-capability audit rows are useful and not spammed by normal UI. | accepted | `src/authorization.rs` `denied_capability_audit_includes_request_context`; `frontend/scripts/assert-minimal-tickets.mjs`; `docs/api-compatibility.md` capability-discovery and no-broad-probing contract. |

### Rate Limiting

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| SEC-RL-001 | Limiter uses real client identity plus subject dimensions. | accepted | `src/rate_limit.rs` `ClientIdentity`, subject/client/global checks; tests `same_ip_changing_email_trips_client_limit`, `same_email_from_many_ips_trips_subject_limit`, and IPv6 bucketing. |
| SEC-RL-002 | Production deployments use distributed limiter or fail startup. | accepted | `src/rate_limit.rs` PostgreSQL backend; `src/config.rs` rejects in-memory without explicit allow; test `postgres_backend_enforces_across_instances`; deployment checklist requires Postgres limiter. |
| SEC-RL-003 | Trusted proxy behavior is explicit and tested. | accepted | `src/rate_limit.rs` trusted proxy parsing/client extraction; test `trusted_proxy_header_is_accepted_only_from_trusted_peer`; README documents `FUN_BACKEND_TRUSTED_PROXIES` and `FUN_BACKEND_CLIENT_IP_HEADER`. |

### Crypto

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| SEC-CRYPTO-001 | Multiple data keys can be loaded. | accepted | `src/config.rs` data-key loader accepts multiple keys and rejects duplicates/malformed names; README documents `FUN_BACKEND_DATA_KEY_<KEY_ID>_BASE64`. |
| SEC-CRYPTO-002 | Active key is used for new writes. | accepted | `src/crypto.rs` `CryptoRegistry::encrypt_bytes` uses `active_key_id`; tests assert active `v2` encryption stores `v2`. |
| SEC-CRYPTO-003 | Old keys decrypt old data. | accepted | `src/crypto.rs` test `old_key_data_decrypts_after_active_key_rotates`. |
| SEC-CRYPTO-004 | Rotation tool exists. | accepted | `src/bin/rotate-data-keys.rs`; `src/rotation.rs`; migration `0007_data_key_rotation.sql`; tests `rotation_dry_run_does_not_mutate` and `rotation_reencrypts_rows_and_is_idempotent`; `docs/security-runbook.md`. |
| SEC-CRYPTO-005 | Warden HMAC domains are separated. | accepted | `src/tokens.rs` HKDF-derived `WardenHmacKeys` domain labels; migration `0008_warden_hmac_domains.sql`; tests `warden_hmac_domains_derive_distinct_outputs` and admission-ticket version coverage. |

## Performance Acceptance

### Auth

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| PERF-AUTH-001 | Login/register cannot starve async executor. | accepted | `src/passwords.rs` blocking worker queue; test `password_work_keeps_async_timers_responsive`; `src/accounts.rs` concurrent registration/login test. |
| PERF-AUTH-002 | Password queue metrics exist. | accepted | `/metrics` emits `fun_backend_auth_password_queue_wait_micros_total`, hash/verify duration counters, in-flight gauges, and saturation rejects from `src/http.rs`. |
| PERF-AUTH-003 | Auth burst test has bounded p95/p99. | accepted | `load-tests/auth-smoke.js`; `docs/performance.md` baseline: ticket p95 28.42 ms, login p95 374.73 ms, readiness p95 4.96 ms during burst. |

### Database

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| PERF-DB-001 | Pool size is configurable. | accepted | `src/db.rs` `DbPoolConfig`; `src/config.rs` `FUN_BACKEND_DB_*` parsing; `.env.example`; README and deployment checklist. |
| PERF-DB-002 | Pool wait metrics exist. | accepted | `/metrics` emits pool size, active, idle, acquire count, acquire latency, and acquire timeout metrics from `src/http.rs`; `src/db.rs` tests acquire timeout behavior. |
| PERF-DB-003 | Admin search avoids unindexed full-table substring scans. | accepted | `migrations/0009_warden_admin_query_indexes.sql` enables `pg_trgm` and GIN trigram indexes for display/handle search; exact email search uses lookup hash. |
| PERF-DB-004 | Expensive correlated subqueries are removed or justified by measured plans. | accepted | `src/warden/admin.rs` uses materialized CTEs and grouped aggregates; `scripts/explain-admin-search.sql`, `tools/warden_admin_perf_smoke.sql`, and `docs/performance.md` record indexed plan gates and 10k-scale p95 below 100 ms. |

### Frontend

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| PERF-FE-001 | UI requests minimum needed capabilities. | accepted | `frontend/src/capabilities.ts`; `frontend/scripts/assert-minimal-tickets.mjs`; CI runs `npm run test:capabilities`. |
| PERF-FE-002 | Normal navigation does not create avoidable 403/audit noise. | accepted | Capability discovery semantic route; `frontend/src/api.ts`, `frontend/src/App.svelte`, and `frontend/src/wireApi.ts` discovery usage; no-broad-probe and opaque-wire scripts; `docs/api-compatibility.md`. |

### Artifacts

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| PERF-ART-001 | Payload limits are enforced. | accepted | `src/request_body.rs`; `src/warden/artifacts.rs`; README request body limit section. |
| PERF-ART-002 | Oversized bodies return 413. | accepted | Tests `oversized_json_returns_413_without_echoing_payload`, `artifact_decode_respects_configured_decoded_limit`, and `artifact_decode_rejects_oversized_base64_before_decode`; load test over-limit path. |
| PERF-ART-003 | Upload path has bounded memory behavior. | accepted | Decoded artifact size is capped by `FUN_BACKEND_MAX_ARTIFACT_BYTES`; base64 wire size is pre-checked before decode; `docs/performance.md` records 1/4/8 MiB upload and over-limit behavior. Object storage remains a future scale option, not a current acceptance blocker. |

## Operations Acceptance

### CI/CD

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| OPS-CI-001 | Docker images pinned. | accepted | `docker-compose.yml` and `.github/workflows/rust-security.yml` use `postgres:16-alpine`, not `postgres:latest`. |
| OPS-CI-002 | Dependabot configured. | accepted | `.github/dependabot.yml` covers Cargo, npm, Docker, and GitHub Actions. |
| OPS-CI-003 | Dependency review enabled. | accepted | `.github/workflows/dependency-review.yml`. |
| OPS-CI-004 | Cargo audit enabled. | accepted | `.github/workflows/rust-security.yml` runs `cargo audit` and `cargo deny check`. |
| OPS-CI-005 | GitHub Actions permissions minimized. | accepted | Workflow top-level `permissions: contents: read`; frontend, dependency review, rust security, and secret scan workflows. |

### Observability

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| OPS-OBS-001 | Request IDs exist. | accepted | `src/observability.rs` generates/reuses `x-request-id`, adds response header, and logs `http.request`; tests cover UUID reuse/replacement. |
| OPS-OBS-002 | Sensitive fields are redacted. | accepted | `src/redaction.rs`; `src/model.rs` debug redaction; metrics secret-name test `metrics_output_uses_secret_safe_names`; `docs/security-runbook.md` forbidden log data classes. |
| OPS-OBS-003 | Metrics cover auth, rate limiting, DB pool, Warden, crypto failures. | accepted | `src/http.rs` metrics output includes auth, password queue, rate-limit, DB pool, Warden, admin search, and crypto key/decrypt counters. |
| OPS-OBS-004 | Liveness and readiness are separate. | accepted | `src/lib.rs` routes live/ready health through opaque `WireApiRoute` paths; `src/http.rs`; tests `liveness_response_has_no_database_fields`, DB readiness success/failure. |
| OPS-API-001 | Client-facing route shapes are opaque and account-derived on demand. | accepted | `src/wire_api.rs` uses Rust macros for semantic route IDs and derives Warden route paths plus query/header/cookie-style binding shapes per authenticated account token from seed/release/date/package/runtime/policy/token/hardware inputs; the developer-role manifest loader returns short-lived endpoint and body-shape manifests without concrete paths, `fun-warden-core` canonicalizes JSON/MessagePack/protobuf body variants to the same logical digest, the hosted frontend bundles no Warden variant IDs or concrete Warden paths, and k6 helpers fetch the same manifest during setup. |
| OPS-API-002 | Each Warden release invalidates previous account route material. | accepted | `fun-warden-core` includes release salt digest, codec set epoch, body-shape set epoch, and backend route policy epoch in the account variant root and manifest; `src/wire_api.rs` returns `update_required` for inactive opaque Warden variants and emergency route revocations; `frontend/src/wireApi.ts` rejects stale manifest release/build/policy fields; `src/warden/variant_service.rs` rejects previous code variant package/runtime/build/policy material unless rollback is explicitly enabled. |
| OPS-API-003 | Route obfuscation does not replace authentication and derivation material stays redacted. | accepted | `src/wire_api.rs` authenticates the account actor before protected route resolution, validates release/date/query/header/cookie/body shapes, rejects replay, and only then dispatches to logical handlers that retain Warden ticket/capability enforcement; `fun-warden-core` redacts account variant roots and purpose seeds in `Debug`; `src/wire_api.rs` redacts route contexts, replay caches, cache keys, and route variant caches; `src/warden/variant_service.rs` reports service-state counts only; `docs/security-runbook.md` documents seed, token, and hardware compromise invalidation steps. |
| OPS-API-004 | Tier 10 concrete Warden route structures exist and are wired into request handling. | accepted | `fun-warden-core` defines `WardenAccountVariantRoot`, `WardenDerivedEndpointRoute`, `WardenAccountRoutedRequestEnvelope`, and `WardenClientUpdateRequiredResponse`; `src/wire_api.rs` installs the routed request envelope after dynamic route validation and returns the typed update-required body for stale build or route material; `frontend/src/api.ts` treats the typed update-required body as the stale-manifest action. |
| OPS-API-005 | Tier 11 account variants apply to Warden code generation and bundle delivery. | accepted | `fun-warden-core` derives `WardenAccountCodegenVariantPlan` from the account variant root and tests account/hardware/token/date/release invalidation; `src/wire_api.rs` installs the plan after dynamic route validation; `src/warden/variant_service.rs` applies the plan to catalog/ticket/unlock handling, rejects mismatched strategy/bundle refs/run gates, and serves VM bundles through account-derived opaque `bundle_ref` values. |

### Docs

| id | acceptance | status | evidence |
| --- | --- | --- | --- |
| OPS-DOC-001 | Production deployment checklist exists. | accepted | `docs/deployment-checklist.md`. |
| OPS-DOC-002 | Security runbook exists. | accepted | `docs/security-runbook.md`. |
| OPS-DOC-003 | Key rotation procedure exists. | accepted | `docs/security-runbook.md` data-key rotation section; README rotation quickstart; `rotate-data-keys` CLI. |
| OPS-DOC-004 | API compatibility notes are updated. | accepted | `docs/api-compatibility.md`; README links the rollout notes. |

## Remaining Operational Follow-Up

| follow_up | status | owner |
| --- | --- | --- |
| Replace the emergency contact/process placeholder in `docs/security-runbook.md` before production use. | open | security operations |
| Add zero-downtime HMAC lookup-secret rotation if production policy requires rotating token/email/Warden lookup secrets without forced re-login or re-enrollment. | open | backend security |
| Recalibrate `docs/performance.md` thresholds after the first production-like hardware/load run. | open | backend operations |
