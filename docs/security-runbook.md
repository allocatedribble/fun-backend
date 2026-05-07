# Fun Backend Security Runbook

status: active
scope: fun-backend operators, security responders, release owners

This runbook assumes the operator has shell access to the backend deployment,
PostgreSQL access through the approved production channel, and an audited admin
account with the required backend capabilities. Do not paste raw passwords,
session tokens, ticket tokens, verification tokens, admission tickets, raw
emails, raw IPs, Warden evidence, or key material into tickets, chat, logs, or
incident notes.

HTTP examples use semantic wire-route placeholders such as
`<AdminWardenDeviceBlock wire path>`. Resolve the active opaque path from
`src/wire_api.rs` for bootstrap routes or from the authenticated Warden
route-manifest derivation for Warden routes. Do not enable readable development
aliases for production operations.

Warden routes are derived on demand, not generated into a shared static release
catalog. For a route-shape rotation, update the Warden route variant seed
metadata and release epoch in the deployment secret/release record:
`FUN_BACKEND_WARDEN_VARIANT_SEED_BASE64`,
`FUN_BACKEND_WARDEN_VARIANT_SEED_ID`,
`FUN_BACKEND_WARDEN_VARIANT_SEED_VERSION`,
`FUN_BACKEND_WARDEN_ROUTE_RELEASE_EPOCH`,
`FUN_BACKEND_WARDEN_ROUTE_RELEASE_SALT_BASE64`,
`FUN_BACKEND_WARDEN_CLIENT_BUILD_ID`,
`FUN_BACKEND_WARDEN_CODEC_SET_EPOCH`,
`FUN_BACKEND_WARDEN_BODY_SHAPE_SET_EPOCH`,
`FUN_BACKEND_WARDEN_BACKEND_ROUTE_POLICY_EPOCH`,
`FUN_BACKEND_WARDEN_ROUTE_PACKAGE_DIGEST_BASE64`, and
`FUN_BACKEND_WARDEN_ROUTE_RUNTIME_BINARY_DIGEST_BASE64`. Route-manifest signing
uses `FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_BASE64` and
`FUN_BACKEND_WARDEN_ROUTE_MANIFEST_SIGNING_KEY_ID`; publish the matching
Ed25519 public key to the hosted client as
`VITE_FUN_WARDEN_ROUTE_MANIFEST_PUBLIC_KEY_HEX`. The hosted frontend must not
bundle Warden variant IDs, the Warden variant catalog, concrete Warden variant
paths, or handwritten Warden crypto derivation; it loads the actor's signed
compact route manifest only after authenticated capability discovery, verifies
the Ed25519 signature, and calls the Rust/Wasm derive module for request paths,
Warden query names, Warden header names, body variants, and cookie-style route
binding material.
Route binding values are nonce/body/codec/family/date/release commitments and
request-counter proofs only; do not treat them as bearer credentials or paste
them into incident notes. High-risk variant-ticket and VM-program routes carry
a fresh derived-header nonce and the backend rejects replay. That manifest
bootstrap currently requires the `developer` account role.

For emergency route invalidation, raise only the narrow floor needed in the
deployment secret record: `FUN_BACKEND_WARDEN_MIN_SEED_VERSION`,
`FUN_BACKEND_WARDEN_MIN_RELEASE_EPOCH`,
`FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH`, or
`FUN_BACKEND_WARDEN_MIN_HARDWARE_REVOCATION_EPOCH`. To revoke one known account
route family, add its 32-byte base64 digest to
`FUN_BACKEND_WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_BASE64`. Old route material
then receives `update_required` and must re-authenticate or update before
protected mode continues. Keep
`FUN_BACKEND_WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK=false` except
during a reviewed rollback window; enabling it permits previous package/runtime
or backend-policy code variant material temporarily.

Opaque routes do not replace authentication. The dispatcher must authenticate
the account bearer token before resolving a protected Warden route, and logical
handlers must continue enforcing Warden tickets, exact capabilities, hardware
proof where required, package/runtime/VM ABI binding, signed variant catalogs,
sealed-program gates, replay protection, and canonical request digest
validation. Public diagnostics and incident notes may use failure classes and
short digest prefixes only. Never paste raw tokens, raw hardware IDs, raw
global seeds, account variant roots, raw route seeds, server unlock shares,
device proof shares, full route-family digests, or full hardware-subject
digests into logs, tickets, chat, or support notes.

Protected Warden POST bodies are not plain public API JSON. The manifest carries
per-account body-shape plans; clients derive field names, fragment wrappers, and
proof/commitment slot placement from those plans, and the backend canonicalizes
the opaque envelope before normal handler parsing. Operators should inspect
handler-level logical request fields in audited tools, not captured wire
envelopes. The same manifest binds MessagePack slot plans and signed dynamic
protobuf descriptor commitments for clients that use those codecs.

## Route Seed, Token, And Hardware Compromise

Use the smallest invalidation scope that fully removes the compromised material.
Every action below should be recorded with incident owner, reviewer, deployment
ID, affected release epoch, UTC window, and request IDs. Do not copy raw
compromised material into the record; store only secret-manager object IDs,
classes, and short prefixes when needed.

Global Warden route seed compromise:

1. Generate a new `FUN_BACKEND_WARDEN_VARIANT_SEED_BASE64` in the secret
   manager.
2. Increment `FUN_BACKEND_WARDEN_VARIANT_SEED_VERSION` and, if the seed source
   record changed, `FUN_BACKEND_WARDEN_VARIANT_SEED_ID`.
3. Bump `FUN_BACKEND_WARDEN_ROUTE_RELEASE_EPOCH` and
   `FUN_BACKEND_WARDEN_ROUTE_RELEASE_SALT_BASE64`.
4. Bump `FUN_BACKEND_WARDEN_CLIENT_BUILD_ID` and force a client update if any
   derivation seed or derivation policy was shipped in a client build.
5. Set `FUN_BACKEND_WARDEN_MIN_SEED_VERSION` and
   `FUN_BACKEND_WARDEN_MIN_RELEASE_EPOCH` to reject old manifests immediately.
6. Raise `FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH` if tokens that could
   derive old route material were exposed during the incident window.
7. Deploy, confirm stale routes receive `update_required`, and confirm no new
   route manifests are issued below the new seed and release floors.

Account token compromise:

1. Revoke the affected session and active auth tickets.
2. Rotate the account token generation epoch through the account/session
   authority, or raise `FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH` if the
   incident scope is broad.
3. Require re-authentication before issuing a new route manifest, variant
   ticket, or unlock material.
4. Confirm old route requests receive `update_required` or authentication
   failure and do not reach logical endpoint handling.

Hardware subject compromise or revocation:

1. Mark the pairwise Warden device subject revoked through the Warden admin
   path, or raise `FUN_BACKEND_WARDEN_MIN_HARDWARE_REVOCATION_EPOCH` for a
   broad hardware epoch incident.
2. Revoke active tickets and sessions tied to the subject when policy requires
   containment.
3. Confirm route manifests and code variants bound to the old hardware
   revocation epoch receive `update_required` or Warden policy denial.
4. Require fresh challenge/attestation before returning policy, variant
   catalog, variant ticket, VM bundle, or VM unlock material.

## Emergency Process Placeholder

1. Assign an incident owner and a separate reviewer.
2. Capture the request ID, deployment ID, backend version, and UTC time window.
3. Move live customer operations into the smallest maintenance mode available.
4. Prefer audited API or maintenance commands over direct SQL.
5. Record every direct database operation with actor ID, reason, row counts,
   and follow-up owner.
6. Replace this placeholder with the organization security contact, paging
   policy, customer communications owner, and legal/privacy escalation path.

## Rotate Data Keys

Data-key rotation is online-compatible as long as every decryptable old key and
the new active key are loaded at the same time.

1. Generate the new 32-byte data key outside the repository and store it in the
   deployment secret manager.
2. Add the new environment value, for example
   `FUN_BACKEND_DATA_KEY_V2_BASE64=<redacted>`.
3. Keep all old key env vars that still protect rows, for example
   `FUN_BACKEND_DATA_KEY_V1_BASE64=<redacted>`.
4. Set `FUN_BACKEND_ACTIVE_DATA_KEY_ID=v2`.
5. Deploy and confirm the opaque ready health route returns `ready`.
6. Run a dry-run against production:

```text
cargo run --bin rotate-data-keys -- --all-old --to active --dry-run --operator secops --job-id data-key-YYYYMMDD
```

The dry-run must show `failures=false`, `missing_key_failures=0`,
`malformed_envelope_count=0`, and `decrypt_failed_count=0` for every table.
Resolve failures before mutating rows.

7. Rotate rows in bounded batches:

```text
cargo run --bin rotate-data-keys -- --all-old --to active --batch-size 500 --operator secops --job-id data-key-YYYYMMDD
```

8. Verify audit rows:

```sql
SELECT job_id, operator_id, table_name, old_key_id, new_key_id, row_count, created_at
FROM data_key_rotation_audit
WHERE job_id = 'data-key-YYYYMMDD'
ORDER BY created_at DESC, table_name;
```

9. Re-run the dry-run. It should report zero selected rows for old key IDs.
10. Keep old key material loaded until restore testing proves no active backup
    or delayed job still needs it.
11. Remove retired old key material in a later deployment after backup and
    restore policy approves cryptographic retirement.

## Rotate HMAC Lookup Secrets

Online rotation of HMAC lookup secrets is not supported yet. The following
secrets protect lookup hashes or signatures without an old-key verifier map:

- `FUN_BACKEND_TOKEN_HASH_KEY_BASE64`.
- `FUN_BACKEND_EMAIL_LOOKUP_KEY_BASE64`.
- `FUN_BACKEND_WARDEN_ROOT_KEY_BASE64`.

Changing one of these values invalidates existing lookup rows or live Warden
verifier material. Treat rotation as an incident or planned maintenance event.

1. Announce maintenance and stop public write traffic.
2. Revoke active sessions and tickets for affected accounts, or block affected
   Warden subjects if Warden root compromise is suspected.
3. Deploy the new secret.
4. Force re-login for token hash rotation.
5. Force account recovery or verified email update for email lookup rotation if
   exact email lookup must remain available.
6. Force Warden re-challenge/re-enrollment for Warden root rotation.
7. Run `privacy-maintenance cleanup` after retention windows allow terminal row
   deletion.
8. Record the limitation as follow-up work if zero-downtime rotation is needed.

Do not attempt to rederive old token, email, or Warden digests from logs. Logs
must not contain the raw inputs needed to do that.

## Revoke Sessions And Tickets

Single-ticket revocation uses the token being revoked:

```http
POST <AuthTicketRevoke wire path>
Content-Type: application/json
Idempotency-Key: revoke-ticket-<bounded-id>

{"ticket":"<ticket_token>"}
```

Session logout accepts the session token in the body or as the bearer token:

```http
POST <AuthLogout wire path>
Content-Type: application/json
Idempotency-Key: logout-session-<bounded-id>

{"session_token":"<session_token>"}
```

Bulk revocation is currently attached to stronger account/device actions:
Warden account block, Warden device-subject block, role grant/revoke, and
account anonymization revoke affected active tickets. There is no standalone
audited "revoke all sessions for account" endpoint yet.

Break-glass database revocation must be approved by the incident owner and
reviewer:

```sql
BEGIN;

UPDATE sessions
SET revoked_at = now()
WHERE account_id = '<account_uuid>'
  AND revoked_at IS NULL;

UPDATE auth_tickets
SET revoked_at = now()
WHERE account_id = '<account_uuid>'
  AND revoked_at IS NULL;

INSERT INTO warden_admin_audit_events (
  actor_account_id,
  action,
  target_account_id,
  metadata
) VALUES (
  '<actor_account_uuid>',
  'break_glass_revoke_account_auth',
  '<account_uuid>',
  '{"schema_version":1,"reason":"incident_response"}'::jsonb
);

COMMIT;
```

## Disable Or Delete An Account

Preferred reversible containment is a Warden account block:

```http
POST <AdminWardenAccountBlock wire path>
Authorization: Bearer <fresh_fun_backend_warden_block_ticket>
Content-Type: application/json
Idempotency-Key: block-account-<bounded-id>

{
  "reason_code": "manual_review",
  "note": "internal incident reference only",
  "confirmation": "block_account"
}
```

This sets the account to `warden_blocked`, revokes active sessions and tickets,
and writes Warden audit rows. Use `reason_code` values from the allowlist:
`compromised_device`, `suspicious_attestation`, `manual_review`,
`policy_violation`, or `false_positive_reversal`.

Permanent privacy deletion/anonymization uses the maintenance command:

```text
cargo run --bin privacy-maintenance -- delete-account --subject-id <subject_uuid> --confirm-subject-id <subject_uuid> --actor-account-id <actor_account_uuid>
```

The command soft-deletes the account, replaces contact/profile fields with
non-contact placeholders, revokes sessions and tickets, deletes credentials,
verification tokens, roles, private metadata, and account history, unlinks
Warden devices, and records a pseudonymous audit row.

The schema also has a `disabled` account status, but there is no audited public
admin endpoint for generic disablement yet. Use direct SQL only as break-glass
maintenance and file follow-up work to replace it with an audited endpoint.

## Block, Quarantine, Or Unblock A Warden Subject

Dangerous Warden mutations require a fresh `fun_backend` ticket issued within
five minutes whose only backend capability is `warden_block`.

Block a device subject:

```http
POST <AdminWardenDeviceBlock wire path>
Authorization: Bearer <fresh_fun_backend_warden_block_ticket>
Content-Type: application/json
Idempotency-Key: block-device-<bounded-id>

{
  "reason_code": "compromised_device",
  "note": "internal incident reference only",
  "confirmation": "block_device_subject"
}
```

Unblock a device subject:

```http
POST <AdminWardenDeviceUnblock wire path>
Authorization: Bearer <fresh_fun_backend_warden_block_ticket>
Content-Type: application/json
Idempotency-Key: unblock-device-<bounded-id>

{
  "reason_code": "false_positive_reversal",
  "note": "internal incident reference only",
  "confirmation": "unblock_device_subject",
  "clear_account_flags": true
}
```

Request an unblock review without executing it:

```http
POST <AdminWardenDeviceUnblockRequest wire path>
Authorization: Bearer <fun_backend_warden_investigate_ticket>
Content-Type: application/json

{"reason_code":"manual_review","notes":"internal incident reference only"}
```

Quarantine is an automatic Warden policy state for suspicious attestations. The
current public admin API exposes block, unblock, and unblock-request; it does
not expose a manual quarantine endpoint.

## Review Denied-Capability Audit Rows

Denied capability attempts are stored in `warden_admin_audit_events` with
action `denied_capability`. Review by request ID first, then by actor/time:

```sql
SELECT created_at, actor_account_id, request_id, metadata
FROM warden_admin_audit_events
WHERE action = 'denied_capability'
  AND created_at >= now() - interval '24 hours'
ORDER BY created_at DESC
LIMIT 100;
```

Useful metadata includes requested route, requested audience, requested
capability, reason code, actor auth kind, and request origin. Treat
`frontend_probe` origins as client-noise candidates only after checking the
current frontend should not be probing broad capabilities.

## Investigate Rate-Limit Spikes

1. Check `/metrics` or the opaque metrics route for:
   `fun_backend_rate_limit_denied_total`,
   `fun_backend_rate_limit_allowed_total`,
   `fun_backend_rate_limit_backend_latency_ms`,
   `fun_backend_rate_limit_fallback_mode_active`, and
   `fun_backend_rate_limit_bucket_total`.
2. Search structured logs for `event="rate_limit.denied"` around the request
   IDs or time window.
3. Group by endpoint and bucket type. Do not group by raw email, raw token, or
   raw IP; logs contain hashed subject/client subnet labels only.
4. Confirm the opaque ready health route remains `ready` and pool acquire
   timeout counts are not climbing.
5. If the backend enters fallback mode or PostgreSQL limiter latency rises,
   prefer temporary ingress controls over increasing per-subject limits.
6. Keep client-facing responses generic: HTTP 429 with `rate_limited`,
   `retry_after_seconds`, and `Retry-After`.

## Logs Never Contain

The backend log, metric, audit, and operator-output contract forbids raw:

- Passwords.
- Session tokens.
- `ticket_token` or deprecated `ticket_id` bearer values.
- Verification tokens.
- Admission ticket secrets.
- Authorization headers.
- Raw emails.
- Raw IP addresses unless a later written policy explicitly allows them.
- Raw encrypted blob bytes.
- Raw Warden hardware identifiers, device keys, install secrets, memory,
  evidence payloads, or uploaded artifact bytes.

If any of those appear in logs, treat it as a privacy incident and rotate the
affected secret or token class according to incident severity.
