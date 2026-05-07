# Fun Backend API Compatibility Notes

status: active
scope: current backend API rollout contracts

This file documents compatibility behavior that clients may see during the
security hardening rollout. New clients should implement the replacement
contract immediately and treat deprecated fields as secrets until removed.

## Opaque Wire Routes

Client-facing paths are intentionally nonsensical. Backend code uses readable
semantic route IDs in `src/wire_api.rs`. Bootstrap non-Warden route paths are
committed in `frontend/src/wireApi.ts`; Warden route paths are derived only
after account authentication from a short-lived manifest cached in memory by
the hosted frontend.

Readable semantic route aliases are disabled by default. They can be mounted
only for local development with `FUN_BACKEND_ENABLE_READABLE_API_ROUTES=true`,
`FUN_BACKEND_DEV_MODE=true`, loopback bind, and loopback public base URL. Do
not enable readable aliases in production or production-like staging.

Warden routes are account-version-shaped. There is no shared static Warden
route catalog and no release file with a fixed family of 1,000 routes. The
backend derives the actor's active route family from the route variant seed,
release epoch, backend-authoritative date bucket, package digest, runtime
binary digest, account policy scope, token binding, token generation epoch, and
linked hardware subject. After capability discovery the hosted UI calls an
authenticated bootstrap route that currently requires the `developer` account
role and installs the actor's compact route manifest in memory. The manifest
contains endpoint shape IDs, codec/body/header shape IDs, validity windows, and
a route-family digest; it does not list concrete Warden paths or a shared route
catalog. The route manifest is delivered as a `WardenSignedRouteManifest` and
the client verifies its Ed25519 signature over canonical Rust bytes against the
build-pinned route-manifest public key before protected Warden access. The
hosted TypeScript code does not implement route/body cryptographic derivation;
it loads the Rust/Wasm derive module on demand and asks that module to derive
the concrete path, Warden query-prefix names, Warden header names, body
variants, and cookie-style route binding material for each request.
The derived query prefix carries route nonce, body shape, codec, route-family,
date-bucket, and request-counter proof values. Derived headers carry route
epoch, release, body digest, replay nonce, and codec commitments. Cookie-style
bindings carry only route-family, body-shape, nonce, and codec commitments; the
hosted browser sends those bindings through a derived opaque envelope header
because JavaScript cannot set `HttpOnly` cookies. Non-browser clients may send
the equivalent cookie-style header. No shape field carries raw tokens, raw
hardware IDs, account IDs, or full digest material. High-risk variant ticket,
VM program bundle, and VM program unlock routes still include a fresh
per-request nonce in a separately derived header. VM program bundle delivery
uses an account-derived opaque `bundle_ref` path parameter, not raw
package/strategy digest path segments. The backend recomputes the
expected path and binding shapes before dispatch and rejects stale date buckets,
old release epochs, malformed shape values, wrong ordering, and nonce replay.
k6 helpers fetch the same manifest during setup. These variants change routing
shape only; authorization, capability, token, and response-schema checks remain
the security boundary.

Protected Warden production routes are handled by the catch-all wire dispatcher
instead of framework-level Warden route registrations. The dispatcher derives
and caches only short-lived route roots and manifests keyed by release epoch,
date bucket, account policy scope, token generation epoch, hardware subject,
and optional endpoint or request nonce context. Per-request paths are recomputed
for validation rather than stored as a shared table.

Opaque Warden route shapes are not an authorization boundary. Every protected
request must still validate the account bearer token before route dispatch, the
route manifest and release policy before shape acceptance, replay nonce reuse
before handler execution, the canonical request digest before parsing logical
payloads, Warden tickets and precise capabilities where the logical endpoint
requires them, hardware proof where required, package/runtime/VM ABI binding for
variant material, signed variant catalogs, and sealed VM program gates for
protected bytecode. Redacted diagnostics may include classes and short digest
prefixes only; logs must not include raw tokens, raw hardware IDs, raw global
seeds, account variant roots, raw route seeds, server unlock shares, device
proof shares, full route-family digests, or full hardware-subject digests.

Manifest bootstrap is part of the authenticated account/launcher channel. The
hosted client sends `x-fun-warden-client-build` when requesting the manifest.
If the build ID is missing or stale, or if an opaque Warden route no longer
matches active release material, the backend returns a typed update-required
body and does not return a new account manifest, variant catalog, unlock
material, or sealed program bundle reference:

```json
{
  "schema_version": 1,
  "current_release_epoch": 1,
  "minimum_client_build_id": "developer-current",
  "reason": "client_build_too_old",
  "route_epoch_expired": false
}
```

Clients must treat this body as equivalent to the legacy `update_required`
action code: clear their in-memory Warden manifest, stop protected Warden
requests, and let the launcher/session gate update or re-authenticate before
protected mode continues.

Release invalidation is intentionally broad. A new backend release must bump
the release epoch and client build ID, and may also bump the route release salt,
codec set epoch, body-shape set epoch, or backend route policy epoch. Those
fields are included in the account variant root and signed manifest contract, so
old concrete paths, query names, cookie-style bindings, body-shape plans, and
protobuf descriptor commitments no longer match the server verifier. Unknown
opaque Warden routes now return `update_required`, not a reusable route error.
Code variant catalog/ticket/unlock requests must match the current build ID,
package digest, runtime digest, account-derived codegen plan, opaque bundle
reference, and backend route policy epoch unless
`FUN_BACKEND_WARDEN_ALLOW_PREVIOUS_CODE_VARIANTS_FOR_ROLLBACK=true` is set for
an explicit rollback window.

The account codegen plan is derived from the same account variant root as route
material. It binds handler island selection, opcode numbering, register remap,
block layout, function inflation, superinstruction strategy, sealed-program
selection, AOT artifact selection, and the resulting strategy digest. Catalog
entries, variant tickets, VM unlock run gates, and bundle delivery must match
that backend-derived plan. Different accounts, linked hardware subjects, token
generations, date buckets, or releases therefore receive different protected VM
program variants and different sealed bundle references.

Emergency route revocation is configured with
`FUN_BACKEND_WARDEN_MIN_SEED_VERSION`,
`FUN_BACKEND_WARDEN_MIN_RELEASE_EPOCH`,
`FUN_BACKEND_WARDEN_MIN_TOKEN_GENERATION_EPOCH`,
`FUN_BACKEND_WARDEN_MIN_HARDWARE_REVOCATION_EPOCH`, and
`FUN_BACKEND_WARDEN_REVOKED_ROUTE_FAMILY_DIGESTS_BASE64`. Requests below those
floors, or matching a revoked route-family digest, receive `update_required` and
must fetch a new manifest after update or re-authentication.

Protected Warden POST bodies are also manifest-derived. The manifest includes a
per-endpoint body-shape plan with account/date/release/endpoint-specific field
name seeds, fragment wrapper families, proof slot placement, codec choice, and
descriptor commitments. Clients encode the logical request with the advertised
JSON, MessagePack, or stable protobuf envelope codec; the backend preserves the
raw transport bytes, verifies the raw transport digest, decodes to canonical
logical JSON, checks release epoch, endpoint, codec, and body-shape digest, then
installs only the canonical payload for the existing handler. All advertised
codecs produce the same canonical logical request digest. Dynamic protobuf
descriptor metadata is signed into the route manifest and expires with the date
bucket and release epoch.

After dynamic route validation, the backend stores a
`WardenAccountRoutedRequestEnvelope` on the request extension chain. It carries
only schema/release/date/endpoint/codec/body-shape metadata plus route,
query/header/cookie, nonce, and canonical logical request digests. Debug output
for this envelope exposes short prefixes only and never the concrete path,
account route family, or raw binding material.

Successful protected Warden responses include
`x-fun-warden-response-schema: json_sha256_body_v1` and
`x-fun-warden-response-digest`, plus
`x-fun-warden-response-signature-algorithm: ed25519_sha256_body_v1`,
`x-fun-warden-response-public-key-ed25519`, and
`x-fun-warden-response-signature-ed25519`. The hosted client hashes the
received JSON body, verifies the Ed25519 signature over that digest, and rejects
the response if the schema, digest, signature, or pinned production signing key
does not match. Production frontend builds must pin
`VITE_FUN_WARDEN_RESPONSE_PUBLIC_KEY_HEX`; developer preview may accept the
returned public key only for local verification.

## Registration Response

The account registration semantic route returns a generic successful
registration shape for new accounts and retained existing emails:

```json
{
  "status": "registration_pending",
  "verification_required": true
}
```

Development-only local runs may include `dev_only_verification_token` when
`FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN=1`, loopback bind, and loopback
public base URL are all configured. Production must not enable that setting.

Clients must not expect:

- HTTP 409 for existing emails.
- `account_exists`, `exists`, `already`, or `conflict` text in the body.
- A session token, auth ticket, profile, or role grant from registration.

Verification and login remain the authoritative next steps.

## Ticket Token Rename

Auth ticket responses expose the bearer secret as `ticket_token`.

Current compatibility response:

```json
{
  "ticket_token": "fun_tkt_<redacted>",
  "ticket_id": "fun_tkt_<redacted>",
  "audience": "fun_backend",
  "capabilities": ["warden_read"],
  "expires_unix_ms": 1770000000000
}
```

`ticket_id` is deprecated and currently aliases the same bearer secret for old
clients. New clients must:

- Read `ticket_token`.
- Treat both `ticket_token` and `ticket_id` as secrets.
- Keep ticket tokens memory-only.
- Send ticket tokens only through `Authorization: Bearer <ticket_token>` or the
  explicit ticket verification/revocation body where required.
- Avoid logging, analytics, local storage, crash reports, and UI state
  serialization for either field.

After the compatibility window, `ticket_id` should be removed or retained only
behind an explicit compatibility flag.

## Capability Discovery

The profile capability discovery semantic route returns the authenticated
actor's own roles and effective capabilities by audience. It requires an
authenticated session bearer token and returns safe display labels without
exposing internal policy details.

Clients should fetch this once after login and request the minimum ticket needed
for the current view or action:

- Warden list/detail: `warden_read`.
- Investigation flag/unblock-request views: `warden_read`,
  `warden_investigate`.
- Warden artifact upload: `warden_artifact_upload`.
- Warden block/unblock/account block: fresh narrow `warden_block`.
- Admin role edit: `admin_users_write`.

Clients must not probe broad capability sets until one request succeeds. That
pattern creates avoidable denied-capability audit rows and makes real probing
harder to distinguish from UI fallback noise.

## Rate-Limit Response

Public rate limits return HTTP 429 with a generic body and `Retry-After`:

```json
{
  "error": "rate_limited",
  "message": "Too many attempts. Try again later.",
  "retry_after_seconds": 60
}
```

The response intentionally does not reveal the exact exhausted bucket, account
existence, email status, token validity, or internal key material. Authenticated
operator metrics expose aggregate bucket type counters without raw subject,
token, email, or IP labels.

## Health Endpoint Split

Use the live semantic route for liveness. It checks process responsiveness only
and does not depend on PostgreSQL.

Use the ready semantic route for readiness. It checks database acquisition,
database reachability, migration version, loaded crypto configuration, and
production rate-limiter readiness.

The health semantic route remains a compatibility alias for readiness. New
deployment probes should use the split endpoints directly through the opaque
wire route table.

## Metrics Endpoints

`/metrics` and the opaque metrics route expose the same Prometheus-compatible
metrics body. They are intended for internal scrape paths or protected
deployment edges, not unauthenticated public internet exposure.

The metrics output must not include `session_token`, `ticket_token`,
`ticket_id`, raw email, raw IP, raw Warden evidence, or raw encrypted blob
labels.

## Idempotency Header

Dangerous mutation routes accept a bounded `Idempotency-Key` header. The wire
header is case-insensitive; examples use `Idempotency-Key`. Accepted values are
8 to 128 visible token characters: ASCII alphanumerics plus `_`, `.`, `:`, and
`-`.

Completed duplicate requests replay the first JSON response. In-progress
duplicates return `idempotency_in_progress`. Validation failures return
`invalid_idempotency_key`.
