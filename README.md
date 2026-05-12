# Fun Backend

## What It Offers

`fun-backend` is the account and hosted web backend for Fun. It owns account
identity, credentials, profiles, sessions, tickets, role/capability policy,
hosted account pages, backend-issued principals, and service integration points
that must not live inside the game runtime workspace.

The backend gives the game and tools a Rust-owned authority for account and
customer data while keeping browser and client state non-authoritative.
Use this workspace when a change affects account lifecycle, hosted web state,
session issuance, capability grants, or service-to-service identity.

## Current State

status: separate nested repo

The [workspace map](../docs/workspace-map.md) names `fun-backend` as the
first-party account and hosted web surface. It is a separate nested Git repo
from `fun` so backend service, hosted frontend, and account operations remain
outside the game runtime checkout.

## Progress

Rust/Salvo service direction exists, and the hosted account surface is Svelte.
The backend scaffold includes account, credential, profile, verification,
session, ticket, role, metadata, and encrypted-history direction. Prior
security work separated elevated capability sets from default grants so local
operator/editor defaults stay least-privilege.

The backend is also the natural integration point for observer principal
injection and hosted account UX. That keeps the observer analytical and keeps
browser UI from becoming the source of security truth.

The Fling port now has a concrete adapter surface in
[`src/fling_adapter.rs`](src/fling_adapter.rs). It inventories the current Salvo
routes, delegates account/session/admin authority back into `fun-backend`
services, classifies password and crypto work as scheduler-visible blocking
work, exposes observer principal injection helpers, and renders the hosted
account shell through the Fling/rvelte SSR contract. Salvo remains present until
full route parity and server-driver cutover are complete.

## Goals

- Own account and customer authority for hosted flows.
- Inject authenticated principals into observer services instead of moving
  account logic into `fun-observer`.
- Store the least customer data needed for the product.
- Keep secrets, tickets, and raw session material out of UI state.
- Keep capability grants explicit and negative-tested.
- Keep backend policy separate from gameplay code and browser presentation.

## Ownership

`fun-backend` owns accounts, hosted web, credentials, sessions, role policy,
ticket issuance, account-linked authorization, and backend service integration.
It must not own gameplay semantics, renderer policy, reusable networking
primitives, telemetry schema authority, Warden client evidence collection, or
observer report semantics.

The right change here clarifies who a user or service is, what they are
allowed to do, and how hosted flows prove that safely. If a change only affects
game runtime behavior or local diagnostics, the backend should expose a narrow
contract instead of absorbing that behavior.

## Validation

Run from this directory:

```text
cargo fmt --check
cargo check --all-targets --all-features
cargo test --all-targets --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

When SQLx-backed schema changes are touched, run the local database/migration
validation expected by the backend docs and keep generated secrets out of Git.

Documentation-only changes should also run the root README gate from the
umbrella root:

```text
cargo run --manifest-path fun-cli\Cargo.toml -p fun -- quality check-readmes --path fun-backend/README.md
```

## Production Rules

Customer data is sensitive by default. Minimize collection, encrypt sensitive
stored data where required, never log secrets, and never expose raw tickets or
session tokens to browser state. All request bodies, service responses, and
operator inputs are hostile until validated. Non-loopback services require real
generated secrets.
Auth changes need both negative and positive tests for default capability
grants, elevated capability requests, token handling, and secret absence.

## Key Files

- [Cargo.toml](Cargo.toml): backend workspace manifest.
- [src](src): Rust backend services and policy modules.
- [frontend](frontend): hosted account web surface.
- [migrations](migrations): database schema migrations.
- [.env.example](.env.example): fake local-only environment template.
