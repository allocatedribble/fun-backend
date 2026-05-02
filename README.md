# Fun Backend

`fun-backend` is the account and hosted web surface for Fun. It is intentionally
separate from the Bevy runtime workspace so account state, hosted Svelte pages,
and future backend tools do not live inside the game runtime checkout.

## Security And Privacy Baseline

This service is account-facing, so it must follow the root
`docs/security-privacy.md` precedent before any real customer use. The current
in-memory account flow is a development scaffold only.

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
- Hosted web traffic must use HTTPS with a current strong TLS configuration
  before leaving local development.
- Every durable customer field must have a data manifest with purpose,
  retention, access, deletion, log, and AI/context-sharing policies.

## Services

- `GET /api/health`
- `POST /api/account/register`
- `POST /api/account/login`
- `POST /api/auth/ticket`
- `GET /api/profile/me`
- `/*path` serves `frontend/dist` with `index.html` fallback after the Svelte
  frontend is built.

## Development

```powershell
cargo run
```

```powershell
cd frontend
npm install
npm run build
```
