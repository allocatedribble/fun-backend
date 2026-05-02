# Agent Instructions

This checkout inherits the umbrella contract from `../AGENTS.md`.

- Read the umbrella workspace, reversibility, Rust, diagnostics, machine-workability, and security/privacy docs before non-trivial edits, then read this checkout's `README.md`.
- Backend auth and profile routes must preserve audience-bound tokens, least-privilege roles, explicit capability grants, and secret-free logs/responses.
- Treat HTTP JSON, bearer tokens, email addresses, verification tokens, tickets, environment values, database rows, and frontend assets as untrusted until validated and authorized.
- Password handling stays Rust-owned through Argon2id. Token lookup stays keyed and constant-time where applicable; never log raw tokens, email addresses, tickets, or session values.
- Add focused abuse-control, authorization, wrong-audience, stale-token, and elevated-capability rejection tests when changing auth routes.
- Update the umbrella `../summary.md` after meaningful modifying turns.
