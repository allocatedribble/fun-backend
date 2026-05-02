# Fun Backend Data Manifest

status: active
scope: account_identity, authentication, authorization, encrypted_account_state

## Stored Sensitive Data

| data_field | class | purpose | collection_point | storage_location | retention | access | deletion_path | log_policy | ai_policy |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_lookup_hash` | pseudonymous/derived identifiable data | Login lookup without storing raw email. | Account register/login boundary after email validation. | PostgreSQL `accounts.email_lookup_hash`. | Until account deletion or email change overwrite. | Backend account/auth service only. | Delete account or overwrite during email change. | never_log | never_send |
| `email_ciphertext` | identifiable customer data | Verification, recovery, and redacted account display where needed. | Account registration after canonicalization. | PostgreSQL `accounts.email_ciphertext`, encrypted with AEAD. | Until account deletion or email change overwrite. | Backend account service only. | Delete account or overwrite during email change. | never_log | never_send |
| `password_hash` | secret-derived verifier | Password authentication. | Account registration and password change. | PostgreSQL `account_credentials.password_hash` as Argon2id PHC string. | Until password change or account deletion. | Backend auth service only. | Password change overwrites, account deletion removes. | never_log | never_send |
| `session_token_hash` | secret-derived token lookup | Session validation and ticket refresh. | Login/session creation. | PostgreSQL `sessions.session_token_hash`. | Until expiry, revocation, or account deletion. | Backend auth service only. | Logout, expiry cleanup, or account deletion. | never_log | never_send |
| `ticket_hash` | secret-derived token lookup | Scoped authorization for editor/game/backend audiences. | Ticket issuance. | PostgreSQL `auth_tickets.ticket_hash`. | Short TTL, revocation, or account deletion. | Backend auth service only. | Ticket revocation, expiry cleanup, or account deletion. | never_log | never_send |
| `account_private_metadata.ciphertext` | customer data, payload-dependent | Account preferences and registered backend-owned account metadata. | Typed backend metadata APIs only. | PostgreSQL `account_private_metadata.ciphertext`, encrypted with AEAD. | Until namespace overwrite, deletion, or account deletion. | Backend account service only. | Namespace delete, account deletion, or cryptoshred by key retirement. | never_log | never_send |
| `account_history.ciphertext` | customer account history | Minimal encrypted account audit/history. | Backend account/auth service events. | PostgreSQL `account_history.ciphertext`, encrypted with AEAD. | Until account deletion or documented retention cleanup. | Backend account service only. | Account deletion or cryptoshred by key retirement. | never_log | never_send |

## Explicit Non-Storage Rules

- No raw passwords are stored in PostgreSQL, logs, diagnostics, frontend state, or editor AI context.
- No raw session tokens or raw tickets are stored in PostgreSQL; only keyed HMAC lookup hashes are stored.
- No raw email is stored in plaintext database columns or logs.
- Editor AI receives no customer account data by default.
- Profile images are generated from backend profile seeds. Third-party profile image fetching requires a later explicit opt-in design.
