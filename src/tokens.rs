use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::BackendError;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct LookupHasher {
    key: [u8; 32],
}

impl LookupHasher {
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn hash_bytes(&self, value: &[u8]) -> Result<[u8; 32], BackendError> {
        let mut mac = HmacSha256::new_from_slice(&self.key).map_err(|_| BackendError::Crypto)?;
        mac.update(value);
        Ok(mac.finalize().into_bytes().into())
    }

    pub fn hash_secret(&self, value: &SecretString) -> Result<[u8; 32], BackendError> {
        self.hash_bytes(value.expose_secret().as_bytes())
    }
}

pub fn generate_secret_token() -> SecretString {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SecretString::from(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn generate_public_seed() -> String {
    let mut bytes = [0_u8; 8];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[must_use]
#[allow(
    dead_code,
    reason = "constant-time comparison helper is retained for future non-database secret comparisons"
)]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[must_use]
#[allow(
    dead_code,
    reason = "redaction helper is part of the diagnostics safety surface"
)]
pub fn redact_token(token: &SecretString) -> String {
    format!("<redacted:{}>", token.expose_secret().len())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use secrecy::{ExposeSecret, SecretString};

    use super::{LookupHasher, constant_time_eq, generate_secret_token};

    #[test]
    fn generated_tokens_are_unique() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let token = generate_secret_token();
            assert!(seen.insert(token.expose_secret().to_owned()));
        }
    }

    #[test]
    fn token_hashes_are_deterministic_and_keyed() {
        let hasher = LookupHasher::new(*b"0123456789abcdef0123456789abcdef");
        let token = SecretString::from("opaque-token");
        let first = hasher.hash_secret(&token).unwrap();
        let second = hasher.hash_secret(&token).unwrap();
        assert_eq!(first, second);
        assert_ne!(first.as_slice(), token.expose_secret().as_bytes());
        assert!(constant_time_eq(&first, &second));
    }
}
