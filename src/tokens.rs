use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::error::BackendError;

type HmacSha256 = Hmac<Sha256>;
pub const TICKET_TOKEN_PREFIX: &str = "fun_tkt_";

#[derive(Clone)]
pub struct LookupHasher {
    key: [u8; 32],
}

impl fmt::Debug for LookupHasher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LookupHasher")
            .field("key", &"<redacted:32>")
            .finish()
    }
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

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum WardenHmacDomain {
    DeviceLookup,
    ChallengeId,
    ChallengeNonce,
    AdmissionTicket,
    AbuseDiscriminator,
    ArtifactLookup,
}

impl WardenHmacDomain {
    #[must_use]
    pub const fn key_id(self) -> &'static str {
        match self {
            Self::DeviceLookup => "warden:device_lookup:v1",
            Self::ChallengeId => "warden:challenge_id:v1",
            Self::ChallengeNonce => "warden:challenge_nonce:v1",
            Self::AdmissionTicket => "warden:admission_ticket:v1",
            Self::AbuseDiscriminator => "warden:abuse_discriminator:v1",
            Self::ArtifactLookup => "warden:artifact_lookup:v1",
        }
    }

    const fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::DeviceLookup => b"fun-backend:warden:device_lookup:v1",
            Self::ChallengeId => b"fun-backend:warden:challenge_id:v1",
            Self::ChallengeNonce => b"fun-backend:warden:challenge_nonce:v1",
            Self::AdmissionTicket => b"fun-backend:warden:admission_ticket:v1",
            Self::AbuseDiscriminator => b"fun-backend:warden:abuse_discriminator:v1",
            Self::ArtifactLookup => b"fun-backend:warden:artifact_lookup:v1",
        }
    }
}

#[derive(Clone)]
pub struct WardenHmacKeys {
    device_lookup: LookupHasher,
    challenge_id: LookupHasher,
    challenge_nonce: LookupHasher,
    admission_ticket: LookupHasher,
    abuse_discriminator: LookupHasher,
    artifact_lookup: LookupHasher,
}

impl fmt::Debug for WardenHmacKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenHmacKeys")
            .field(
                "device_lookup_key_id",
                &WardenHmacDomain::DeviceLookup.key_id(),
            )
            .field(
                "challenge_id_key_id",
                &WardenHmacDomain::ChallengeId.key_id(),
            )
            .field(
                "challenge_nonce_key_id",
                &WardenHmacDomain::ChallengeNonce.key_id(),
            )
            .field(
                "admission_ticket_key_id",
                &WardenHmacDomain::AdmissionTicket.key_id(),
            )
            .field(
                "abuse_discriminator_key_id",
                &WardenHmacDomain::AbuseDiscriminator.key_id(),
            )
            .field(
                "artifact_lookup_key_id",
                &WardenHmacDomain::ArtifactLookup.key_id(),
            )
            .finish()
    }
}

impl WardenHmacKeys {
    #[must_use]
    pub fn derive(root_key: [u8; 32]) -> Self {
        Self {
            device_lookup: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::DeviceLookup,
            )),
            challenge_id: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::ChallengeId,
            )),
            challenge_nonce: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::ChallengeNonce,
            )),
            admission_ticket: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::AdmissionTicket,
            )),
            abuse_discriminator: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::AbuseDiscriminator,
            )),
            artifact_lookup: LookupHasher::new(derive_warden_subkey(
                &root_key,
                WardenHmacDomain::ArtifactLookup,
            )),
        }
    }

    #[must_use]
    pub fn hasher(&self, domain: WardenHmacDomain) -> &LookupHasher {
        match domain {
            WardenHmacDomain::DeviceLookup => &self.device_lookup,
            WardenHmacDomain::ChallengeId => &self.challenge_id,
            WardenHmacDomain::ChallengeNonce => &self.challenge_nonce,
            WardenHmacDomain::AdmissionTicket => &self.admission_ticket,
            WardenHmacDomain::AbuseDiscriminator => &self.abuse_discriminator,
            WardenHmacDomain::ArtifactLookup => &self.artifact_lookup,
        }
    }

    pub fn hash_bytes(
        &self,
        domain: WardenHmacDomain,
        value: &[u8],
    ) -> Result<[u8; 32], BackendError> {
        self.hasher(domain).hash_bytes(value)
    }

    pub fn verify_bytes(
        &self,
        domain: WardenHmacDomain,
        value: &[u8],
        expected: &[u8],
    ) -> Result<bool, BackendError> {
        Ok(constant_time_eq(&self.hash_bytes(domain, value)?, expected))
    }
}

const WARDEN_HKDF_SALT: &[u8] = b"fun-backend:warden:hkdf-salt:v1";

fn derive_warden_subkey(root_key: &[u8; 32], domain: WardenHmacDomain) -> [u8; 32] {
    let mut extract =
        HmacSha256::new_from_slice(WARDEN_HKDF_SALT).expect("HMAC accepts any salt length");
    extract.update(root_key);
    let prk = extract.finalize().into_bytes();

    let mut expand = HmacSha256::new_from_slice(&prk).expect("HMAC accepts SHA-256 PRK length");
    expand.update(domain.hkdf_info());
    expand.update(&[1]);
    expand.finalize().into_bytes().into()
}

pub fn generate_secret_token() -> SecretString {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SecretString::from(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn generate_ticket_token() -> SecretString {
    let mut token = String::with_capacity(TICKET_TOKEN_PREFIX.len() + 43);
    token.push_str(TICKET_TOKEN_PREFIX);
    token.push_str(generate_secret_token().expose_secret());
    SecretString::from(token)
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

    use super::{
        LookupHasher, TICKET_TOKEN_PREFIX, WardenHmacDomain, WardenHmacKeys, constant_time_eq,
        generate_secret_token, generate_ticket_token,
    };

    #[test]
    fn generated_tokens_are_unique() {
        let mut seen = HashSet::new();
        for _ in 0..256 {
            let token = generate_secret_token();
            assert!(seen.insert(token.expose_secret().to_owned()));
        }
    }

    #[test]
    fn generated_ticket_tokens_are_prefixed_and_high_entropy_length() {
        let token = generate_ticket_token();
        let exposed = token.expose_secret();

        assert!(exposed.starts_with(TICKET_TOKEN_PREFIX));
        assert!(exposed.len() >= TICKET_TOKEN_PREFIX.len() + 43);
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

    #[test]
    fn warden_hmac_domains_derive_distinct_outputs() {
        let keys = WardenHmacKeys::derive(*b"fun-warden-root-key-dev-00000001");
        let value = b"same-input";
        let device = keys
            .hash_bytes(WardenHmacDomain::DeviceLookup, value)
            .unwrap();
        let challenge_id = keys
            .hash_bytes(WardenHmacDomain::ChallengeId, value)
            .unwrap();
        let challenge_nonce = keys
            .hash_bytes(WardenHmacDomain::ChallengeNonce, value)
            .unwrap();
        let admission_ticket = keys
            .hash_bytes(WardenHmacDomain::AdmissionTicket, value)
            .unwrap();

        assert_ne!(device, challenge_id);
        assert_ne!(challenge_id, challenge_nonce);
        assert_ne!(challenge_id, admission_ticket);
        assert!(
            !keys
                .verify_bytes(WardenHmacDomain::DeviceLookup, value, &challenge_id)
                .unwrap()
        );
        assert!(
            !keys
                .verify_bytes(WardenHmacDomain::ChallengeId, value, &admission_ticket)
                .unwrap()
        );
        assert!(
            keys.verify_bytes(WardenHmacDomain::AdmissionTicket, value, &admission_ticket)
                .unwrap()
        );
    }

    #[test]
    fn warden_hmac_debug_omits_secret_material() {
        let keys = WardenHmacKeys::derive(*b"fun-warden-root-key-dev-00000001");
        let debug = format!("{keys:?}");

        assert!(debug.contains(WardenHmacDomain::DeviceLookup.key_id()));
        assert!(!debug.contains("fun-warden-root-key-dev"));
        assert!(!debug.contains("redacted:32"));
    }
}
