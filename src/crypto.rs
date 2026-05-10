use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use serde::{Serialize, de::DeserializeOwned};

use crate::{config::Config, error::BackendError};

#[derive(Debug, Clone)]
pub struct CryptoRegistry {
    active_key_id: Arc<str>,
    keys: Arc<BTreeMap<String, [u8; 32]>>,
    metrics: Arc<CryptoMetrics>,
}

#[derive(Debug, Default)]
struct CryptoMetrics {
    decrypt_missing_key_total: AtomicU64,
    decrypt_failure_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoMetricsSnapshot {
    pub decrypt_missing_key_total: u64,
    pub decrypt_failure_total: u64,
}

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub key_id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl CryptoRegistry {
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            active_key_id: Arc::from(config.active_data_key_id.as_str()),
            keys: Arc::new(config.data_keys.clone()),
            metrics: Arc::new(CryptoMetrics::default()),
        }
    }

    pub fn encrypt_json<T>(&self, value: &T, aad: &[u8]) -> Result<EncryptedBlob, BackendError>
    where
        T: Serialize,
    {
        let plaintext = serde_json::to_vec(value).map_err(|_| BackendError::Crypto)?;
        self.encrypt_bytes(&plaintext, aad)
    }

    pub fn encrypt_bytes(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<EncryptedBlob, BackendError> {
        let key = self
            .keys
            .get(self.active_key_id.as_ref())
            .ok_or(BackendError::Crypto)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| BackendError::Crypto)?;
        Ok(EncryptedBlob {
            key_id: self.active_key_id.to_string(),
            nonce: nonce.to_vec(),
            ciphertext,
        })
    }

    #[must_use]
    pub fn active_key_id(&self) -> &str {
        self.active_key_id.as_ref()
    }

    #[must_use]
    pub fn can_decrypt_key_id(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    #[must_use]
    pub fn known_key_ids(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    #[must_use]
    pub fn metrics_snapshot(&self) -> CryptoMetricsSnapshot {
        CryptoMetricsSnapshot {
            decrypt_missing_key_total: self
                .metrics
                .decrypt_missing_key_total
                .load(Ordering::Relaxed),
            decrypt_failure_total: self.metrics.decrypt_failure_total.load(Ordering::Relaxed),
        }
    }

    #[allow(
        dead_code,
        reason = "decrypt path is required for metadata/history reads as those APIs come online"
    )]
    pub fn decrypt_json<T>(
        &self,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<T, BackendError>
    where
        T: DeserializeOwned,
    {
        let plaintext = self.decrypt_bytes(key_id, nonce, ciphertext, aad)?;
        serde_json::from_slice(&plaintext).map_err(|_| BackendError::Crypto)
    }

    #[allow(
        dead_code,
        reason = "decrypt path is required for metadata/history reads as those APIs come online"
    )]
    pub fn decrypt_bytes(
        &self,
        key_id: &str,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let Some(key) = self.keys.get(key_id) else {
            self.metrics
                .decrypt_missing_key_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(BackendError::Crypto);
        };
        if nonce.len() != 12 {
            self.metrics
                .decrypt_failure_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(BackendError::Crypto);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                self.metrics
                    .decrypt_failure_total
                    .fetch_add(1, Ordering::Relaxed);
                BackendError::Crypto
            })
    }
}

pub fn account_email_aad(account_id: uuid::Uuid) -> Vec<u8> {
    format!("fun-backend:accounts:email:v1:{account_id}").into_bytes()
}

pub fn account_history_aad(
    account_id: uuid::Uuid,
    event_kind: crate::model::AccountEventKind,
    history_id: uuid::Uuid,
) -> Vec<u8> {
    format!("fun-backend:account_history:v1:{account_id}:{event_kind}:{history_id}").into_bytes()
}

#[allow(
    dead_code,
    reason = "metadata encryption is implemented before external metadata routes are exposed"
)]
pub fn account_metadata_aad(
    account_id: uuid::Uuid,
    namespace: crate::metadata::MetadataNamespace,
) -> Vec<u8> {
    format!("fun-backend:account_private_metadata:v1:{account_id}:{namespace}").into_bytes()
}

pub fn warden_restricted_evidence_aad(evidence_id: uuid::Uuid) -> Vec<u8> {
    format!("fun-backend:warden_device_restricted_evidence:v1:{evidence_id}").into_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use crate::{
        config::{
            Config, DataRetentionPolicy, RegistrationDefaultRole, RequestBodyLimits,
            WardenRouteVariantConfig,
        },
        crypto::CryptoRegistry,
        db::DbPoolConfig,
        passwords::PasswordWorkConfig,
        rate_limit::AbuseRateLimiterConfig,
    };

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        value: String,
    }

    fn registry(active_key_id: &str, keys: &[(&str, [u8; 32])]) -> CryptoRegistry {
        let mut data_keys = BTreeMap::new();
        for (key_id, key) in keys {
            data_keys.insert((*key_id).to_owned(), *key);
        }
        CryptoRegistry::from_config(&Config {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            database_url: "postgres://unused".to_owned(),
            token_hash_key: *b"0123456789abcdef0123456789abcdef",
            email_lookup_key: *b"fedcba9876543210fedcba9876543210",
            warden_root_key: *b"fun-warden-root-key-dev-00000001",
            data_keys,
            active_data_key_id: active_key_id.to_owned(),
            dev_mode: false,
            dev_return_verification_token: false,
            registration_default_role: RegistrationDefaultRole::None,
            db_pool: DbPoolConfig::test_fast(),
            password_work: PasswordWorkConfig::test_fast(),
            rate_limiter: AbuseRateLimiterConfig::test_in_memory(),
            request_body_limits: RequestBodyLimits::production_default().unwrap(),
            observer_storage_root: "target/fun-backend-test-observer".to_owned(),
            warden_route_variants: WardenRouteVariantConfig::test_default(),
            retention_policy: DataRetentionPolicy::production_default().unwrap(),
            enable_readable_api_routes: false,
        })
    }

    #[test]
    fn encrypted_json_round_trips_and_binds_aad() {
        let registry = registry("v1", &[("v1", *b"0123456789abcdef0123456789abcdef")]);
        let aad = b"aad:v1";
        let encrypted = registry
            .encrypt_json(
                &Payload {
                    value: "secret".to_owned(),
                },
                aad,
            )
            .unwrap();
        let decrypted: Payload = registry
            .decrypt_json(
                &encrypted.key_id,
                &encrypted.nonce,
                &encrypted.ciphertext,
                aad,
            )
            .unwrap();
        assert_eq!(
            decrypted,
            Payload {
                value: "secret".to_owned()
            }
        );
        assert!(
            registry
                .decrypt_json::<Payload>(
                    &encrypted.key_id,
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                    b"wrong"
                )
                .is_err()
        );
    }

    #[test]
    fn old_key_data_decrypts_after_active_key_rotates() {
        let v1 = registry("v1", &[("v1", *b"0123456789abcdef0123456789abcdef")]);
        let encrypted = v1.encrypt_bytes(b"legacy plaintext", b"aad:v1").unwrap();
        let rotated = registry(
            "v2",
            &[
                ("v1", *b"0123456789abcdef0123456789abcdef"),
                ("v2", *b"fun-backend-dev-data-key-0000001"),
            ],
        );
        let new_blob = rotated.encrypt_bytes(b"new plaintext", b"aad:v1").unwrap();

        assert_eq!(rotated.active_key_id(), "v2");
        assert!(rotated.can_decrypt_key_id("v1"));
        assert_eq!(
            rotated.known_key_ids(),
            vec!["v1".to_owned(), "v2".to_owned()]
        );
        assert_eq!(new_blob.key_id, "v2");
        assert_eq!(
            rotated
                .decrypt_bytes(
                    &encrypted.key_id,
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                    b"aad:v1"
                )
                .unwrap(),
            b"legacy plaintext"
        );
        assert!(
            registry("v2", &[("v2", *b"fun-backend-dev-data-key-0000001")])
                .decrypt_bytes(
                    &encrypted.key_id,
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                    b"aad:v1"
                )
                .is_err()
        );
    }

    #[test]
    fn decrypt_failure_metrics_record_key_presence_only() {
        let registry = registry("v1", &[("v1", *b"0123456789abcdef0123456789abcdef")]);
        let encrypted = registry.encrypt_bytes(b"secret", b"aad:v1").unwrap();

        assert!(
            registry
                .decrypt_bytes(
                    "missing",
                    &encrypted.nonce,
                    &encrypted.ciphertext,
                    b"aad:v1"
                )
                .is_err()
        );
        assert!(
            registry
                .decrypt_bytes(
                    &encrypted.key_id,
                    &[1_u8; 3],
                    &encrypted.ciphertext,
                    b"aad:v1"
                )
                .is_err()
        );
        let snapshot = registry.metrics_snapshot();

        assert_eq!(snapshot.decrypt_missing_key_total, 1);
        assert_eq!(snapshot.decrypt_failure_total, 1);
    }
}
