use std::{collections::BTreeMap, sync::Arc};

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
        let key = self.keys.get(key_id).ok_or(BackendError::Crypto)?;
        if nonce.len() != 12 {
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
            .map_err(|_| BackendError::Crypto)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use crate::{
        config::{Config, RegistrationDefaultRole},
        crypto::CryptoRegistry,
        passwords::PasswordWorkConfig,
        rate_limit::AbuseRateLimiterConfig,
    };

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        value: String,
    }

    fn registry() -> CryptoRegistry {
        let mut data_keys = BTreeMap::new();
        data_keys.insert("v1".to_owned(), *b"0123456789abcdef0123456789abcdef");
        CryptoRegistry::from_config(&Config {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "http://127.0.0.1:0".to_owned(),
            database_url: "postgres://unused".to_owned(),
            token_hash_key: *b"0123456789abcdef0123456789abcdef",
            email_lookup_key: *b"fedcba9876543210fedcba9876543210",
            warden_lookup_key: *b"fun-warden-dev-lookup-key-000001",
            data_keys,
            active_data_key_id: "v1".to_owned(),
            dev_return_verification_token: false,
            registration_default_role: RegistrationDefaultRole::None,
            password_work: PasswordWorkConfig::test_fast(),
            rate_limiter: AbuseRateLimiterConfig::test_in_memory(),
        })
    }

    #[test]
    fn encrypted_json_round_trips_and_binds_aad() {
        let registry = registry();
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
}
