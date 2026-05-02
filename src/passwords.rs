use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use secrecy::{ExposeSecret, SecretString};

use crate::error::BackendError;

#[derive(Debug, Clone, Default)]
pub struct PasswordService;

impl PasswordService {
    pub fn hash(&self, password: &SecretString) -> Result<String, BackendError> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| BackendError::Password)
    }

    pub fn verify(&self, password: &SecretString, verifier: &str) -> bool {
        let Ok(parsed_hash) = PasswordHash::new(verifier) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.expose_secret().as_bytes(), &parsed_hash)
            .is_ok()
    }

    #[must_use]
    pub fn needs_rehash(&self, verifier: &str, flagged: bool) -> bool {
        flagged || !verifier.starts_with("$argon2id$")
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::PasswordService;

    #[test]
    fn argon2id_hashes_verify_and_do_not_match_plaintext() {
        let service = PasswordService;
        let password = SecretString::from("correct horse battery staple");
        let hash = service.hash(&password).unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert_ne!(hash, "correct horse battery staple");
        assert!(service.verify(&password, &hash));
        assert!(!service.verify(&SecretString::from("wrong password"), &hash));
    }

    #[test]
    fn legacy_or_flagged_hashes_need_rehash() {
        let service = PasswordService;
        assert!(service.needs_rehash("fun-backend-v1:legacy-sha256", false));
        assert!(service.needs_rehash("$argon2id$v=19$m=1,t=1,p=1$abc$def", true));
    }
}
