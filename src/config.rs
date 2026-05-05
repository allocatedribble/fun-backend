use std::{collections::BTreeMap, env, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD};
use url::{Host, Url};

use crate::error::BackendError;

const KEY_BYTES: usize = 32;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    pub database_url: String,
    pub token_hash_key: [u8; KEY_BYTES],
    pub email_lookup_key: [u8; KEY_BYTES],
    pub warden_lookup_key: [u8; KEY_BYTES],
    pub data_keys: BTreeMap<String, [u8; KEY_BYTES]>,
    pub active_data_key_id: String,
    pub dev_return_verification_token: bool,
    pub dev_grant_local_operator_on_register: bool,
}

impl Config {
    pub fn from_env() -> Result<Self, BackendError> {
        let bind_addr = env::var("FUN_BACKEND_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:8787".to_owned())
            .parse()
            .map_err(|_| BackendError::Config("FUN_BACKEND_ADDR must be host:port.".to_owned()))?;
        let public_base_url = env::var("FUN_BACKEND_PUBLIC_BASE_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:8787".to_owned());
        let database_url = required_env("DATABASE_URL")?;
        let token_hash_key = decode_key("FUN_BACKEND_TOKEN_HASH_KEY_BASE64")?;
        let email_lookup_key = decode_key("FUN_BACKEND_EMAIL_LOOKUP_KEY_BASE64")?;
        let warden_lookup_key = decode_key("FUN_BACKEND_WARDEN_LOOKUP_KEY_BASE64")?;
        let active_data_key_id =
            env::var("FUN_BACKEND_ACTIVE_DATA_KEY_ID").unwrap_or_else(|_| "v1".to_owned());
        let active_key_var = format!(
            "FUN_BACKEND_DATA_KEY_{}_BASE64",
            active_data_key_id.to_ascii_uppercase()
        );
        let mut data_keys = BTreeMap::new();
        data_keys.insert(active_data_key_id.clone(), decode_key(&active_key_var)?);
        let dev_return_verification_token =
            env::var("FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN").is_ok_and(|value| value == "1");
        let dev_grant_local_operator_on_register =
            env::var("FUN_BACKEND_DEV_GRANT_LOCAL_OPERATOR_ON_REGISTER")
                .is_ok_and(|value| value == "1");

        validate_production_guards(
            bind_addr,
            &public_base_url,
            dev_return_verification_token,
            dev_grant_local_operator_on_register,
        )?;

        Ok(Self {
            bind_addr,
            public_base_url,
            database_url,
            token_hash_key,
            email_lookup_key,
            warden_lookup_key,
            data_keys,
            active_data_key_id,
            dev_return_verification_token,
            dev_grant_local_operator_on_register,
        })
    }
}

fn validate_production_guards(
    bind_addr: SocketAddr,
    public_base_url: &str,
    dev_return_verification_token: bool,
    dev_grant_local_operator_on_register: bool,
) -> Result<(), BackendError> {
    let loopback_bind = bind_addr.ip().is_loopback();
    let loopback_public_url = public_url_is_loopback(public_base_url);
    if dev_return_verification_token && (!loopback_bind || !loopback_public_url) {
        return Err(BackendError::Config(
            "FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN requires loopback bind and loopback public base URL."
                .to_owned(),
        ));
    }
    if dev_grant_local_operator_on_register && (!loopback_bind || !loopback_public_url) {
        return Err(BackendError::Config(
            "FUN_BACKEND_DEV_GRANT_LOCAL_OPERATOR_ON_REGISTER requires loopback bind and loopback public base URL."
                .to_owned(),
        ));
    }
    if !loopback_bind && !public_base_url.trim_start().starts_with("https://") {
        return Err(BackendError::Config(
            "FUN_BACKEND_PUBLIC_BASE_URL must be HTTPS when FUN_BACKEND_ADDR binds a non-loopback address."
                .to_owned(),
        ));
    }
    Ok(())
}

fn public_url_is_loopback(public_base_url: &str) -> bool {
    let Ok(url) = Url::parse(public_base_url.trim()) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.host() {
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn required_env(name: &str) -> Result<String, BackendError> {
    env::var(name).map_err(|_| BackendError::Config(format!("{name} is required.")))
}

fn decode_key(name: &str) -> Result<[u8; KEY_BYTES], BackendError> {
    let encoded = required_env(name)?;
    let decoded = STANDARD
        .decode(encoded.as_bytes())
        .map_err(|_| BackendError::Config(format!("{name} must be base64.")))?;
    decoded
        .try_into()
        .map_err(|_| BackendError::Config(format!("{name} must decode to 32 bytes.")))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use base64::{Engine, engine::general_purpose::STANDARD};

    use super::{public_url_is_loopback, validate_production_guards};

    #[test]
    fn fake_dev_keys_are_32_bytes() {
        for encoded in [
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
            "ZnVuLXdhcmRlbi1kZXYtbG9va3VwLWtleS0wMDAwMDE=",
            "ZnVuLWJhY2tlbmQtZGV2LWRhdGEta2V5LTAwMDAwMDE=",
        ] {
            assert_eq!(STANDARD.decode(encoded).unwrap().len(), 32);
        }
    }

    #[test]
    fn production_guards_reject_dev_token_on_public_url() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        assert!(
            validate_production_guards(bind_addr, "https://backend.example.test", true, false)
                .is_err()
        );
        assert!(
            validate_production_guards(bind_addr, "http://127.0.0.1:8787", true, false).is_ok()
        );
    }

    #[test]
    fn production_guards_reject_dev_local_operator_registration_grant_on_public_url() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);

        assert!(
            validate_production_guards(bind_addr, "https://backend.example.test", false, true,)
                .is_err()
        );
    }

    #[test]
    fn loopback_allows_dev_local_operator_registration_grant() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);

        assert!(
            validate_production_guards(bind_addr, "http://127.0.0.1:8787", false, true).is_ok()
        );
    }

    #[test]
    fn loopback_public_url_detection_parses_exact_hosts() {
        for value in [
            "http://127.0.0.1:8787",
            "https://127.0.0.1",
            "http://[::1]:8787",
            "https://localhost",
        ] {
            assert!(public_url_is_loopback(value), "{value} should be loopback");
        }

        for value in [
            "http://127.0.0.1.evil.test",
            "http://localhost.evil.test",
            "http://localhost@evil.test",
            "file://localhost/tmp",
            "not a url",
        ] {
            assert!(
                !public_url_is_loopback(value),
                "{value} should not be loopback"
            );
        }
    }

    #[test]
    fn production_guards_require_https_for_public_bind() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787);

        assert!(
            validate_production_guards(bind_addr, "http://backend.example.test", false, false)
                .is_err()
        );
        assert!(
            validate_production_guards(bind_addr, "https://backend.example.test", false, false)
                .is_ok()
        );
    }
}
