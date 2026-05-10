use std::str::FromStr;

use email_address::EmailAddress;
use secrecy::SecretString;
use zeroize::Zeroize;

use crate::{
    error::BackendError,
    model::{AuthAudience, AuthCapability},
};

#[derive(Debug, Clone)]
pub struct ValidatedEmail {
    canonical: String,
}

impl ValidatedEmail {
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    #[must_use]
    pub fn redacted(&self) -> String {
        let Some((local, domain)) = self.canonical.split_once('@') else {
            return "<redacted-email>".to_owned();
        };
        let prefix = local.chars().next().unwrap_or('*');
        format!("{prefix}***@{domain}")
    }
}

pub fn validate_email(value: &str) -> Result<ValidatedEmail, BackendError> {
    let canonical = value.trim().to_ascii_lowercase();
    if canonical.is_empty()
        || canonical.len() > 254
        || canonical.chars().any(|ch| ch.is_control())
        || !EmailAddress::is_valid(&canonical)
    {
        return Err(BackendError::bad_request(
            "invalid_email",
            "Email is not valid.",
        ));
    }
    Ok(ValidatedEmail { canonical })
}

pub fn validate_password(value: String) -> Result<SecretString, BackendError> {
    let byte_len = value.len();
    if byte_len < 12 {
        return Err(BackendError::bad_request(
            "invalid_password",
            "Password must be at least 12 characters.",
        ));
    }
    if byte_len > 1024 {
        return Err(BackendError::bad_request(
            "invalid_password",
            "Password is too long.",
        ));
    }
    Ok(SecretString::from(value))
}

pub fn validate_display_name(
    value: Option<String>,
    fallback: &str,
) -> Result<String, BackendError> {
    let mut candidate = value.unwrap_or_else(|| fallback.to_owned());
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > 64
        || trimmed.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{202A}'
                        | '\u{202B}'
                        | '\u{202C}'
                        | '\u{202D}'
                        | '\u{202E}'
                        | '\u{2066}'
                        | '\u{2067}'
                        | '\u{2068}'
                        | '\u{2069}'
                )
        })
    {
        candidate.zeroize();
        return Err(BackendError::bad_request(
            "invalid_display_name",
            "Display name is not valid.",
        ));
    }
    let validated = trimmed.to_owned();
    candidate.zeroize();
    Ok(validated)
}

pub fn validate_audience(value: Option<String>) -> Result<AuthAudience, BackendError> {
    match value {
        Some(value) => AuthAudience::from_str(value.as_str()).map_err(|_| {
            BackendError::bad_request("invalid_audience", "Audience is not supported.")
        }),
        None => Ok(AuthAudience::FunEditor),
    }
}

pub fn validate_capabilities(
    values: Option<Vec<String>>,
) -> Result<Vec<AuthCapability>, BackendError> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    values
        .into_iter()
        .map(|value| {
            AuthCapability::from_str(value.as_str()).map_err(|_| {
                BackendError::bad_request("invalid_capability", "Capability is not supported.")
            })
        })
        .collect()
}

pub fn fallback_display_name(email: &ValidatedEmail) -> String {
    email
        .canonical()
        .split('@')
        .next()
        .filter(|local| !local.is_empty())
        .unwrap_or("Fun Operator")
        .chars()
        .map(|ch| match ch {
            '.' | '_' | '-' => ' ',
            _ => ch,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::model::{AuthAudience, AuthCapability};

    use super::{
        fallback_display_name, validate_audience, validate_capabilities, validate_display_name,
        validate_email,
    };

    #[test]
    fn emails_trim_and_canonicalize() {
        let email = validate_email(" Operator@FUN.Local ").unwrap();
        assert_eq!(email.canonical(), "operator@fun.local");
        assert_eq!(email.redacted(), "o***@fun.local");
        assert_eq!(fallback_display_name(&email), "operator");
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        assert!(validate_email("not an email").is_err());
        assert!(validate_display_name(Some("\u{202E}name".to_owned()), "fallback").is_err());
        assert!(validate_audience(Some("arbitrary".to_owned())).is_err());
        assert!(validate_capabilities(Some(vec!["unknown".to_owned()])).is_err());
    }

    #[test]
    fn audience_and_capability_values_parse() {
        assert_eq!(
            validate_audience(Some("fun_editor".to_owned())).unwrap(),
            AuthAudience::FunEditor
        );
        assert_eq!(
            validate_capabilities(Some(vec!["read_entities".to_owned()])).unwrap(),
            vec![AuthCapability::ReadEntities]
        );
    }

    #[test]
    fn validate_password_enforces_inclusive_length_bounds() {
        use super::validate_password;

        // 11 chars: below minimum 12.
        assert!(validate_password("a".repeat(11)).is_err());

        // Exactly 12 chars: minimum allowed.
        assert!(validate_password("a".repeat(12)).is_ok());

        // Exactly 1024 chars: maximum allowed.
        assert!(validate_password("a".repeat(1024)).is_ok());

        // 1025 chars: above maximum.
        assert!(validate_password("a".repeat(1025)).is_err());
    }

    #[test]
    fn validate_email_rejects_oversized_address() {
        // RFC 5321 caps a path at 254 octets including the angle brackets;
        // validate_email rejects anything longer than 254 unconditionally.
        let oversized = format!("{}@example.com", "a".repeat(250));
        assert!(validate_email(&oversized).is_err());
    }

    #[test]
    fn validate_display_name_rejects_oversized_name() {
        // 65 graphemes exceeds the 64 char cap.
        let oversized = "x".repeat(65);
        assert!(validate_display_name(Some(oversized), "fb").is_err());
    }

    #[test]
    fn validation_errors_do_not_echo_user_input_through_safe_message() {
        // Lock in: error.safe_message() must always be a stable static string
        // so that a future refactor never accidentally embeds user-controlled
        // bytes into the public error rendering.
        let leak_marker = "leakable-validation-input-marker";

        let suspect_email = format!("{leak_marker}@<>?{leak_marker}");
        let error = validate_email(&suspect_email).expect_err("invalid email rejected");
        assert!(!error.safe_message().contains(leak_marker));
        assert_eq!(error.code(), "invalid_email");

        let oversized_name = format!("{leak_marker}{}", "x".repeat(200));
        let error =
            validate_display_name(Some(oversized_name), "fb").expect_err("oversized rejected");
        assert!(!error.safe_message().contains(leak_marker));
        assert_eq!(error.code(), "invalid_display_name");

        // Choose a marker shorter than the 12-char minimum so validate_password
        // rejects on length and we can assert the marker isn't echoed.
        let short_marker = "lkmkr12";
        let error =
            super::validate_password(short_marker.to_owned()).expect_err("short password rejected");
        assert!(!error.safe_message().contains(short_marker));
        assert_eq!(error.code(), "invalid_password");
    }

    #[test]
    fn redacted_email_keeps_only_first_local_char_and_domain() {
        // Lock in: validate_email -> ValidatedEmail::redacted shape. Any
        // refactor of the redaction pattern must preserve "x***@domain"
        // because logs and audit events depend on the shape.
        let email = validate_email("operator@fun.local").unwrap();
        assert_eq!(email.redacted(), "o***@fun.local");

        let single = validate_email("a@b.co").unwrap();
        assert_eq!(single.redacted(), "a***@b.co");
    }
}
