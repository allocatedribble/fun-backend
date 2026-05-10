use salvo::{http::StatusCode, prelude::*};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{code}: {message}")]
    Api {
        status: StatusCode,
        code: &'static str,
        message: &'static str,
        retry_after_seconds: Option<u64>,
    },
    #[error("configuration error: {0}")]
    Config(String),
    #[error("database operation failed")]
    Database(#[from] sqlx::Error),
    #[error("migration failed")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("password operation failed")]
    Password,
}

impl BackendError {
    #[must_use]
    pub const fn bad_request(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::BAD_REQUEST,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn unauthorized(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::UNAUTHORIZED,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn forbidden(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::FORBIDDEN,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn conflict(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::CONFLICT,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn not_found(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::NOT_FOUND,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn rate_limited(retry_after_seconds: u64) -> Self {
        Self::Api {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: "Too many attempts. Try again later.",
            retry_after_seconds: Some(retry_after_seconds),
        }
    }

    #[must_use]
    pub const fn payload_too_large() -> Self {
        Self::Api {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: "Request body is too large.",
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn update_required() -> Self {
        Self::Api {
            status: StatusCode::UPGRADE_REQUIRED,
            code: "update_required",
            message: "Client update is required before protected Warden access.",
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn service_unavailable(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::Api { status, .. } => *status,
            Self::Config(_) | Self::Crypto | Self::Password => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Database(_) | Self::Migration(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Api { code, .. } => code,
            Self::Config(_) => "configuration_error",
            Self::Database(_) | Self::Migration(_) => "database_unavailable",
            Self::Crypto => "crypto_failed",
            Self::Password => "password_verifier_failed",
        }
    }

    #[must_use]
    pub const fn safe_message(&self) -> &'static str {
        match self {
            Self::Api { message, .. } => message,
            Self::Config(_) => "Backend configuration is incomplete.",
            Self::Database(_) | Self::Migration(_) => "The database is unavailable.",
            Self::Crypto => "A protected data operation failed.",
            Self::Password => "Could not prepare the password verifier.",
        }
    }

    #[must_use]
    pub const fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::Api {
                retry_after_seconds,
                ..
            } => *retry_after_seconds,
            Self::Config(_)
            | Self::Database(_)
            | Self::Migration(_)
            | Self::Crypto
            | Self::Password => None,
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u64>,
}

pub fn render_error(res: &mut Response, error: BackendError) {
    let retry_after_seconds = error.retry_after_seconds();
    if let Some(retry_after_seconds) = retry_after_seconds {
        let _ = res.add_header("Retry-After", retry_after_seconds.to_string(), true);
    }
    res.status_code(error.status());
    res.render(Json(ErrorResponse {
        error: error.code(),
        message: error.safe_message(),
        retry_after_seconds,
    }));
}

pub fn render_result<T>(res: &mut Response, result: Result<T, BackendError>)
where
    T: Serialize + Send,
{
    match result {
        Ok(payload) => res.render(Json(payload)),
        Err(error) => render_error(res, error),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use salvo::{http::StatusCode, prelude::Response, test::ResponseExt};

    use super::{BackendError, render_error};

    #[test]
    fn rate_limited_error_carries_retry_after() {
        let error = BackendError::rate_limited(42);

        assert_eq!(error.code(), "rate_limited");
        assert_eq!(error.retry_after_seconds(), Some(42));
    }

    #[test]
    fn retry_after_header_is_present_on_rate_limit_response() {
        let mut response = Response::default();

        render_error(&mut response, BackendError::rate_limited(17));

        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .unwrap()
                .to_str()
                .unwrap(),
            "17"
        );
    }

    #[test]
    fn update_required_uses_stable_client_action_code() {
        let error = BackendError::update_required();

        assert_eq!(error.status(), salvo::http::StatusCode::UPGRADE_REQUIRED);
        assert_eq!(error.code(), "update_required");
        assert_eq!(
            error.safe_message(),
            "Client update is required before protected Warden access."
        );
    }

    #[test]
    fn database_error_safe_message_does_not_leak_sqlx_details() {
        let leak_marker = "secret-database-connection-leak";
        let sqlx_error = sqlx::Error::Io(io::Error::other(leak_marker));
        let error = BackendError::Database(sqlx_error);

        assert_eq!(error.code(), "database_unavailable");
        assert_eq!(error.safe_message(), "The database is unavailable.");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!error.safe_message().contains(leak_marker));
    }

    #[test]
    fn config_error_safe_message_does_not_leak_configuration_string() {
        let leak_marker = "DATABASE_URL=postgres://user:hunter2@host/db";
        let error = BackendError::Config(leak_marker.to_owned());

        assert_eq!(error.code(), "configuration_error");
        assert_eq!(error.safe_message(), "Backend configuration is incomplete.");
        assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!error.safe_message().contains("hunter2"));
        assert!(!error.safe_message().contains("DATABASE_URL"));
    }

    #[test]
    fn crypto_and_password_errors_emit_stable_codes_and_safe_messages() {
        assert_eq!(BackendError::Crypto.code(), "crypto_failed");
        assert_eq!(
            BackendError::Crypto.safe_message(),
            "A protected data operation failed."
        );
        assert_eq!(
            BackendError::Crypto.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        assert_eq!(BackendError::Password.code(), "password_verifier_failed");
        assert_eq!(
            BackendError::Password.safe_message(),
            "Could not prepare the password verifier."
        );
        assert_eq!(
            BackendError::Password.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[tokio::test]
    async fn rendered_database_error_response_omits_source_chain_and_internal_marker() {
        let leak_marker = "rendered-internal-leak-marker";
        let sqlx_error = sqlx::Error::Io(io::Error::other(leak_marker));
        let error = BackendError::Database(sqlx_error);

        let mut response = Response::default();
        render_error(&mut response, error);
        let rendered = response.take_string().await.unwrap();

        assert_eq!(
            response.status_code.unwrap(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(rendered.contains("\"error\""));
        assert!(rendered.contains("\"message\""));
        assert!(!rendered.contains(leak_marker));
        assert!(!rendered.contains("\"source\""));
        assert!(!rendered.contains("\"cause\""));
        assert!(!rendered.contains("\"backtrace\""));
    }

    #[tokio::test]
    async fn rendered_api_error_without_retry_after_omits_field() {
        let mut response = Response::default();
        render_error(
            &mut response,
            BackendError::bad_request("invalid_email", "Email is not valid."),
        );
        let rendered = response.take_string().await.unwrap();

        assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
        assert!(rendered.contains("\"error\":\"invalid_email\""));
        assert!(!rendered.contains("retry_after_seconds"));
    }
}
