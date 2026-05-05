use salvo::{http::StatusCode, prelude::*};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("{code}: {message}")]
    Api {
        status: StatusCode,
        code: &'static str,
        message: &'static str,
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
        }
    }

    #[must_use]
    pub const fn unauthorized(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::UNAUTHORIZED,
            code,
            message,
        }
    }

    #[must_use]
    pub const fn forbidden(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::FORBIDDEN,
            code,
            message,
        }
    }

    #[must_use]
    pub const fn conflict(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::CONFLICT,
            code,
            message,
        }
    }

    #[must_use]
    pub const fn too_many_requests(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::TOO_MANY_REQUESTS,
            code,
            message,
        }
    }

    #[must_use]
    pub const fn service_unavailable(code: &'static str, message: &'static str) -> Self {
        Self::Api {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message,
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
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
    message: &'static str,
}

pub fn render_error(res: &mut Response, error: BackendError) {
    res.status_code(error.status());
    res.render(Json(ErrorResponse {
        error: error.code(),
        message: error.safe_message(),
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
