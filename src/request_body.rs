use salvo::{http::ParseError, prelude::Request};
use serde::de::DeserializeOwned;

use crate::error::BackendError;

pub async fn parse_json_limited<T>(
    req: &mut Request,
    max_size: usize,
    invalid_code: &'static str,
    invalid_message: &'static str,
) -> Result<T, BackendError>
where
    T: DeserializeOwned,
{
    req.parse_json_with_max_size::<T>(max_size)
        .await
        .map_err(|error| map_json_parse_error(error, invalid_code, invalid_message))
}

pub async fn parse_optional_json_limited<T>(
    req: &mut Request,
    max_size: usize,
) -> Result<Option<T>, BackendError>
where
    T: DeserializeOwned,
{
    match req.parse_json_with_max_size::<T>(max_size).await {
        Ok(value) => Ok(Some(value)),
        Err(ParseError::PayloadTooLarge) => Err(BackendError::payload_too_large()),
        Err(_) => Ok(None),
    }
}

fn map_json_parse_error(
    error: ParseError,
    invalid_code: &'static str,
    invalid_message: &'static str,
) -> BackendError {
    if matches!(error, ParseError::PayloadTooLarge) {
        BackendError::payload_too_large()
    } else {
        BackendError::bad_request(invalid_code, invalid_message)
    }
}

#[cfg(test)]
mod tests {
    use salvo::{http::StatusCode, prelude::Response, test::ResponseExt, test::TestClient};
    use serde::Deserialize;

    use crate::error::render_error;

    use super::parse_json_limited;

    #[derive(Debug, Deserialize)]
    struct TestPayload {
        value: String,
    }

    #[tokio::test]
    async fn normal_json_within_limit_parses() {
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(r#"{"value":"ok"}"#)
            .build();

        let payload = parse_json_limited::<TestPayload>(
            &mut request,
            64,
            "invalid_test",
            "Could not parse test request.",
        )
        .await
        .unwrap();

        assert_eq!(payload.value, "ok");
    }

    #[tokio::test]
    async fn oversized_json_returns_413_without_echoing_payload() {
        let marker = "payload_secret_marker";
        let body = format!(r#"{{"value":"{marker}{marker}{marker}{marker}"}}"#);
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(body)
            .build();

        let error = parse_json_limited::<TestPayload>(
            &mut request,
            32,
            "invalid_test",
            "Could not parse test request.",
        )
        .await
        .expect_err("oversized JSON should be rejected");

        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), "payload_too_large");
        assert!(!error.safe_message().contains(marker));

        let mut response = Response::default();
        render_error(&mut response, error);
        let rendered = response.take_string().await.unwrap();
        assert!(!rendered.contains(marker));
        assert_eq!(response.status_code.unwrap(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
