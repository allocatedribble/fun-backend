use salvo::{http::ParseError, prelude::Request};
use serde::de::DeserializeOwned;

use crate::error::BackendError;
use fun_warden_core::WardenEncodedBody;

#[derive(Debug, Clone)]
pub struct CanonicalJsonPayload {
    bytes: Vec<u8>,
}

pub fn install_canonical_json_payload(req: &mut Request, bytes: Vec<u8>) {
    req.extensions_mut().insert(CanonicalJsonPayload { bytes });
}

pub fn install_warden_encoded_body(req: &mut Request, body: WardenEncodedBody) {
    req.extensions_mut().insert(body);
}

pub async fn parse_json_limited<T>(
    req: &mut Request,
    max_size: usize,
    invalid_code: &'static str,
    invalid_message: &'static str,
) -> Result<T, BackendError>
where
    T: DeserializeOwned,
{
    if let Some(payload) = req.extensions().get::<CanonicalJsonPayload>() {
        if payload.bytes.len() > max_size {
            return Err(BackendError::payload_too_large());
        }
        return serde_json::from_slice::<T>(&payload.bytes)
            .map_err(|_| BackendError::bad_request(invalid_code, invalid_message));
    }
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
    if let Some(payload) = req.extensions().get::<CanonicalJsonPayload>() {
        if payload.bytes.len() > max_size {
            return Err(BackendError::payload_too_large());
        }
        return serde_json::from_slice::<T>(&payload.bytes)
            .map(Some)
            .map_err(|_| {
                BackendError::bad_request("invalid_json", "Could not parse request body.")
            });
    }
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

    use super::{install_canonical_json_payload, parse_json_limited};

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

    #[tokio::test]
    async fn canonical_json_extension_overrides_wire_body() {
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(r#"{"value":"wire"}"#)
            .build();
        install_canonical_json_payload(&mut request, br#"{"value":"canonical"}"#.to_vec());

        let payload = parse_json_limited::<TestPayload>(
            &mut request,
            64,
            "invalid_test",
            "Could not parse test request.",
        )
        .await
        .unwrap();

        assert_eq!(payload.value, "canonical");
    }

    #[tokio::test]
    async fn oversized_canonical_json_extension_returns_413() {
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(r#"{"value":"wire"}"#)
            .build();
        install_canonical_json_payload(
            &mut request,
            br#"{"value":"canonical-payload-exceeds-test-limit"}"#.to_vec(),
        );

        let error = parse_json_limited::<TestPayload>(
            &mut request,
            16,
            "invalid_test",
            "Could not parse test request.",
        )
        .await
        .expect_err("oversized canonical JSON should be rejected");

        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), "payload_too_large");
    }

    #[tokio::test]
    async fn malformed_json_returns_invalid_code_without_echoing_payload() {
        // Lock in: a future refactor of error mapping must not relax the
        // bad-request path into echoing attacker-controlled payload bytes.
        let leak_marker = "malformed-payload-leak-marker";
        let body = format!(r#"{{"value":{leak_marker}"unterminated"#);
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(body)
            .build();

        let error = parse_json_limited::<TestPayload>(
            &mut request,
            1024,
            "invalid_test",
            "Could not parse test request.",
        )
        .await
        .expect_err("malformed JSON should be rejected");

        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error.code(), "invalid_test");
        assert!(!error.safe_message().contains(leak_marker));

        let mut response = Response::default();
        render_error(&mut response, error);
        let rendered = response.take_string().await.unwrap();
        assert!(!rendered.contains(leak_marker));
    }

    #[tokio::test]
    async fn parse_optional_json_limited_rejects_oversized_canonical_payload() {
        use super::parse_optional_json_limited;

        let leak_marker = "optional-payload-leak-marker";
        let body = format!(r#"{{"value":"{leak_marker}{leak_marker}"}}"#);
        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(r#"{"value":"wire"}"#)
            .build();
        install_canonical_json_payload(&mut request, body.into_bytes());

        let error = parse_optional_json_limited::<TestPayload>(&mut request, 16)
            .await
            .expect_err("oversized canonical optional JSON should be rejected");

        assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code(), "payload_too_large");
        assert!(!error.safe_message().contains(leak_marker));
    }

    #[tokio::test]
    async fn parse_optional_json_limited_returns_none_on_malformed_wire_body() {
        // Lock in: optional parse swallows non-PayloadTooLarge ParseError
        // variants and returns Ok(None). The bad-request path is reserved
        // for the canonical-extension branch; wire-body malformed input
        // is treated as "not present" so callers can apply their own
        // missing-field policy without leaking parser internals.
        use super::parse_optional_json_limited;

        let mut request = TestClient::post("http://127.0.0.1/test")
            .raw_json(r#"{"value":}"#)
            .build();

        let parsed = parse_optional_json_limited::<TestPayload>(&mut request, 1024)
            .await
            .expect("optional parse must not surface a malformed-wire error");

        assert!(parsed.is_none());
    }
}
