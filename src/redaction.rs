use serde::Serialize;
use serde_json::Value;

const REDACTED: &str = "<redacted>";
const SECRET_FIELD_NAMES: &[&str] = &[
    "authorization",
    "password",
    "session_token",
    "ticket_token",
    "ticket_id",
];

pub fn redacted_json_string<T>(value: &T) -> Result<String, serde_json::Error>
where
    T: Serialize,
{
    let mut value = serde_json::to_value(value)?;
    redact_json_value(&mut value);
    serde_json::to_string(&value)
}

pub fn redact_json_value(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (field, value) in fields {
                if is_secret_field(field) {
                    *value = Value::String(REDACTED.to_owned());
                } else {
                    redact_json_value(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_json_value(value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn is_secret_field(field: &str) -> bool {
    SECRET_FIELD_NAMES
        .iter()
        .any(|secret_field| field.eq_ignore_ascii_case(secret_field))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{redact_json_value, redacted_json_string};

    #[test]
    fn redacts_secret_field_names_recursively() {
        let mut value = json!({
            "session_token": "session-secret",
            "ticket_token": "ticket-secret",
            "ticket_id": "deprecated-ticket-secret",
            "Authorization": "Bearer raw-token",
            "password": "password-secret",
            "nested": {
                "ticket_token": "nested-ticket-secret",
                "safe": "visible"
            },
            "items": [
                { "password": "array-password-secret" },
                { "label": "kept" }
            ]
        });

        redact_json_value(&mut value);
        let redacted = serde_json::to_string(&value).unwrap();

        for secret in [
            "session-secret",
            "ticket-secret",
            "deprecated-ticket-secret",
            "Bearer raw-token",
            "password-secret",
            "nested-ticket-secret",
            "array-password-secret",
        ] {
            assert!(!redacted.contains(secret));
        }
        assert_eq!(value["nested"]["safe"], "visible");
        assert_eq!(value["items"][1]["label"], "kept");
    }

    #[test]
    fn redacted_json_string_avoids_secret_values() {
        let value = json!({
            "ticket_token": "fun_tkt_log_secret",
            "message": "safe"
        });

        let redacted = redacted_json_string(&value).unwrap();

        assert!(!redacted.contains("fun_tkt_log_secret"));
        assert!(redacted.contains("safe"));
    }

    #[test]
    fn each_known_secret_field_name_is_redacted() {
        // Lock in: every entry in SECRET_FIELD_NAMES gets replaced. If a
        // future refactor renames or drops one, this test forces the rename
        // through here rather than leaving a silent gap.
        let mut value = json!({
            "authorization": "auth-secret",
            "password": "password-secret",
            "session_token": "session-secret",
            "ticket_token": "ticket-secret",
            "ticket_id": "ticket-id-secret",
        });

        redact_json_value(&mut value);
        let rendered = serde_json::to_string(&value).unwrap();

        for marker in [
            "auth-secret",
            "password-secret",
            "session-secret",
            "ticket-secret",
            "ticket-id-secret",
        ] {
            assert!(
                !rendered.contains(marker),
                "expected {marker} to be redacted, got {rendered}"
            );
        }
    }

    #[test]
    fn non_string_values_at_secret_keys_are_replaced_with_redacted_marker() {
        // Lock in: a future refactor must not skip non-string values at a
        // secret key (e.g. raw bytes serialized as a number, a boolean
        // capability flag with a misnamed field).
        let mut value = json!({
            "password": 1234,
            "session_token": true,
            "ticket_token": null,
        });

        redact_json_value(&mut value);

        assert_eq!(value["password"], json!("<redacted>"));
        assert_eq!(value["session_token"], json!("<redacted>"));
        assert_eq!(value["ticket_token"], json!("<redacted>"));
    }

    #[test]
    fn mixed_case_secret_field_names_are_redacted() {
        // Lock in: ASCII case-insensitive match on field names. Bearer tokens
        // and HTTP headers commonly arrive as Authorization / AUTHORIZATION.
        let mut value = json!({
            "AUTHORIZATION": "header-secret-1",
            "Password": "header-secret-2",
            "Session_Token": "header-secret-3",
        });

        redact_json_value(&mut value);
        let rendered = serde_json::to_string(&value).unwrap();

        for marker in ["header-secret-1", "header-secret-2", "header-secret-3"] {
            assert!(!rendered.contains(marker));
        }
    }

    #[test]
    fn deeply_nested_secret_values_are_redacted_at_every_level() {
        let mut value = json!({
            "outer": {
                "middle": {
                    "inner": {
                        "password": "deep-secret",
                        "label": "kept"
                    },
                    "items": [
                        { "ticket_token": "deep-array-secret" }
                    ]
                }
            }
        });

        redact_json_value(&mut value);
        let rendered = serde_json::to_string(&value).unwrap();

        assert!(!rendered.contains("deep-secret"));
        assert!(!rendered.contains("deep-array-secret"));
        assert!(rendered.contains("kept"));
    }
}
