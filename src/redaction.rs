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
}
