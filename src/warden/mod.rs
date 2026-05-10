pub mod admin;
pub(crate) mod admin_revocation;
pub mod artifacts;
pub mod attest;
pub mod audit;
pub(crate) mod body_codec;
pub mod challenge;
pub mod device_subjects;
pub(crate) mod equivalence_report;
pub mod policy;
pub(crate) mod postgres_store;
pub mod repository;
pub(crate) mod route_manifest;
pub(crate) mod route_verify;
pub(crate) mod runtime_evidence;
pub(crate) mod stores;
pub(crate) mod variant_catalog;
pub mod variant_service;
pub(crate) mod variant_ticket;
pub(crate) mod vm_program_bundle;
pub(crate) mod vm_program_unlock;

use crate::error::BackendError;

pub(crate) const DEFAULT_ADMIN_LIMIT: i64 = 50;
pub(crate) const MAX_ADMIN_LIMIT: i64 = 100;

pub(crate) fn clamp_limit(limit: Option<i64>) -> i64 {
    limit
        .unwrap_or(DEFAULT_ADMIN_LIMIT)
        .clamp(1, MAX_ADMIN_LIMIT)
}

pub(crate) fn parse_uuid(value: &str, code: &'static str) -> Result<uuid::Uuid, BackendError> {
    value
        .parse()
        .map_err(|_| BackendError::bad_request(code, "Identifier is not a valid UUID."))
}

pub(crate) fn path_uuid(
    req: &salvo::Request,
    name: &'static str,
    code: &'static str,
) -> Result<uuid::Uuid, BackendError> {
    let value = req
        .param::<String>(name)
        .ok_or_else(|| BackendError::bad_request(code, "Missing path identifier."))?;
    parse_uuid(&value, code)
}

pub(crate) fn decode_digest_hex(value: &str) -> Result<[u8; 32], BackendError> {
    let value = value.trim();
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BackendError::bad_request(
            "invalid_digest",
            "Digest values must be 32-byte lowercase or uppercase hex.",
        ));
    }
    let mut output = [0_u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
    }
    Ok(output)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub(crate) fn digest_prefix(bytes: &[u8]) -> String {
    let hex = encode_hex(bytes);
    hex.chars().take(12).collect()
}

fn hex_nibble(byte: u8) -> Result<u8, BackendError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(BackendError::bad_request(
            "invalid_digest",
            "Digest values must be hex.",
        )),
    }
}
