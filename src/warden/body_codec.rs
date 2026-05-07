use fun_warden_core::{
    WardenAccountBodyShapePlan, WardenBodyCodec, WardenCanonicalBody,
    decode_warden_body_variant as decode_core_warden_body_variant,
};
#[cfg(test)]
use fun_warden_core::{
    WardenEncodedBody, encode_warden_body_variant as encode_core_warden_body_variant,
};

use crate::error::BackendError;

pub(crate) const SUPPORTED_WARDEN_BODY_CODECS: &[WardenBodyCodec] = &[
    WardenBodyCodec::Json,
    WardenBodyCodec::Msgpack,
    WardenBodyCodec::Protobuf,
];

pub(crate) fn is_supported_warden_body_codec(codec: WardenBodyCodec) -> bool {
    SUPPORTED_WARDEN_BODY_CODECS.contains(&codec)
}

pub(crate) fn decode_warden_body_variant(
    codec: WardenBodyCodec,
    body_shape: &WardenAccountBodyShapePlan,
    raw_bytes: &[u8],
) -> Result<WardenCanonicalBody, BackendError> {
    decode_core_warden_body_variant(codec, body_shape, raw_bytes).map_err(|_| invalid_body_shape())
}

#[cfg(test)]
pub(crate) fn encode_warden_body_variant(
    codec: WardenBodyCodec,
    body_shape: &WardenAccountBodyShapePlan,
    canonical: &WardenCanonicalBody,
) -> Result<WardenEncodedBody, BackendError> {
    encode_core_warden_body_variant(codec, body_shape, canonical).map_err(|_| invalid_body_shape())
}

pub(crate) fn invalid_body_shape() -> BackendError {
    BackendError::bad_request(
        "invalid_warden_body_shape",
        "Warden request body shape is invalid.",
    )
}
