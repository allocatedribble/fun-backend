use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{model::AccountStatus, profile::ProfileRecord};

#[derive(Deserialize)]
pub(crate) struct TicketRequest {
    pub(crate) session_token: String,
    pub(crate) audience: Option<String>,
    pub(crate) requested_capabilities: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(crate) struct TicketVerifyRequest {
    pub(crate) ticket: Option<String>,
    pub(crate) expected_audience: String,
}

#[derive(Deserialize)]
pub(crate) struct TicketRevokeRequest {
    pub(crate) ticket: String,
}

#[derive(Deserialize)]
pub(crate) struct LogoutRequest {
    pub(crate) session_token: Option<String>,
}

pub(crate) struct ActiveSession {
    pub(super) session_id: Uuid,
    pub(super) account_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) status: AccountStatus,
}

pub(crate) struct ActiveTicket {
    pub(super) ticket_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) expires_at: OffsetDateTime,
}

pub(crate) struct LogoutSession {
    pub(super) session_id: Uuid,
    pub(super) account_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) revoked: bool,
}
