use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{model::AccountStatus, profile::ProfileRecord};

#[derive(Deserialize)]
pub(super) struct TicketRequest {
    pub(super) session_token: String,
    pub(super) audience: Option<String>,
    pub(super) requested_capabilities: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(super) struct TicketVerifyRequest {
    pub(super) ticket: Option<String>,
    pub(super) expected_audience: String,
}

#[derive(Deserialize)]
pub(super) struct TicketRevokeRequest {
    pub(super) ticket: String,
}

#[derive(Deserialize)]
pub(super) struct LogoutRequest {
    pub(super) session_token: Option<String>,
}

pub(super) struct ActiveSession {
    pub(super) session_id: Uuid,
    pub(super) account_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) status: AccountStatus,
}

pub(super) struct ActiveTicket {
    pub(super) ticket_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) expires_at: OffsetDateTime,
}

pub(super) struct LogoutSession {
    pub(super) session_id: Uuid,
    pub(super) account_id: Uuid,
    pub(super) profile: ProfileRecord,
    pub(super) revoked: bool,
}
