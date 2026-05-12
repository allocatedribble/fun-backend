use salvo::prelude::*;
use secrecy::SecretString;

use crate::{
    error::{BackendError, render_result},
    http::state_from_depot,
    model::AuthAudience,
    request_body::{parse_json_limited, parse_optional_json_limited},
};

use super::{
    service::{
        authenticate_bearer, logout_inner, profile_capabilities_inner, request_ticket_inner,
        revoke_ticket_inner, verify_ticket_inner,
    },
    types::{LogoutRequest, TicketRequest, TicketRevokeRequest, TicketVerifyRequest},
};

#[handler]
pub async fn request_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket request.",
        )
        .await?;
        let result = request_ticket_inner(state, &client, payload).await;
        state.metrics.record_ticket_issue_result(result.is_ok());
        result
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn verify_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketVerifyRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket verification request.",
        )
        .await?;
        let ticket = match payload.ticket {
            Some(ticket) => SecretString::from(ticket),
            None => bearer_token(req)?,
        };
        let audience = payload
            .expected_audience
            .parse::<AuthAudience>()
            .map_err(|_| {
                BackendError::bad_request("invalid_audience", "Audience is not supported.")
            })?;
        verify_ticket_inner(state, &client, &ticket, audience).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn revoke_ticket(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let client = state.rate_limiter.client_identity(req);
        let payload = parse_json_limited::<TicketRevokeRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket revoke request.",
        )
        .await?;
        revoke_ticket_inner(
            state,
            &client,
            SecretString::from(payload.ticket),
            Some(req),
        )
        .await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn logout(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let payload = parse_optional_json_limited::<LogoutRequest>(
            req,
            state.config.request_body_limits.max_json_body_bytes(),
        )
        .await?;
        let token = match payload.and_then(|payload| payload.session_token) {
            Some(token) => SecretString::from(token),
            None => bearer_token(req)?,
        };
        logout_inner(state, &token, Some(req)).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn profile_me(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let token = bearer_token(req)?;
        authenticate_bearer(state, Some(req), &token).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn profile_capabilities(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let token = bearer_token(req)?;
        profile_capabilities_inner(state, &token, Some(req)).await
    }
    .await;
    render_result(res, result);
}

fn bearer_token(req: &Request) -> Result<SecretString, BackendError> {
    let value = req
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| BackendError::unauthorized("session_required", "Missing bearer token."))?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next();
    let token = parts.next();
    if scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
        && token.is_some_and(|token| !token.is_empty())
        && parts.next().is_none()
    {
        return Ok(SecretString::from(token.unwrap().to_owned()));
    }
    Err(BackendError::unauthorized(
        "session_required",
        "Authorization must use a single bearer token.",
    ))
}
