use salvo::prelude::*;

use crate::{auth, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(Router::with_path(path(WireApiRoute::AuthTicketIssue)).post(auth::request_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthTicketVerify)).post(auth::verify_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthTicketRevoke)).post(auth::revoke_ticket))
        .push(Router::with_path(path(WireApiRoute::AuthLogout)).post(auth::logout))
}
