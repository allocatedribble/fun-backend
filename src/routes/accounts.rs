use salvo::prelude::*;

use crate::{accounts, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(
        Router::with_path(path(WireApiRoute::AccountRegister)).post(accounts::register_account),
    )
    .push(Router::with_path(path(WireApiRoute::AccountVerifyEmail)).post(accounts::verify_email))
    .push(Router::with_path(path(WireApiRoute::AccountLogin)).post(accounts::login_account))
}
