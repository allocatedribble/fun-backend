use salvo::prelude::*;

use crate::{http, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(Router::with_path(path(WireApiRoute::Health)).get(http::ready))
        .push(Router::with_path(path(WireApiRoute::HealthLive)).get(http::live))
        .push(Router::with_path(path(WireApiRoute::HealthReady)).get(http::ready))
        .push(Router::with_path(path(WireApiRoute::Metrics)).get(http::metrics))
}
