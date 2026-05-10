use salvo::prelude::*;

use crate::{wire_api, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(
        Router::with_path(path(WireApiRoute::WardenWireRoutes))
            .get(wire_api::issue_warden_wire_routes),
    )
}
