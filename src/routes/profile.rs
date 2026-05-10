use salvo::prelude::*;

use crate::{auth, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(Router::with_path(path(WireApiRoute::ProfileMe)).get(auth::profile_me))
        .push(
            Router::with_path(path(WireApiRoute::ProfileCapabilities))
                .get(auth::profile_capabilities),
        )
}
