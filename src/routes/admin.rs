use salvo::prelude::*;

use crate::{admin_roles, wire_api::WireApiRoute};

pub fn register(api: Router, path: impl Fn(WireApiRoute) -> &'static str + Copy) -> Router {
    api.push(
        Router::with_path(path(WireApiRoute::AdminUserRoleGrant))
            .post(admin_roles::grant_user_role),
    )
    .push(
        Router::with_path(path(WireApiRoute::AdminUserRoleRevoke))
            .delete(admin_roles::revoke_user_role),
    )
}
