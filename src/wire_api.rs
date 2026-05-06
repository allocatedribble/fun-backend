use std::collections::BTreeMap;

use salvo::prelude::*;
use serde::Serialize;

use crate::{
    authorization::{AssignableRole, require_backend_role},
    error::{BackendError, render_result},
    http::state_from_depot,
};

#[derive(Debug, Clone, Copy)]
pub struct WardenWireVariantSpec {
    pub id: &'static str,
    pub paths: &'static [(WireApiRoute, &'static str)],
}

impl WardenWireVariantSpec {
    #[must_use]
    pub fn path(&self, route: WireApiRoute) -> Option<&'static str> {
        self.paths
            .iter()
            .find_map(|(candidate, path)| (*candidate == route).then_some(*path))
    }
}

macro_rules! define_wire_api_routes {
    (
        $(
            $route:ident => {
                ts: $ts:literal,
                readable: $readable:literal,
                public: $public:literal,
                admin: $admin:literal,
                warden: $warden:literal
            }
        ),+ $(,)?
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum WireApiRoute {
            $($route),+
        }

        const ALL_WIRE_API_ROUTES: &[WireApiRoute] = &[
            $(WireApiRoute::$route),+
        ];

        #[must_use]
        pub const fn readable_path(route: WireApiRoute) -> &'static str {
            match route {
                $(WireApiRoute::$route => $readable),+
            }
        }

        #[must_use]
        pub const fn public_path(route: WireApiRoute) -> &'static str {
            match route {
                $(WireApiRoute::$route => $public),+
            }
        }

        #[must_use]
        pub const fn route_ts_key(route: WireApiRoute) -> &'static str {
            match route {
                $(WireApiRoute::$route => $ts),+
            }
        }

        #[must_use]
        pub const fn is_warden_variant_route(route: WireApiRoute) -> bool {
            match route {
                $(WireApiRoute::$route => $warden),+
            }
        }

        #[must_use]
        #[cfg(test)]
        pub const fn is_admin_route(route: WireApiRoute) -> bool {
            match route {
                $(WireApiRoute::$route => $admin),+
            }
        }
    };
}

macro_rules! define_warden_wire_release {
    (
        release: $release:literal,
        default_variant: $default_variant:literal,
        variants: [
            $(
                {
                    id: $variant_id:literal,
                    paths: {
                        $($route:ident => $path:literal),+ $(,)?
                    }
                }
            ),+ $(,)?
        ],
        admin_prefixes: [
            $($admin_prefix:literal),+ $(,)?
        ] $(,)?
    ) => {
        pub const WARDEN_WIRE_RELEASE_ID: &str = $release;
        pub const DEFAULT_WARDEN_WIRE_VARIANT_ID: &str = $default_variant;
        pub static WARDEN_WIRE_VARIANTS: &[WardenWireVariantSpec] = &[
            $(
                WardenWireVariantSpec {
                    id: $variant_id,
                    paths: &[
                        $((WireApiRoute::$route, $path)),+
                    ],
                }
            ),+
        ];
        static ADMIN_WIRE_PATH_PREFIXES: &[&str] = &[
            $($admin_prefix),+
        ];
    };
}

include!("wire_api_generated.rs");

#[must_use]
pub fn warden_wire_variants() -> &'static [WardenWireVariantSpec] {
    WARDEN_WIRE_VARIANTS
}

#[must_use]
pub fn default_warden_wire_variant() -> &'static WardenWireVariantSpec {
    WARDEN_WIRE_VARIANTS
        .iter()
        .find(|variant| variant.id == DEFAULT_WARDEN_WIRE_VARIANT_ID)
        .unwrap_or(&WARDEN_WIRE_VARIANTS[0])
}

#[handler]
pub async fn issue_warden_wire_routes(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let _actor = require_backend_role(state, req, AssignableRole::Developer).await?;
        Ok::<_, BackendError>(default_warden_wire_route_map())
    }
    .await;
    render_result(res, result);
}

#[derive(Debug, Serialize)]
pub struct WardenWireRouteMapResponse {
    pub release_id: &'static str,
    pub routes: BTreeMap<&'static str, String>,
}

#[must_use]
fn default_warden_wire_route_map() -> WardenWireRouteMapResponse {
    let variant = default_warden_wire_variant();
    let mut routes = BTreeMap::new();
    for route in ALL_WIRE_API_ROUTES
        .iter()
        .copied()
        .filter(|route| is_warden_variant_route(*route))
    {
        if let Some(path) = variant.path(route) {
            routes.insert(route_ts_key(route), format!("/{path}"));
        }
    }
    WardenWireRouteMapResponse {
        release_id: WARDEN_WIRE_RELEASE_ID,
        routes,
    }
}

#[must_use]
pub fn warden_variant_path(route: WireApiRoute, variant_id: &str) -> Option<&'static str> {
    WARDEN_WIRE_VARIANTS
        .iter()
        .find(|variant| variant.id == variant_id)
        .and_then(|variant| variant.path(route))
}

#[must_use]
pub fn is_admin_wire_path(path: &str) -> bool {
    let normalized = path.trim_matches('/');
    let first_segment = normalized.split('/').next().unwrap_or_default();
    ADMIN_WIRE_PATH_PREFIXES
        .binary_search(&first_segment)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        ALL_WIRE_API_ROUTES, DEFAULT_WARDEN_WIRE_VARIANT_ID, WARDEN_WIRE_RELEASE_ID,
        WARDEN_WIRE_VARIANTS, WireApiRoute, default_warden_wire_variant, is_admin_route,
        is_admin_wire_path, is_warden_variant_route, public_path, readable_path, route_ts_key,
    };

    #[test]
    fn generated_release_has_one_thousand_warden_variants() {
        assert_eq!(WARDEN_WIRE_RELEASE_ID, "r2026_05");
        assert_eq!(WARDEN_WIRE_VARIANTS.len(), 1_000);
        assert_eq!(
            default_warden_wire_variant().id,
            DEFAULT_WARDEN_WIRE_VARIANT_ID
        );
    }

    #[test]
    fn opaque_paths_do_not_publish_semantic_route_words() {
        let forbidden = [
            "api",
            "account",
            "auth",
            "ticket",
            "profile",
            "admin",
            "warden",
            "challenge",
            "attest",
            "variant",
            "bundle",
            "artifact",
            "user",
            "device",
            "flag",
            "role",
            "register",
            "verify",
            "login",
            "logout",
            "health",
            "metrics",
            "capability",
        ];

        for route in ALL_WIRE_API_ROUTES {
            let path = public_path(*route);
            assert!(!path.starts_with('/'), "{path} must be router-relative");
            assert!(!path.ends_with('/'), "{path} must not have trailing slash");
            for segment in path.split('/').filter(|segment| !segment.starts_with('<')) {
                for word in forbidden {
                    assert!(
                        !segment.contains(word),
                        "opaque segment {segment:?} for {route:?} leaked {word:?}"
                    );
                }
            }
            let _ = route_ts_key(*route);
        }
    }

    #[test]
    fn generated_warden_paths_are_unique_and_complete() {
        let warden_routes: Vec<_> = ALL_WIRE_API_ROUTES
            .iter()
            .copied()
            .filter(|route| is_warden_variant_route(*route))
            .collect();
        let mut seen = HashSet::new();

        for variant in WARDEN_WIRE_VARIANTS {
            for route in &warden_routes {
                let path = variant
                    .path(*route)
                    .expect("generated variant must include every warden route");
                assert!(seen.insert(path), "duplicate generated Warden path {path}");
            }
        }
    }

    #[test]
    fn readable_paths_remain_internal_semantic_aliases() {
        assert_eq!(
            readable_path(WireApiRoute::WardenChallenge),
            "api/warden/challenge"
        );
        assert_eq!(
            readable_path(WireApiRoute::AdminWardenDeviceBlock),
            "api/admin/warden/devices/<device_subject_id>/block"
        );
    }

    #[test]
    fn admin_path_classifier_uses_generated_prefixes() {
        assert!(is_admin_wire_path(public_path(
            WireApiRoute::AdminUserRoleGrant
        )));
        assert!(is_admin_wire_path(
            default_warden_wire_variant()
                .path(WireApiRoute::AdminWardenDeviceBlock)
                .unwrap()
        ));
        assert!(!is_admin_wire_path(public_path(WireApiRoute::AccountLogin)));
        assert!(!is_admin_wire_path(public_path(
            WireApiRoute::WardenChallenge
        )));
    }

    #[test]
    fn route_metadata_matches_policy_boundaries() {
        assert!(is_admin_route(WireApiRoute::AdminUserRoleGrant));
        assert!(is_admin_route(WireApiRoute::AdminWardenArtifactsCollection));
        assert!(!is_admin_route(WireApiRoute::WardenChallenge));
        assert!(is_warden_variant_route(WireApiRoute::WardenChallenge));
        assert!(!is_warden_variant_route(WireApiRoute::AccountLogin));
        assert!(!is_warden_variant_route(WireApiRoute::WardenWireRoutes));
    }

    #[test]
    fn on_demand_warden_route_map_exposes_paths_without_variant_ids() {
        let response = super::default_warden_wire_route_map();
        let expected_challenge = format!(
            "/{}",
            default_warden_wire_variant()
                .path(WireApiRoute::WardenChallenge)
                .unwrap()
        );

        assert_eq!(response.release_id, "r2026_05");
        assert_eq!(
            response.routes.get("wardenChallenge"),
            Some(&expected_challenge)
        );
        assert!(response.routes.contains_key("adminWardenUsersList"));
        assert!(
            !response
                .routes
                .values()
                .any(|path| path.contains(DEFAULT_WARDEN_WIRE_VARIANT_ID))
        );
    }
}
