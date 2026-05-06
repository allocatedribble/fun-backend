use std::{collections::BTreeMap, sync::Mutex};

use fun_warden_core::{
    AccountPolicyScopeDigest, PairwiseDeviceSubjectDigest, ProtectedPackageId,
    WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION, WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
    WardenAccountBodyShapeInput, WardenAccountBodyShapePlan, WardenAccountEndpointBodyShapePlan,
    WardenAccountEndpointPlan, WardenAccountRouteManifest, WardenAccountVariantInput,
    WardenBackendApiEndpoint, WardenBodyCodec, WardenDateBucket, WardenHttpPathDerivationInput,
    WardenHttpRouteBindingInput, WardenRouteManifestSignature, WardenRuntimeBinaryDigest,
    WardenVariantPurpose, decode_warden_json_body_variant, derive_account_variant_root,
    derive_warden_account_body_shape_plan, derive_warden_account_route_family_digest,
    derive_warden_body_shape_digest, derive_warden_http_route_bindings,
    derive_warden_route_nonce_header_name, is_valid_warden_route_nonce,
    render_warden_http_route_template,
};
use salvo::{
    FlowCtrl,
    http::{Method, ParseError},
    prelude::*,
};
use time::{Duration, OffsetDateTime};

use crate::{
    authorization::{
        AssignableRole, AuthorizedBackendActor, load_account_capabilities, load_account_role_names,
        require_backend_actor, require_backend_role,
    },
    error::{BackendError, render_error, render_result},
    http::state_from_depot,
    request_body::install_canonical_json_payload,
    state::AppState,
    warden,
};

const WARDEN_ROUTE_MANIFEST_TTL: Duration = Duration::minutes(10);
const WARDEN_ROUTE_MANIFEST_SKEW: Duration = Duration::seconds(30);
const WARDEN_ROUTE_MANIFEST_SIGNATURE_ALGORITHM: &str = "blake3_keyed_route_manifest_mac_v1";
const MIN_CLIENT_BUILD_ID: &str = "developer-current";
const BODY_SHAPE_JSON: u16 = 1;
const BODY_SHAPE_QUERY: u16 = 2;
const BODY_SHAPE_ARTIFACT_JSON: u16 = 3;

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
        #[allow(
            dead_code,
            reason = "route policy metadata is asserted in tests and kept for audit classification"
        )]
        pub const fn is_admin_route(route: WireApiRoute) -> bool {
            match route {
                $(WireApiRoute::$route => $admin),+
            }
        }
    };
}

define_wire_api_routes! {
    Health => { ts: "health", readable: "api/health", public: "a7/r4", admin: false, warden: false },
    HealthLive => { ts: "healthLive", readable: "api/health/live", public: "a7/r4/l8", admin: false, warden: false },
    HealthReady => { ts: "healthReady", readable: "api/health/ready", public: "a7/r4/t3", admin: false, warden: false },
    Metrics => { ts: "metrics", readable: "api/metrics", public: "a7/m6", admin: false, warden: false },
    AccountRegister => { ts: "accountRegister", readable: "api/account/register", public: "c3/n9", admin: false, warden: false },
    AccountVerifyEmail => { ts: "accountVerifyEmail", readable: "api/account/verify-email", public: "c3/v4/k8", admin: false, warden: false },
    AccountLogin => { ts: "accountLogin", readable: "api/account/login", public: "c3/l2", admin: false, warden: false },
    AuthTicketIssue => { ts: "authTicketIssue", readable: "api/auth/ticket", public: "h6/q7", admin: false, warden: false },
    AuthTicketVerify => { ts: "authTicketVerify", readable: "api/auth/ticket/verify", public: "h6/t5", admin: false, warden: false },
    AuthTicketRevoke => { ts: "authTicketRevoke", readable: "api/auth/ticket/revoke", public: "h6/x4", admin: false, warden: false },
    AuthLogout => { ts: "authLogout", readable: "api/auth/logout", public: "h6/d1", admin: false, warden: false },
    ProfileMe => { ts: "profileMe", readable: "api/profile/me", public: "p8/s2", admin: false, warden: false },
    ProfileCapabilities => { ts: "profileCapabilities", readable: "api/profile/capabilities", public: "p8/c5", admin: false, warden: false },
    WardenWireRoutes => { ts: "wardenWireRoutes", readable: "api/profile/warden-wire-routes", public: "p8/w9", admin: false, warden: false },
    AdminUserRoleGrant => { ts: "adminUserRoleGrant", readable: "api/admin/users/<subject_id>/roles", public: "u4/<subject_id>/r7", admin: true, warden: false },
    AdminUserRoleRevoke => { ts: "adminUserRoleRevoke", readable: "api/admin/users/<subject_id>/roles/<role_name>", public: "u4/<subject_id>/r7/<role_name>", admin: true, warden: false },
    WardenChallenge => { ts: "wardenChallenge", readable: "api/warden/challenge", public: "x0", admin: false, warden: true },
    WardenAttest => { ts: "wardenAttest", readable: "api/warden/attest", public: "x0", admin: false, warden: true },
    WardenVariantCatalog => { ts: "wardenVariantCatalog", readable: "api/warden/variant/catalog", public: "x0", admin: false, warden: true },
    WardenVariantTicket => { ts: "wardenVariantTicket", readable: "api/warden/variant/ticket", public: "x0", admin: false, warden: true },
    WardenVmProgramUnlock => { ts: "wardenVmProgramUnlock", readable: "api/warden/vm-program/unlock", public: "x0", admin: false, warden: true },
    WardenVmProgramBundle => { ts: "wardenVmProgramBundle", readable: "api/warden/vm-program/bundle/<package>/<strategy>", public: "x0", admin: false, warden: true },
    WardenEquivalenceReport => { ts: "wardenEquivalenceReport", readable: "api/warden/equivalence/report", public: "x0", admin: false, warden: true },
    WardenRuntimeEvidence => { ts: "wardenRuntimeEvidence", readable: "api/warden/runtime/evidence", public: "x0", admin: false, warden: true },
    AdminWardenUsersList => { ts: "adminWardenUsersList", readable: "api/admin/warden/users", public: "x0", admin: true, warden: true },
    AdminWardenUserDetail => { ts: "adminWardenUserDetail", readable: "api/admin/warden/users/<subject_id>", public: "x0", admin: true, warden: true },
    AdminWardenUserBlock => { ts: "adminWardenUserBlock", readable: "api/admin/warden/users/<subject_id>/block", public: "x0", admin: true, warden: true },
    AdminWardenAccountBlock => { ts: "adminWardenAccountBlock", readable: "api/admin/warden/accounts/<subject_id>/block", public: "x0", admin: true, warden: true },
    AdminWardenDeviceDetail => { ts: "adminWardenDeviceDetail", readable: "api/admin/warden/devices/<device_subject_id>", public: "x0", admin: true, warden: true },
    AdminWardenDeviceBlock => { ts: "adminWardenDeviceBlock", readable: "api/admin/warden/devices/<device_subject_id>/block", public: "x0", admin: true, warden: true },
    AdminWardenDeviceUnblock => { ts: "adminWardenDeviceUnblock", readable: "api/admin/warden/devices/<device_subject_id>/unblock", public: "x0", admin: true, warden: true },
    AdminWardenDeviceUnblockRequest => { ts: "adminWardenDeviceUnblockRequest", readable: "api/admin/warden/devices/<device_subject_id>/unblock-request", public: "x0", admin: true, warden: true },
    AdminWardenFlagResolve => { ts: "adminWardenFlagResolve", readable: "api/admin/warden/flags/<flag_id>/resolve", public: "x0", admin: true, warden: true },
    AdminWardenArtifactsCollection => { ts: "adminWardenArtifactsCollection", readable: "api/admin/warden/artifacts", public: "x0", admin: true, warden: true },
    AdminWardenArtifactDetail => { ts: "adminWardenArtifactDetail", readable: "api/admin/warden/artifacts/<artifact_id>", public: "x0", admin: true, warden: true },
}

#[handler]
pub async fn issue_warden_wire_routes(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_role(state, req, AssignableRole::Developer).await?;
        warden_wire_route_map(state, &actor, OffsetDateTime::now_utc()).await
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn dispatch_warden_wire_route(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let path = normalized_request_path(req);
    let has_auth = req.headers().get("authorization").is_some();
    if !has_auth && !looks_like_opaque_route_candidate(&path) {
        ctrl.call_next(req, depot, res).await;
        return;
    }

    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_backend_actor(state, req).await?;
        let headers = request_header_values(req);
        let query_pairs = request_query_pairs(req);
        resolve_warden_wire_route(
            state,
            &actor,
            req.method(),
            &path,
            &headers,
            &query_pairs,
            OffsetDateTime::now_utc(),
        )
        .await
    }
    .await;

    let resolution = match result {
        Ok(resolution) => resolution,
        Err(error) => {
            if !looks_like_opaque_route_candidate(&path) {
                ctrl.call_next(req, depot, res).await;
            } else {
                render_error(res, error);
            }
            return;
        }
    };

    for (name, value) in &resolution.params {
        req.params_mut().insert(name, value.clone());
    }
    let body_result = async {
        let state = state_from_depot(depot)?;
        install_warden_body_variant_payload(state, req, &resolution).await
    }
    .await;
    if let Err(error) = body_result {
        render_error(res, error);
        return;
    }
    dispatch_resolved_warden_route(resolution.route, depot, req, res, ctrl).await;
    ctrl.skip_rest();
}

pub type WardenWireRouteMapResponse = WardenAccountRouteManifest;

#[derive(Debug, Default)]
pub struct WardenRouteNonceReplayCache {
    seen: Mutex<BTreeMap<[u8; 32], OffsetDateTime>>,
}

impl WardenRouteNonceReplayCache {
    pub(crate) fn insert_once(
        &self,
        key: [u8; 32],
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), BackendError> {
        let mut seen = self.seen.lock().map_err(|_| {
            BackendError::service_unavailable(
                "warden_route_nonce_cache_unavailable",
                "Warden route validation is temporarily unavailable.",
            )
        })?;
        seen.retain(|_, expiry| *expiry > now);
        if seen.contains_key(&key) {
            return Err(BackendError::forbidden(
                "warden_route_nonce_replay",
                "Warden route variant is not active.",
            ));
        }
        seen.insert(key, expires_at);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct WardenRouteContext {
    package_digest: ProtectedPackageId,
    runtime_binary_digest: WardenRuntimeBinaryDigest,
    account_policy_scope_digest: AccountPolicyScopeDigest,
    hardware_subject_digest: PairwiseDeviceSubjectDigest,
    account_route_family_digest: [u8; 32],
    date_bucket: WardenDateBucket,
    release_epoch: u64,
}

#[derive(Debug, Clone)]
struct RouteResolution {
    route: WireApiRoute,
    params: BTreeMap<&'static str, String>,
    method: Method,
    context: WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    body_shape_plan: WardenAccountBodyShapePlan,
}

async fn warden_wire_route_map(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    now: OffsetDateTime,
) -> Result<WardenWireRouteMapResponse, BackendError> {
    let date_bucket = WardenDateBucket::daily_from_unix_seconds(unix_seconds(now)?);
    let not_before = now - WARDEN_ROUTE_MANIFEST_SKEW;
    let expires_at = now + WARDEN_ROUTE_MANIFEST_TTL;
    let context = warden_route_context(state, actor, date_bucket).await?;

    let endpoint_plans = ALL_WIRE_API_ROUTES
        .iter()
        .copied()
        .filter(|route| is_warden_variant_route(*route))
        .map(endpoint_plan_for_route)
        .collect::<Vec<_>>();
    let body_shape_plans = endpoint_plans
        .iter()
        .map(|plan| WardenAccountEndpointBodyShapePlan {
            logical_endpoint: plan.logical_endpoint,
            body_shape_plan: body_shape_plan_for_context(&context, *plan),
        })
        .collect::<Vec<_>>();

    let mut manifest = WardenAccountRouteManifest {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        release_epoch: state.config.warden_route_variants.release_epoch,
        seed_id: state.config.warden_route_variants.seed_id,
        seed_version: state.config.warden_route_variants.seed_version,
        date_bucket,
        account_policy_scope_digest: context.account_policy_scope_digest,
        hardware_subject_digest: context.hardware_subject_digest,
        token_generation_epoch: actor.token_generation_epoch,
        package_digest: context.package_digest,
        runtime_binary_digest: context.runtime_binary_digest,
        not_before_epoch_ms: unix_ms(not_before)?,
        expires_at_epoch_ms: unix_ms(expires_at)?,
        min_client_build_id: String::from(MIN_CLIENT_BUILD_ID),
        account_route_family_digest: context.account_route_family_digest,
        endpoint_plans,
        body_shape_plans,
        signature: WardenRouteManifestSignature {
            schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
            key_id: release_id(state.config.warden_route_variants.release_epoch),
            algorithm: String::from(WARDEN_ROUTE_MANIFEST_SIGNATURE_ALGORITHM),
            signature_digest: [0; 32],
        },
    };
    manifest.signature = sign_warden_route_manifest(state, &manifest);
    Ok(manifest)
}

async fn resolve_warden_wire_route(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    method: &Method,
    path: &str,
    headers: &BTreeMap<String, String>,
    query_pairs: &[(String, String)],
    now: OffsetDateTime,
) -> Result<RouteResolution, BackendError> {
    let date_bucket = WardenDateBucket::daily_from_unix_seconds(unix_seconds(now)?);
    let context = warden_route_context(state, actor, date_bucket).await?;
    let nonce_expires_at = now + WARDEN_ROUTE_MANIFEST_TTL + WARDEN_ROUTE_MANIFEST_SKEW;

    for route in ALL_WIRE_API_ROUTES
        .iter()
        .copied()
        .filter(|route| is_warden_variant_route(*route))
    {
        if !method_allowed(route, method) {
            continue;
        }
        let plan = endpoint_plan_for_route(route);
        let request_nonce = if plan.per_request_path_rotation {
            let Some(nonce) =
                request_nonce_for_plan(headers, context.account_route_family_digest, plan)
            else {
                continue;
            };
            if !is_valid_warden_route_nonce(nonce) {
                continue;
            }
            nonce
        } else {
            ""
        };
        let template = derive_route_template(&context, route, plan, request_nonce);
        if let Some(params) = match_route_template(path, &template) {
            validate_route_binding_shapes(&context, plan, request_nonce, query_pairs, headers)?;
            if plan.per_request_path_rotation {
                let replay_key = route_nonce_replay_key(
                    state,
                    actor,
                    route,
                    request_nonce,
                    context.account_route_family_digest,
                );
                state
                    .warden_route_nonce_cache
                    .insert_once(replay_key, now, nonce_expires_at)?;
            }
            return Ok(RouteResolution {
                route,
                params,
                method: method.clone(),
                context,
                plan,
                body_shape_plan: body_shape_plan_for_context(&context, plan),
            });
        }
    }
    Err(BackendError::not_found(
        "unknown_warden_route_variant",
        "Warden route variant is not active.",
    ))
}

async fn warden_route_context(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    date_bucket: WardenDateBucket,
) -> Result<WardenRouteContext, BackendError> {
    let package_digest = ProtectedPackageId::new(state.config.warden_route_variants.package_digest)
        .map_err(|_| BackendError::Crypto)?;
    let runtime_binary_digest =
        WardenRuntimeBinaryDigest::new(state.config.warden_route_variants.runtime_binary_digest)
            .map_err(|_| BackendError::Crypto)?;
    let account_policy_scope_digest = account_policy_scope_digest(state, actor).await?;
    let hardware_subject_digest = hardware_subject_digest(state, actor).await?;
    let input = WardenAccountVariantInput {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        seed_id: state.config.warden_route_variants.seed_id,
        seed_version: state.config.warden_route_variants.seed_version,
        release_epoch: state.config.warden_route_variants.release_epoch,
        date_bucket,
        package_digest,
        runtime_binary_digest,
        account_policy_scope_digest,
        token_binding_digest: actor.token_binding_digest,
        token_generation_epoch: actor.token_generation_epoch,
        hardware_subject_digest,
        hardware_revocation_epoch: 0,
        route_purpose: WardenVariantPurpose::HttpRouteFamily,
    };
    let root = derive_account_variant_root(state.config.warden_route_variants.global_seed, &input);
    Ok(WardenRouteContext {
        package_digest,
        runtime_binary_digest,
        account_policy_scope_digest,
        hardware_subject_digest,
        account_route_family_digest: derive_warden_account_route_family_digest(root),
        date_bucket,
        release_epoch: state.config.warden_route_variants.release_epoch,
    })
}

fn derive_route_template(
    context: &WardenRouteContext,
    route: WireApiRoute,
    plan: WardenAccountEndpointPlan,
    request_nonce: &str,
) -> String {
    render_warden_http_route_template(
        WardenHttpPathDerivationInput {
            account_route_family_digest: context.account_route_family_digest,
            logical_endpoint: plan.logical_endpoint,
            route_shape_id: plan.route_shape_id,
            request_nonce,
            codec: plan.codec,
            body_shape_id: plan.body_shape_id,
        },
        route_params(route),
    )
}

fn endpoint_plan_for_route(route: WireApiRoute) -> WardenAccountEndpointPlan {
    let logical_endpoint = route_logical_endpoint(route);
    let endpoint_id = logical_endpoint.discriminant();
    WardenAccountEndpointPlan {
        logical_endpoint,
        route_shape_id: 1 + endpoint_id.wrapping_mul(37).wrapping_add(11) % 1024,
        query_shape_id: 1 + endpoint_id.wrapping_mul(17).wrapping_add(3) % 256,
        cookie_shape_id: 1 + endpoint_id.wrapping_mul(19).wrapping_add(5) % 256,
        header_shape_id: 1 + endpoint_id.wrapping_mul(23).wrapping_add(7) % 256,
        body_shape_id: route_body_shape_id(route),
        codec: WardenBodyCodec::Json,
        per_request_path_rotation: route_uses_per_request_path_rotation(route),
    }
}

fn body_shape_plan_for_context(
    context: &WardenRouteContext,
    plan: WardenAccountEndpointPlan,
) -> WardenAccountBodyShapePlan {
    derive_warden_account_body_shape_plan(WardenAccountBodyShapeInput {
        account_route_family_digest: context.account_route_family_digest,
        logical_endpoint: plan.logical_endpoint,
        body_shape_id: plan.body_shape_id,
        codec: plan.codec,
        date_bucket: context.date_bucket,
        release_epoch: context.release_epoch,
    })
}

fn route_logical_endpoint(route: WireApiRoute) -> WardenBackendApiEndpoint {
    match route {
        WireApiRoute::WardenChallenge => WardenBackendApiEndpoint::Challenge,
        WireApiRoute::WardenAttest => WardenBackendApiEndpoint::Attestation,
        WireApiRoute::WardenVariantCatalog => WardenBackendApiEndpoint::VariantCatalog,
        WireApiRoute::WardenVariantTicket => WardenBackendApiEndpoint::VariantTicket,
        WireApiRoute::WardenVmProgramUnlock => WardenBackendApiEndpoint::VmProgramUnlock,
        WireApiRoute::WardenVmProgramBundle => WardenBackendApiEndpoint::VmProgramBundle,
        WireApiRoute::WardenEquivalenceReport => WardenBackendApiEndpoint::EquivalenceReport,
        WireApiRoute::WardenRuntimeEvidence => WardenBackendApiEndpoint::RuntimeEvidence,
        WireApiRoute::AdminWardenUsersList => WardenBackendApiEndpoint::AdminWardenUsersList,
        WireApiRoute::AdminWardenUserDetail => WardenBackendApiEndpoint::AdminWardenUserDetail,
        WireApiRoute::AdminWardenUserBlock => WardenBackendApiEndpoint::AdminWardenUserBlock,
        WireApiRoute::AdminWardenAccountBlock => WardenBackendApiEndpoint::AdminWardenAccountBlock,
        WireApiRoute::AdminWardenDeviceDetail => WardenBackendApiEndpoint::AdminWardenDeviceDetail,
        WireApiRoute::AdminWardenDeviceBlock => WardenBackendApiEndpoint::AdminWardenDeviceBlock,
        WireApiRoute::AdminWardenDeviceUnblock => {
            WardenBackendApiEndpoint::AdminWardenDeviceUnblock
        }
        WireApiRoute::AdminWardenDeviceUnblockRequest => {
            WardenBackendApiEndpoint::AdminWardenDeviceUnblockRequest
        }
        WireApiRoute::AdminWardenFlagResolve => WardenBackendApiEndpoint::AdminWardenFlagResolve,
        WireApiRoute::AdminWardenArtifactsCollection => {
            WardenBackendApiEndpoint::AdminWardenArtifactsCollection
        }
        WireApiRoute::AdminWardenArtifactDetail => {
            WardenBackendApiEndpoint::AdminWardenArtifactDetail
        }
        _ => WardenBackendApiEndpoint::RouteManifest,
    }
}

fn request_nonce_for_plan(
    headers: &BTreeMap<String, String>,
    account_route_family_digest: [u8; 32],
    plan: WardenAccountEndpointPlan,
) -> Option<&str> {
    let header_name = derive_warden_route_nonce_header_name(account_route_family_digest, plan);
    headers.get(&header_name).map(String::as_str)
}

fn validate_route_binding_shapes(
    context: &WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    request_nonce: &str,
    query_pairs: &[(String, String)],
    headers: &BTreeMap<String, String>,
) -> Result<(), BackendError> {
    let Some((_, counter_proof)) = query_pairs.get(5) else {
        return Err(unknown_warden_route_variant());
    };
    let Some(request_counter) = request_counter_from_proof(counter_proof) else {
        return Err(unknown_warden_route_variant());
    };
    let expected = derive_warden_http_route_bindings(WardenHttpRouteBindingInput {
        account_route_family_digest: context.account_route_family_digest,
        plan,
        date_bucket: context.date_bucket,
        release_epoch: context.release_epoch,
        request_nonce,
        request_counter,
    });

    if query_pairs.len() < expected.query.len() {
        return Err(unknown_warden_route_variant());
    }
    for (actual, expected) in query_pairs
        .iter()
        .take(expected.query.len())
        .zip(&expected.query)
    {
        if actual != expected {
            return Err(unknown_warden_route_variant());
        }
    }
    for (expected_name, _) in &expected.query {
        if query_pairs
            .iter()
            .skip(expected.query.len())
            .any(|(name, _)| name == expected_name)
        {
            return Err(unknown_warden_route_variant());
        }
    }

    for (name, value) in &expected.headers {
        if headers.get(name).map(String::as_str) != Some(value.as_str()) {
            return Err(unknown_warden_route_variant());
        }
    }

    let cookie_source = headers
        .get(&expected.cookie_envelope_header_name)
        .or_else(|| headers.get("cookie"));
    let Some(cookie_source) = cookie_source else {
        return Err(unknown_warden_route_variant());
    };
    let parsed_cookies = parse_cookie_bindings(cookie_source);
    if parsed_cookies.len() != expected.cookies.len() {
        return Err(unknown_warden_route_variant());
    }
    for (name, value) in &expected.cookies {
        if parsed_cookies.get(name).map(String::as_str) != Some(value.as_str()) {
            return Err(unknown_warden_route_variant());
        }
    }

    Ok(())
}

async fn install_warden_body_variant_payload(
    state: &AppState,
    req: &mut Request,
    resolution: &RouteResolution,
) -> Result<(), BackendError> {
    if resolution.method != Method::POST || !route_uses_variant_body(resolution.route) {
        return Ok(());
    }
    if resolution.body_shape_plan.codec != WardenBodyCodec::Json {
        return Err(BackendError::bad_request(
            "unsupported_warden_body_codec",
            "Warden request body codec is not enabled.",
        ));
    }
    let max_size = route_body_variant_wire_limit(state, resolution.route);
    let body = req
        .payload_with_max_size(max_size)
        .await
        .map_err(map_body_payload_error)?
        .to_vec();
    let logical_limit = route_logical_body_limit(state, resolution.route);
    let payload = decode_warden_body_variant_payload(resolution, &body, logical_limit)?;
    install_canonical_json_payload(req, payload);
    Ok(())
}

fn decode_warden_body_variant_payload(
    resolution: &RouteResolution,
    body: &[u8],
    logical_limit: usize,
) -> Result<Vec<u8>, BackendError> {
    let value = serde_json::from_slice::<serde_json::Value>(body).map_err(|_| {
        BackendError::bad_request(
            "invalid_warden_body_shape",
            "Warden request body shape is invalid.",
        )
    })?;
    let canonical =
        decode_warden_json_body_variant(&resolution.body_shape_plan, &value).map_err(|_| {
            BackendError::bad_request(
                "invalid_warden_body_shape",
                "Warden request body shape is invalid.",
            )
        })?;
    if canonical.schema_version != WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION
        || canonical.route_epoch != resolution.context.release_epoch
        || canonical.logical_endpoint != resolution.plan.logical_endpoint
        || canonical.codec != resolution.plan.codec
        || canonical.body_shape_digest
            != derive_warden_body_shape_digest(&resolution.body_shape_plan)
    {
        return Err(BackendError::bad_request(
            "invalid_warden_body_shape",
            "Warden request body shape is invalid.",
        ));
    }
    if canonical.payload.len() > logical_limit {
        return Err(BackendError::payload_too_large());
    }
    Ok(canonical.payload)
}

fn map_body_payload_error(error: ParseError) -> BackendError {
    if matches!(error, ParseError::PayloadTooLarge) {
        BackendError::payload_too_large()
    } else {
        BackendError::bad_request(
            "invalid_warden_body_shape",
            "Warden request body shape is invalid.",
        )
    }
}

fn route_uses_variant_body(route: WireApiRoute) -> bool {
    !matches!(
        route,
        WireApiRoute::WardenVmProgramBundle
            | WireApiRoute::AdminWardenUsersList
            | WireApiRoute::AdminWardenUserDetail
            | WireApiRoute::AdminWardenDeviceDetail
            | WireApiRoute::AdminWardenArtifactDetail
    )
}

fn route_logical_body_limit(state: &AppState, route: WireApiRoute) -> usize {
    if route == WireApiRoute::AdminWardenArtifactsCollection {
        state
            .config
            .request_body_limits
            .max_artifact_json_body_bytes()
    } else {
        state.config.request_body_limits.max_json_body_bytes()
    }
}

fn route_body_variant_wire_limit(state: &AppState, route: WireApiRoute) -> usize {
    route_logical_body_limit(state, route).saturating_add(8 * 1024)
}

fn request_counter_from_proof(value: &str) -> Option<u64> {
    let rest = value.strip_prefix("cp_")?;
    let (counter, _token) = rest.split_once('_')?;
    u64::from_str_radix(counter, 36).ok()
}

#[cfg(test)]
fn cookie_header_value(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .map(|(name, value)| {
            let mut part = String::with_capacity(name.len() + value.len() + 1);
            part.push_str(name);
            part.push('=');
            part.push_str(value);
            part
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn parse_cookie_bindings(value: &str) -> BTreeMap<String, String> {
    value
        .split(';')
        .filter_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            Some((String::from(name), String::from(value)))
        })
        .collect()
}

fn route_nonce_replay_key(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    route: WireApiRoute,
    request_nonce: &str,
    account_route_family_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(&state.config.warden_route_variants.global_seed);
    update_hash_part(&mut hasher, b"fun-backend:warden:route_nonce_replay:v1");
    update_hash_part(&mut hasher, actor.account_id.as_bytes());
    update_hash_part(&mut hasher, actor.subject_id.as_bytes());
    update_hash_part(&mut hasher, route_ts_key(route).as_bytes());
    update_hash_part(&mut hasher, request_nonce.as_bytes());
    update_hash_part(&mut hasher, &account_route_family_digest);
    update_hash_u64(
        &mut hasher,
        state.config.warden_route_variants.release_epoch,
    );
    *hasher.finalize().as_bytes()
}

fn sign_warden_route_manifest(
    state: &AppState,
    manifest: &WardenAccountRouteManifest,
) -> WardenRouteManifestSignature {
    let mut hasher = blake3::Hasher::new_keyed(&state.config.warden_route_variants.global_seed);
    update_hash_part(&mut hasher, b"fun-backend:warden:account_route_manifest:v1");
    update_hash_u32(&mut hasher, manifest.schema_version);
    update_hash_u64(&mut hasher, manifest.release_epoch);
    update_hash_u64(&mut hasher, manifest.seed_id);
    update_hash_u64(&mut hasher, manifest.seed_version);
    update_hash_u32(&mut hasher, manifest.date_bucket.utc_day);
    update_hash_u16(&mut hasher, manifest.date_bucket.bucket_kind.discriminant());
    update_hash_part(
        &mut hasher,
        &manifest.account_policy_scope_digest.as_bytes(),
    );
    update_hash_part(&mut hasher, &manifest.hardware_subject_digest.as_bytes());
    update_hash_u64(&mut hasher, manifest.token_generation_epoch);
    update_hash_part(&mut hasher, &manifest.package_digest.as_bytes());
    update_hash_part(&mut hasher, &manifest.runtime_binary_digest.as_bytes());
    update_hash_u64(&mut hasher, manifest.not_before_epoch_ms);
    update_hash_u64(&mut hasher, manifest.expires_at_epoch_ms);
    update_hash_part(&mut hasher, manifest.min_client_build_id.as_bytes());
    update_hash_part(&mut hasher, &manifest.account_route_family_digest);
    for plan in &manifest.endpoint_plans {
        update_hash_u16(&mut hasher, plan.logical_endpoint.discriminant());
        update_hash_u16(&mut hasher, plan.route_shape_id);
        update_hash_u16(&mut hasher, plan.query_shape_id);
        update_hash_u16(&mut hasher, plan.cookie_shape_id);
        update_hash_u16(&mut hasher, plan.header_shape_id);
        update_hash_u16(&mut hasher, plan.body_shape_id);
        update_hash_u16(&mut hasher, plan.codec.discriminant());
        update_hash_u16(
            &mut hasher,
            if plan.per_request_path_rotation { 1 } else { 0 },
        );
    }
    for plan in &manifest.body_shape_plans {
        update_hash_u16(&mut hasher, plan.logical_endpoint.discriminant());
        let body = &plan.body_shape_plan;
        update_hash_u32(&mut hasher, body.schema_version);
        update_hash_u16(&mut hasher, body.body_shape_id);
        update_hash_u16(&mut hasher, body.codec.discriminant());
        update_hash_part(&mut hasher, &body.field_name_seed_digest);
        update_hash_part(&mut hasher, &body.field_order_seed_digest);
        update_hash_u16(
            &mut hasher,
            u16::from(body.context_split_plan.fragment_count),
        );
        update_hash_u16(
            &mut hasher,
            body.context_split_plan.wrapper_family.discriminant(),
        );
        update_hash_u16(
            &mut hasher,
            u16::from(body.payload_split_plan.fragment_count),
        );
        update_hash_u16(
            &mut hasher,
            body.payload_split_plan.wrapper_family.discriminant(),
        );
        update_hash_u16(&mut hasher, u16::from(body.proof_slot_plan.nonce_slot));
        update_hash_u16(&mut hasher, u16::from(body.proof_slot_plan.proof_slot));
        update_hash_u16(&mut hasher, u16::from(body.proof_slot_plan.commitment_slot));
        update_hash_part(&mut hasher, &body.protobuf_descriptor.descriptor_digest);
        update_hash_part(
            &mut hasher,
            &body.protobuf_descriptor.manifest_binding_digest,
        );
        update_hash_part(
            &mut hasher,
            &body.protobuf_descriptor.signature.signature_digest,
        );
    }
    WardenRouteManifestSignature {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        key_id: release_id(manifest.release_epoch),
        algorithm: String::from(WARDEN_ROUTE_MANIFEST_SIGNATURE_ALGORITHM),
        signature_digest: *hasher.finalize().as_bytes(),
    }
}

fn match_route_template(path: &str, template: &str) -> Option<BTreeMap<&'static str, String>> {
    let path_segments: Vec<&str> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let template_segments: Vec<&str> = template
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if path_segments.len() != template_segments.len() {
        return None;
    }

    let mut params = BTreeMap::new();
    for (actual, expected) in path_segments.iter().zip(template_segments) {
        if let Some(name) = placeholder_name(expected) {
            params.insert(name, (*actual).to_owned());
        } else if *actual != expected {
            return None;
        }
    }
    Some(params)
}

async fn dispatch_resolved_warden_route(
    route: WireApiRoute,
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    match route {
        WireApiRoute::WardenChallenge => {
            Handler::handle(&warden::challenge::issue_challenge, req, depot, res, ctrl).await
        }
        WireApiRoute::WardenAttest => {
            Handler::handle(&warden::attest::submit_attestation, req, depot, res, ctrl).await
        }
        WireApiRoute::WardenVariantCatalog => {
            Handler::handle(
                &warden::variant_service::issue_variant_catalog,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::WardenVariantTicket => {
            Handler::handle(
                &warden::variant_service::issue_variant_ticket,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::WardenVmProgramUnlock => {
            Handler::handle(
                &warden::variant_service::issue_vm_program_unlock,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::WardenVmProgramBundle => {
            Handler::handle(
                &warden::variant_service::get_vm_program_bundle,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::WardenEquivalenceReport => {
            Handler::handle(
                &warden::variant_service::submit_equivalence_report,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::WardenRuntimeEvidence => {
            Handler::handle(
                &warden::variant_service::submit_runtime_evidence,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::AdminWardenUsersList => {
            Handler::handle(&warden::admin::list_users, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenUserDetail => {
            Handler::handle(&warden::admin::get_user, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenUserBlock | WireApiRoute::AdminWardenAccountBlock => {
            Handler::handle(&warden::admin::block_account, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenDeviceDetail => {
            Handler::handle(&warden::device_subjects::get_device, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenDeviceBlock => {
            Handler::handle(&warden::admin::block_device, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenDeviceUnblock => {
            Handler::handle(&warden::admin::unblock_device, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenDeviceUnblockRequest => {
            Handler::handle(
                &warden::admin::request_device_unblock,
                req,
                depot,
                res,
                ctrl,
            )
            .await
        }
        WireApiRoute::AdminWardenFlagResolve => {
            Handler::handle(&warden::admin::resolve_flag, req, depot, res, ctrl).await
        }
        WireApiRoute::AdminWardenArtifactsCollection => match *req.method() {
            Method::GET => {
                Handler::handle(&warden::artifacts::list_artifacts, req, depot, res, ctrl).await
            }
            Method::POST => {
                Handler::handle(&warden::artifacts::upload_artifact, req, depot, res, ctrl).await
            }
            _ => render_error(
                res,
                BackendError::not_found(
                    "unknown_warden_route_variant",
                    "Warden route variant is not active.",
                ),
            ),
        },
        WireApiRoute::AdminWardenArtifactDetail => {
            Handler::handle(&warden::artifacts::get_artifact, req, depot, res, ctrl).await
        }
        _ => render_error(
            res,
            BackendError::not_found(
                "unknown_warden_route_variant",
                "Warden route variant is not active.",
            ),
        ),
    }
}

async fn account_policy_scope_digest(
    state: &AppState,
    actor: &AuthorizedBackendActor,
) -> Result<AccountPolicyScopeDigest, BackendError> {
    let roles = load_account_role_names(&state.pool, actor.account_id).await?;
    let capabilities = load_account_capabilities(&state.pool, actor.account_id).await?;
    let mut hasher = blake3::Hasher::new();
    update_hash_part(&mut hasher, b"fun-backend:warden:account_policy_scope:v1");
    update_hash_part(&mut hasher, actor.account_id.as_bytes());
    for role in roles {
        update_hash_part(&mut hasher, role.as_bytes());
    }
    for capability in capabilities {
        update_hash_part(&mut hasher, capability.as_str().as_bytes());
    }
    AccountPolicyScopeDigest::new(*hasher.finalize().as_bytes()).map_err(|_| BackendError::Crypto)
}

async fn hardware_subject_digest(
    state: &AppState,
    actor: &AuthorizedBackendActor,
) -> Result<PairwiseDeviceSubjectDigest, BackendError> {
    #[derive(sqlx::FromRow)]
    struct HardwareSubjectDigestRow {
        subject_digest: Vec<u8>,
    }

    let row = sqlx::query_as::<_, HardwareSubjectDigestRow>(
        r#"
        SELECT ds.subject_digest
        FROM warden_account_device_links link
        JOIN warden_device_subjects ds ON ds.id = link.device_subject_id
        WHERE link.account_id = $1
          AND link.status <> 'unlinked'::warden_account_device_link_status
        ORDER BY link.last_seen_at DESC, link.device_subject_id
        LIMIT 1
        "#,
    )
    .bind(actor.account_id)
    .fetch_optional(&state.pool)
    .await?;

    if let Some(row) = row {
        let digest = digest32(row.subject_digest)?;
        return PairwiseDeviceSubjectDigest::new(digest).map_err(|_| BackendError::Crypto);
    }

    let mut canonical = Vec::with_capacity(64);
    update_vec_part(
        &mut canonical,
        b"fun-backend:warden:account_route_subject_fallback:v1",
    );
    update_vec_part(&mut canonical, actor.subject_id.as_bytes());
    let digest =
        *blake3::keyed_hash(&state.config.warden_route_variants.global_seed, &canonical).as_bytes();
    PairwiseDeviceSubjectDigest::new(digest).map_err(|_| BackendError::Crypto)
}

fn route_uses_per_request_path_rotation(route: WireApiRoute) -> bool {
    matches!(
        route,
        WireApiRoute::WardenVariantTicket
            | WireApiRoute::WardenVmProgramUnlock
            | WireApiRoute::WardenVmProgramBundle
    )
}

fn method_allowed(route: WireApiRoute, method: &Method) -> bool {
    matches!(
        (route, method),
        (WireApiRoute::WardenVmProgramBundle, &Method::GET)
            | (WireApiRoute::AdminWardenUsersList, &Method::GET)
            | (WireApiRoute::AdminWardenUserDetail, &Method::GET)
            | (WireApiRoute::AdminWardenDeviceDetail, &Method::GET)
            | (WireApiRoute::AdminWardenArtifactsCollection, &Method::GET)
            | (WireApiRoute::AdminWardenArtifactDetail, &Method::GET)
            | (WireApiRoute::WardenChallenge, &Method::POST)
            | (WireApiRoute::WardenAttest, &Method::POST)
            | (WireApiRoute::WardenVariantCatalog, &Method::POST)
            | (WireApiRoute::WardenVariantTicket, &Method::POST)
            | (WireApiRoute::WardenVmProgramUnlock, &Method::POST)
            | (WireApiRoute::WardenEquivalenceReport, &Method::POST)
            | (WireApiRoute::WardenRuntimeEvidence, &Method::POST)
            | (WireApiRoute::AdminWardenUserBlock, &Method::POST)
            | (WireApiRoute::AdminWardenAccountBlock, &Method::POST)
            | (WireApiRoute::AdminWardenDeviceBlock, &Method::POST)
            | (WireApiRoute::AdminWardenDeviceUnblock, &Method::POST)
            | (WireApiRoute::AdminWardenDeviceUnblockRequest, &Method::POST)
            | (WireApiRoute::AdminWardenFlagResolve, &Method::POST)
            | (WireApiRoute::AdminWardenArtifactsCollection, &Method::POST)
    )
}

fn route_params(route: WireApiRoute) -> &'static [&'static str] {
    match route {
        WireApiRoute::WardenVmProgramBundle => &["package", "strategy"],
        WireApiRoute::AdminWardenUserDetail
        | WireApiRoute::AdminWardenUserBlock
        | WireApiRoute::AdminWardenAccountBlock => &["subject_id"],
        WireApiRoute::AdminWardenDeviceDetail
        | WireApiRoute::AdminWardenDeviceBlock
        | WireApiRoute::AdminWardenDeviceUnblock
        | WireApiRoute::AdminWardenDeviceUnblockRequest => &["device_subject_id"],
        WireApiRoute::AdminWardenFlagResolve => &["flag_id"],
        WireApiRoute::AdminWardenArtifactDetail => &["artifact_id"],
        _ => &[],
    }
}

fn route_body_shape_id(route: WireApiRoute) -> u16 {
    match route {
        WireApiRoute::AdminWardenUsersList
        | WireApiRoute::AdminWardenUserDetail
        | WireApiRoute::AdminWardenDeviceDetail
        | WireApiRoute::AdminWardenArtifactDetail
        | WireApiRoute::WardenVmProgramBundle => BODY_SHAPE_QUERY,
        WireApiRoute::AdminWardenArtifactsCollection => BODY_SHAPE_ARTIFACT_JSON,
        _ => BODY_SHAPE_JSON,
    }
}

#[must_use]
pub fn is_admin_wire_path(path: &str) -> bool {
    let normalized = path.trim_matches('/');
    normalized.starts_with("u4/")
}

fn looks_like_opaque_route_candidate(path: &str) -> bool {
    let segments = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    match segments.first().copied() {
        Some("wx" | "r" | "_u") => true,
        Some(segment) => is_opaque_segment(segment) && segments.len() >= 4,
        None => false,
    }
}

fn is_opaque_segment(segment: &str) -> bool {
    segment.len() == 9
        && segment
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(byte))
}

fn placeholder_name(segment: &str) -> Option<&'static str> {
    match segment {
        "<package>" => Some("package"),
        "<strategy>" => Some("strategy"),
        "<subject_id>" => Some("subject_id"),
        "<device_subject_id>" => Some("device_subject_id"),
        "<flag_id>" => Some("flag_id"),
        "<artifact_id>" => Some("artifact_id"),
        _ => None,
    }
}

fn normalized_request_path(req: &Request) -> String {
    req.uri().path().trim_matches('/').to_owned()
}

fn request_header_values(req: &Request) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for (name, value) in req.headers() {
        if let Ok(value) = value.to_str() {
            headers.insert(name.as_str().to_ascii_lowercase(), String::from(value));
        }
    }
    headers
}

fn request_query_pairs(req: &Request) -> Vec<(String, String)> {
    req.uri()
        .query()
        .map(parse_raw_query_pairs)
        .unwrap_or_default()
}

fn parse_raw_query_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            (String::from(name), String::from(value))
        })
        .collect()
}

fn unknown_warden_route_variant() -> BackendError {
    BackendError::not_found(
        "unknown_warden_route_variant",
        "Warden route variant is not active.",
    )
}

fn release_id(release_epoch: u64) -> String {
    let mut value = String::from("r");
    value.push_str(&release_epoch.to_string());
    value
}

fn update_hash_part(hasher: &mut blake3::Hasher, value: &[u8]) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn update_hash_u16(hasher: &mut blake3::Hasher, value: u16) {
    hasher.update(&value.to_le_bytes());
}

fn update_hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn update_hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn update_vec_part(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_le_bytes());
    output.extend_from_slice(value);
}

fn digest32(value: Vec<u8>) -> Result<[u8; 32], BackendError> {
    value.try_into().map_err(|_| BackendError::Crypto)
}

fn unix_seconds(value: OffsetDateTime) -> Result<u64, BackendError> {
    u64::try_from(value.unix_timestamp()).map_err(|_| BackendError::Crypto)
}

fn unix_ms(value: OffsetDateTime) -> Result<u64, BackendError> {
    let millis = i128::from(value.unix_timestamp()) * 1_000 + i128::from(value.millisecond());
    u64::try_from(millis).map_err(|_| BackendError::Crypto)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        RouteResolution, WardenRouteContext, WardenRouteNonceReplayCache, WireApiRoute,
        body_shape_plan_for_context, decode_warden_body_variant_payload, derive_route_template,
        endpoint_plan_for_route, is_admin_route, is_admin_wire_path, is_warden_variant_route,
        match_route_template, method_allowed, public_path, readable_path, route_ts_key,
        validate_route_binding_shapes,
    };
    use fun_warden_core::{
        AccountPolicyScopeDigest, PairwiseDeviceSubjectDigest, ProtectedPackageId,
        WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION, WardenCanonicalBody, WardenDateBucket,
        WardenDateBucketKind, WardenHttpRouteBindingInput, WardenRuntimeBinaryDigest,
        derive_warden_body_shape_digest, derive_warden_http_route_bindings,
        encode_warden_json_body_variant,
    };
    use salvo::http::Method;
    use time::{Duration, OffsetDateTime};

    fn bytes(value: u8) -> [u8; 32] {
        [value; 32]
    }

    fn context(family: [u8; 32]) -> WardenRouteContext {
        WardenRouteContext {
            package_digest: ProtectedPackageId::new(bytes(1)).expect("package"),
            runtime_binary_digest: WardenRuntimeBinaryDigest::new(bytes(2)).expect("runtime"),
            account_policy_scope_digest: AccountPolicyScopeDigest::new(bytes(3)).expect("policy"),
            hardware_subject_digest: PairwiseDeviceSubjectDigest::new(bytes(4)).expect("hardware"),
            account_route_family_digest: family,
            date_bucket: WardenDateBucket::new(19_847, WardenDateBucketKind::Daily),
            release_epoch: 17,
        }
    }

    fn binding_headers(
        context: &WardenRouteContext,
        plan: fun_warden_core::WardenAccountEndpointPlan,
        request_nonce: &str,
        request_counter: u64,
        use_cookie_envelope: bool,
    ) -> (Vec<(String, String)>, BTreeMap<String, String>) {
        let bindings = derive_warden_http_route_bindings(WardenHttpRouteBindingInput {
            account_route_family_digest: context.account_route_family_digest,
            plan,
            date_bucket: context.date_bucket,
            release_epoch: context.release_epoch,
            request_nonce,
            request_counter,
        });
        let mut headers = BTreeMap::new();
        for (name, value) in bindings.headers {
            headers.insert(name, value);
        }
        let cookie_header = super::cookie_header_value(&bindings.cookies);
        if use_cookie_envelope {
            headers.insert(bindings.cookie_envelope_header_name, cookie_header);
        } else {
            headers.insert(String::from("cookie"), cookie_header);
        }
        (bindings.query, headers)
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
    fn warden_routes_have_no_static_public_catalog_paths() {
        for route in super::ALL_WIRE_API_ROUTES
            .iter()
            .copied()
            .filter(|route| is_warden_variant_route(*route))
        {
            assert_eq!(public_path(route), "x0");
        }
    }

    #[test]
    fn route_template_derivation_is_account_seeded_and_captures_params() {
        let route = WireApiRoute::AdminWardenUserDetail;
        let plan = endpoint_plan_for_route(route);
        let baseline = derive_route_template(&context(bytes(1)), route, plan, "");
        let changed = derive_route_template(&context(bytes(3)), route, plan, "");
        assert_ne!(baseline, changed);

        let actual = baseline.replace("<subject_id>", "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
        let captures = match_route_template(&actual, &baseline).expect("route should match");
        assert_eq!(
            captures.get("subject_id").map(String::as_str),
            Some("aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa")
        );
    }

    #[test]
    fn high_risk_routes_rotate_per_request_nonce() {
        let route = WireApiRoute::WardenVariantTicket;
        let plan = endpoint_plan_for_route(route);
        assert!(plan.per_request_path_rotation);

        let nonce_a =
            derive_route_template(&context(bytes(1)), route, plan, "nonce_AAAAAAAAAAAAAAAA");
        let nonce_b =
            derive_route_template(&context(bytes(1)), route, plan, "nonce_BBBBBBBBBBBBBBBB");
        assert_ne!(nonce_a, nonce_b);
        assert!(
            !endpoint_plan_for_route(WireApiRoute::AdminWardenUsersList).per_request_path_rotation
        );
    }

    #[test]
    fn route_binding_shapes_accept_expected_query_headers_and_cookie_envelope() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&context, plan, "", 7, true);

        validate_route_binding_shapes(&context, plan, "", &query, &headers)
            .expect("derived route binding shape should validate");
    }

    #[test]
    fn route_binding_shapes_accept_cookie_header_for_non_browser_client() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&context, plan, "", 8, false);

        validate_route_binding_shapes(&context, plan, "", &query, &headers)
            .expect("cookie-style non-browser route binding should validate");
    }

    #[test]
    fn route_binding_shapes_reject_missing_or_reordered_query_bindings() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(WireApiRoute::AdminWardenUsersList);
        let (mut query, headers) = binding_headers(&context, plan, "", 9, true);

        let mut missing = query.clone();
        missing.remove(2);
        assert!(validate_route_binding_shapes(&context, plan, "", &missing, &headers).is_err());

        query.swap(0, 1);
        assert!(validate_route_binding_shapes(&context, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn route_binding_shapes_reject_stale_date_bucket() {
        let context = context(bytes(1));
        let mut stale_context = context;
        stale_context.date_bucket = WardenDateBucket::new(19_846, WardenDateBucketKind::Daily);
        let plan = endpoint_plan_for_route(WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&stale_context, plan, "", 10, true);

        assert!(validate_route_binding_shapes(&context, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn nonce_replay_cache_rejects_duplicate_and_prunes_expired_entries() {
        let cache = WardenRouteNonceReplayCache::default();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::seconds(10);
        let key = bytes(9);

        cache
            .insert_once(key, now, now + Duration::minutes(10))
            .expect("first nonce use should insert");
        assert!(
            cache
                .insert_once(key, now, now + Duration::minutes(10))
                .is_err()
        );
        cache
            .insert_once(
                key,
                now + Duration::minutes(11),
                now + Duration::minutes(20),
            )
            .expect("expired nonce entry should be pruned before reuse");
    }

    #[test]
    fn route_metadata_matches_policy_boundaries() {
        assert!(is_admin_route(WireApiRoute::AdminUserRoleGrant));
        assert!(is_admin_route(WireApiRoute::AdminWardenArtifactsCollection));
        assert!(!is_admin_route(WireApiRoute::WardenChallenge));
        assert!(is_warden_variant_route(WireApiRoute::WardenChallenge));
        assert!(!is_warden_variant_route(WireApiRoute::AccountLogin));
        assert!(!is_warden_variant_route(WireApiRoute::WardenWireRoutes));
        assert!(method_allowed(
            WireApiRoute::AdminWardenUsersList,
            &Method::GET
        ));
        assert!(!method_allowed(
            WireApiRoute::AdminWardenUsersList,
            &Method::POST
        ));
        assert_eq!(
            route_ts_key(WireApiRoute::WardenChallenge),
            "wardenChallenge"
        );
    }

    #[test]
    fn admin_path_classifier_keeps_static_role_routes_only() {
        assert!(is_admin_wire_path(public_path(
            WireApiRoute::AdminUserRoleGrant
        )));
        assert!(!is_admin_wire_path(public_path(WireApiRoute::AccountLogin)));
        assert!(!is_admin_wire_path(public_path(
            WireApiRoute::WardenChallenge
        )));
    }

    #[test]
    fn body_shape_manifest_plan_exists_for_every_warden_endpoint() {
        let context = context(bytes(1));
        for route in super::ALL_WIRE_API_ROUTES
            .iter()
            .copied()
            .filter(|route| is_warden_variant_route(*route))
        {
            let plan = endpoint_plan_for_route(route);
            let body_plan = body_shape_plan_for_context(&context, plan);
            assert_eq!(body_plan.body_shape_id, plan.body_shape_id);
            assert_eq!(body_plan.codec, plan.codec);
            assert!(body_plan.protobuf_descriptor.expires_with_release_epoch);
            assert!(body_plan.protobuf_descriptor.expires_with_date_bucket);
        }
    }

    #[test]
    fn body_variant_decoder_installs_canonical_logical_json_payload() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(route);
        let body_shape_plan = body_shape_plan_for_context(&context, plan);
        let canonical_payload =
            br#"{"reason_class":"manual_review","confirmation":"block_device_subject"}"#.to_vec();
        let canonical = WardenCanonicalBody {
            schema_version: WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION,
            route_epoch: context.release_epoch,
            logical_endpoint: plan.logical_endpoint,
            codec: plan.codec,
            body_shape_digest: derive_warden_body_shape_digest(&body_shape_plan),
            context: br#"{"endpoint":"admin_warden_device_block"}"#.to_vec(),
            payload: canonical_payload.clone(),
            nonce: b"nonce_AAAAAAAAAAAAAAAA".to_vec(),
            proof: b"proof_1".to_vec(),
        };
        let envelope = encode_warden_json_body_variant(&body_shape_plan, &canonical);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
        };

        let payload = decode_warden_body_variant_payload(
            &resolution,
            &serde_json::to_vec(&envelope).unwrap(),
            1024,
        )
        .expect("derived body variant should decode");

        assert_eq!(payload, canonical_payload);
    }

    #[test]
    fn body_variant_decoder_rejects_stale_release_epoch() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(route);
        let body_shape_plan = body_shape_plan_for_context(&context, plan);
        let canonical = WardenCanonicalBody {
            schema_version: WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION,
            route_epoch: context.release_epoch + 1,
            logical_endpoint: plan.logical_endpoint,
            codec: plan.codec,
            body_shape_digest: derive_warden_body_shape_digest(&body_shape_plan),
            context: br#"{"endpoint":"admin_warden_device_block"}"#.to_vec(),
            payload: br#"{"reason_class":"manual_review"}"#.to_vec(),
            nonce: b"nonce_AAAAAAAAAAAAAAAA".to_vec(),
            proof: b"proof_1".to_vec(),
        };
        let envelope = encode_warden_json_body_variant(&body_shape_plan, &canonical);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
        };

        let error = decode_warden_body_variant_payload(
            &resolution,
            &serde_json::to_vec(&envelope).unwrap(),
            1024,
        )
        .expect_err("stale body route epoch should be rejected");

        assert_eq!(error.code(), "invalid_warden_body_shape");
    }
}
