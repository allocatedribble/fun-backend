use std::collections::BTreeMap;

use fun_warden_core::{
    AccountPolicyScopeDigest, PairwiseDeviceSubjectDigest, ProtectedPackageId,
    WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION, WardenAccountPurposeInput, WardenAccountVariantInput,
    WardenDateBucket, WardenDateBucketKind, WardenRuntimeBinaryDigest, WardenVariantPurpose,
    derive_account_variant_purpose_seed, derive_account_variant_root,
};
use salvo::{FlowCtrl, http::Method, prelude::*};
use serde::Serialize;
use time::{Duration, OffsetDateTime};

use crate::{
    authorization::{
        AssignableRole, AuthorizedBackendActor, load_account_capabilities, load_account_role_names,
        require_backend_actor, require_backend_role,
    },
    error::{BackendError, render_error, render_result},
    http::state_from_depot,
    state::AppState,
    warden,
};

const WARDEN_ROUTE_MANIFEST_TTL: Duration = Duration::minutes(10);
const WARDEN_ROUTE_MANIFEST_SKEW: Duration = Duration::seconds(30);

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
        resolve_warden_wire_route(
            state,
            &actor,
            req.method(),
            &path,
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

    for (name, value) in resolution.params {
        req.params_mut().insert(name, value);
    }
    dispatch_resolved_warden_route(resolution.route, depot, req, res, ctrl).await;
    ctrl.skip_rest();
}

#[derive(Debug, Serialize)]
pub struct WardenWireRouteMapResponse {
    pub release_id: String,
    pub release_epoch: u64,
    pub seed_id: u64,
    pub seed_version: u64,
    pub not_before_epoch_ms: u64,
    pub expires_at_epoch_ms: u64,
    pub date_bucket: WardenDateBucket,
    pub route_date_buckets: BTreeMap<&'static str, WardenDateBucket>,
    pub routes: BTreeMap<&'static str, String>,
}

#[derive(Debug, Clone)]
struct RouteResolution {
    route: WireApiRoute,
    params: BTreeMap<&'static str, String>,
}

async fn warden_wire_route_map(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    now: OffsetDateTime,
) -> Result<WardenWireRouteMapResponse, BackendError> {
    let ordinary_bucket = WardenDateBucket::daily_from_unix_seconds(unix_seconds(now)?);
    let not_before = now - WARDEN_ROUTE_MANIFEST_SKEW;
    let expires_at = now + WARDEN_ROUTE_MANIFEST_TTL;
    let mut routes = BTreeMap::new();
    let mut route_date_buckets = BTreeMap::new();

    for route in ALL_WIRE_API_ROUTES
        .iter()
        .copied()
        .filter(|route| is_warden_variant_route(*route))
    {
        let template = derive_route_template(state, actor, route, now).await?;
        routes.insert(route_ts_key(route), slash_prefixed(template));
        route_date_buckets.insert(route_ts_key(route), route_date_bucket(route, now)?);
    }

    Ok(WardenWireRouteMapResponse {
        release_id: release_id(state.config.warden_route_variants.release_epoch),
        release_epoch: state.config.warden_route_variants.release_epoch,
        seed_id: state.config.warden_route_variants.seed_id,
        seed_version: state.config.warden_route_variants.seed_version,
        not_before_epoch_ms: unix_ms(not_before)?,
        expires_at_epoch_ms: unix_ms(expires_at)?,
        date_bucket: ordinary_bucket,
        route_date_buckets,
        routes,
    })
}

async fn resolve_warden_wire_route(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    method: &Method,
    path: &str,
    now: OffsetDateTime,
) -> Result<RouteResolution, BackendError> {
    for route in ALL_WIRE_API_ROUTES
        .iter()
        .copied()
        .filter(|route| is_warden_variant_route(*route))
    {
        if !method_allowed(route, method) {
            continue;
        }
        let template = derive_route_template(state, actor, route, now).await?;
        if let Some(params) = match_route_template(path, &template) {
            return Ok(RouteResolution { route, params });
        }
    }
    Err(BackendError::not_found(
        "unknown_warden_route_variant",
        "Warden route variant is not active.",
    ))
}

async fn derive_route_template(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    route: WireApiRoute,
    now: OffsetDateTime,
) -> Result<String, BackendError> {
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
        date_bucket: route_date_bucket(route, now)?,
        package_digest,
        runtime_binary_digest,
        account_policy_scope_digest,
        token_binding_digest: actor.token_binding_digest,
        token_generation_epoch: actor.token_generation_epoch,
        hardware_subject_digest,
        hardware_revocation_epoch: 0,
        route_purpose: WardenVariantPurpose::HttpEndpointRoute,
    };
    let root = derive_account_variant_root(state.config.warden_route_variants.global_seed, &input);
    let family_seed = derive_account_variant_purpose_seed(
        root,
        WardenAccountPurposeInput {
            variant_purpose: WardenVariantPurpose::HttpRouteFamily,
            logical_endpoint: b"warden_http_family",
            request_nonce: b"",
            codec_id: b"json",
            body_shape_id: b"none",
        },
    )
    .as_bytes();
    let endpoint_seed = derive_account_variant_purpose_seed(
        root,
        WardenAccountPurposeInput {
            variant_purpose: WardenVariantPurpose::HttpEndpointRoute,
            logical_endpoint: route_ts_key(route).as_bytes(),
            request_nonce: b"",
            codec_id: b"json",
            body_shape_id: route_body_shape_id(route),
        },
    )
    .as_bytes();

    Ok(route_template_from_seeds(route, family_seed, endpoint_seed))
}

fn route_template_from_seeds(
    route: WireApiRoute,
    family_seed: [u8; 32],
    endpoint_seed: [u8; 32],
) -> String {
    let mut segments = Vec::with_capacity(10);
    segments.push(opaque_segment(&family_seed, 0));
    segments.push(opaque_segment(&family_seed, 8));
    let endpoint_segment_count = 3 + usize::from(endpoint_seed[31] % 3);
    for index in 0..endpoint_segment_count {
        segments.push(opaque_segment(&endpoint_seed, (index * 5) % 24));
    }

    for param in route_params(route) {
        let insert_at = 2 + usize::from(endpoint_seed[param.len() % endpoint_seed.len()])
            % (segments.len().saturating_sub(1).max(1));
        segments.insert(insert_at.min(segments.len()), placeholder_segment(param));
    }

    segments.join("/")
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

fn route_date_bucket(
    route: WireApiRoute,
    now: OffsetDateTime,
) -> Result<WardenDateBucket, BackendError> {
    let utc_day = WardenDateBucket::daily_from_unix_seconds(unix_seconds(now)?).utc_day;
    if route_uses_per_session_bucket(route) {
        Ok(WardenDateBucket::new(
            utc_day,
            WardenDateBucketKind::PerSession,
        ))
    } else {
        Ok(WardenDateBucket::new(utc_day, WardenDateBucketKind::Daily))
    }
}

fn route_uses_per_session_bucket(route: WireApiRoute) -> bool {
    matches!(
        route,
        WireApiRoute::WardenVariantTicket
            | WireApiRoute::WardenVmProgramUnlock
            | WireApiRoute::AdminWardenUserBlock
            | WireApiRoute::AdminWardenAccountBlock
            | WireApiRoute::AdminWardenDeviceBlock
            | WireApiRoute::AdminWardenDeviceUnblock
            | WireApiRoute::AdminWardenDeviceUnblockRequest
            | WireApiRoute::AdminWardenFlagResolve
            | WireApiRoute::AdminWardenArtifactsCollection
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

fn route_body_shape_id(route: WireApiRoute) -> &'static [u8] {
    match route {
        WireApiRoute::AdminWardenUsersList
        | WireApiRoute::AdminWardenUserDetail
        | WireApiRoute::AdminWardenDeviceDetail
        | WireApiRoute::AdminWardenArtifactDetail
        | WireApiRoute::WardenVmProgramBundle => b"query",
        WireApiRoute::AdminWardenArtifactsCollection => b"artifact_json",
        _ => b"json",
    }
}

#[must_use]
pub fn is_admin_wire_path(path: &str) -> bool {
    let normalized = path.trim_matches('/');
    normalized.starts_with("u4/")
}

fn looks_like_opaque_route_candidate(path: &str) -> bool {
    path.split('/').any(is_opaque_segment)
}

fn is_opaque_segment(segment: &str) -> bool {
    segment.len() == 17
        && segment.starts_with('x')
        && segment
            .as_bytes()
            .iter()
            .skip(1)
            .all(|byte| byte.is_ascii_hexdigit())
}

fn opaque_segment(bytes: &[u8; 32], offset: usize) -> String {
    let mut segment = String::with_capacity(17);
    segment.push('x');
    for byte in &bytes[offset..offset + 8] {
        push_hex_byte(&mut segment, *byte);
    }
    segment
}

fn push_hex_byte(output: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push(HEX[usize::from(byte >> 4)] as char);
    output.push(HEX[usize::from(byte & 0x0f)] as char);
}

fn placeholder_segment(name: &str) -> String {
    let mut segment = String::with_capacity(name.len() + 2);
    segment.push('<');
    segment.push_str(name);
    segment.push('>');
    segment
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

fn slash_prefixed(path: String) -> String {
    let mut prefixed = String::with_capacity(path.len() + 1);
    prefixed.push('/');
    prefixed.push_str(&path);
    prefixed
}

fn normalized_request_path(req: &Request) -> String {
    req.uri().path().trim_matches('/').to_owned()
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
    use super::{
        WireApiRoute, is_admin_route, is_admin_wire_path, is_warden_variant_route,
        match_route_template, method_allowed, public_path, readable_path,
        route_template_from_seeds, route_ts_key,
    };
    use salvo::http::Method;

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
        let baseline =
            route_template_from_seeds(WireApiRoute::AdminWardenUserDetail, [1; 32], [2; 32]);
        let changed =
            route_template_from_seeds(WireApiRoute::AdminWardenUserDetail, [3; 32], [2; 32]);
        assert_ne!(baseline, changed);

        let actual = baseline.replace("<subject_id>", "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa");
        let captures = match_route_template(&actual, &baseline).expect("route should match");
        assert_eq!(
            captures.get("subject_id").map(String::as_str),
            Some("aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa")
        );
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
}
