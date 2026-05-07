use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::Mutex,
};

use ed25519_dalek::{Signer as _, SigningKey};
use fun_warden_core::{
    AccountPolicyScopeDigest, PairwiseDeviceSubjectDigest, ProtectedPackageId,
    WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION, WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
    WardenAccountBodyShapeInput, WardenAccountBodyShapePlan, WardenAccountCodegenVariantPlan,
    WardenAccountEndpointBodyShapePlan, WardenAccountEndpointPlan, WardenAccountRouteManifest,
    WardenAccountRoutedRequestEnvelope, WardenAccountVariantInput, WardenAccountVariantRoot,
    WardenBackendApiEndpoint, WardenClientUpdateRequiredResponse, WardenDateBucket,
    WardenHttpPathDerivationInput, WardenHttpRouteBindingInput, WardenHttpRouteBindings,
    WardenRuntimeBinaryDigest, WardenSignedRouteManifest, WardenUpdateRequiredReason,
    WardenVariantPurpose, canonical_warden_body_digest, derive_account_variant_root,
    derive_warden_account_body_shape_plan, derive_warden_account_codegen_variant_plan,
    derive_warden_account_endpoint_plan, derive_warden_account_route_family_digest,
    derive_warden_body_shape_digest, derive_warden_http_route_bindings,
    derive_warden_route_nonce_header_name, is_valid_warden_route_nonce,
    raw_warden_transport_body_digest, render_warden_http_route_template, sign_route_manifest,
};
use salvo::{
    FlowCtrl,
    http::{Method, ParseError, ResBody, StatusCode},
    prelude::*,
};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

use crate::{
    authorization::{
        AssignableRole, AuthorizedBackendActor, load_account_capabilities, load_account_role_names,
        require_backend_actor, require_backend_role,
    },
    config::WardenRouteVariantConfig,
    error::{BackendError, render_error},
    http::state_from_depot,
    request_body::{install_canonical_json_payload, install_warden_encoded_body},
    state::AppState,
    warden,
};

const WARDEN_ROUTE_MANIFEST_TTL: Duration = Duration::minutes(10);
const WARDEN_ROUTE_MANIFEST_SKEW: Duration = Duration::seconds(30);
const WARDEN_CLIENT_BUILD_ID_HEADER: &str = "x-fun-warden-client-build";
const WARDEN_RESPONSE_SCHEMA_HEADER: &str = "x-fun-warden-response-schema";
const WARDEN_RESPONSE_DIGEST_HEADER: &str = "x-fun-warden-response-digest";
const WARDEN_RESPONSE_SIGNATURE_ALGORITHM_HEADER: &str =
    "x-fun-warden-response-signature-algorithm";
const WARDEN_RESPONSE_PUBLIC_KEY_HEADER: &str = "x-fun-warden-response-public-key-ed25519";
const WARDEN_RESPONSE_SIGNATURE_HEADER: &str = "x-fun-warden-response-signature-ed25519";
const WARDEN_RESPONSE_SCHEMA: &str = "json_sha256_body_v1";
const WARDEN_RESPONSE_SIGNATURE_ALGORITHM: &str = "ed25519_sha256_body_v1";
const WARDEN_ROUTE_VARIANT_CACHE_CAPACITY: usize = 256;

macro_rules! define_wire_api_routes {
    (
        $(
            $route:ident => {
                ts: $ts:literal,
                readable: $readable:literal,
                public: $public:literal,
                admin: $admin:literal
            }
        ),+ $(,)?
    ) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum WireApiRoute {
            $($route),+
        }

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
        #[allow(
            dead_code,
            reason = "route keys remain the readable frontend/load-test alias surface"
        )]
        pub const fn route_ts_key(route: WireApiRoute) -> &'static str {
            match route {
                $(WireApiRoute::$route => $ts),+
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
    Health => { ts: "health", readable: "api/health", public: "a7/r4", admin: false },
    HealthLive => { ts: "healthLive", readable: "api/health/live", public: "a7/r4/l8", admin: false },
    HealthReady => { ts: "healthReady", readable: "api/health/ready", public: "a7/r4/t3", admin: false },
    Metrics => { ts: "metrics", readable: "api/metrics", public: "a7/m6", admin: false },
    AccountRegister => { ts: "accountRegister", readable: "api/account/register", public: "c3/n9", admin: false },
    AccountVerifyEmail => { ts: "accountVerifyEmail", readable: "api/account/verify-email", public: "c3/v4/k8", admin: false },
    AccountLogin => { ts: "accountLogin", readable: "api/account/login", public: "c3/l2", admin: false },
    AuthTicketIssue => { ts: "authTicketIssue", readable: "api/auth/ticket", public: "h6/q7", admin: false },
    AuthTicketVerify => { ts: "authTicketVerify", readable: "api/auth/ticket/verify", public: "h6/t5", admin: false },
    AuthTicketRevoke => { ts: "authTicketRevoke", readable: "api/auth/ticket/revoke", public: "h6/x4", admin: false },
    AuthLogout => { ts: "authLogout", readable: "api/auth/logout", public: "h6/d1", admin: false },
    ProfileMe => { ts: "profileMe", readable: "api/profile/me", public: "p8/s2", admin: false },
    ProfileCapabilities => { ts: "profileCapabilities", readable: "api/profile/capabilities", public: "p8/c5", admin: false },
    WardenWireRoutes => { ts: "wardenWireRoutes", readable: "api/profile/warden-wire-routes", public: "p8/w9", admin: false },
    AdminObserverRoutes => { ts: "adminObserverRoutes", readable: "api/admin/observer/routes", public: "o8/r1", admin: true },
    AdminObserverArtifactsCollection => { ts: "adminObserverArtifactsCollection", readable: "api/admin/observer/artifacts", public: "o8/a1", admin: true },
    AdminObserverArtifactDetail => { ts: "adminObserverArtifactDetail", readable: "api/admin/observer/artifacts/<artifact_id>", public: "o8/a1/<artifact_id>", admin: true },
    AdminObserverArtifactRaw => { ts: "adminObserverArtifactRaw", readable: "api/admin/observer/artifacts/<artifact_id>/raw", public: "o8/a1/<artifact_id>/raw", admin: true },
    AdminObserverTelemetryBundles => { ts: "adminObserverTelemetryBundles", readable: "api/admin/observer/telemetry/bundles", public: "o8/t1", admin: true },
    AdminObserverTelemetryBundleDetail => { ts: "adminObserverTelemetryBundleDetail", readable: "api/admin/observer/telemetry/bundles/<artifact_id>", public: "o8/t1/<artifact_id>", admin: true },
    AdminObserverTelemetryBundleRaw => { ts: "adminObserverTelemetryBundleRaw", readable: "api/admin/observer/telemetry/bundles/<artifact_id>/raw", public: "o8/t1/<artifact_id>/raw", admin: true },
    AdminObserverReportsCollection => { ts: "adminObserverReportsCollection", readable: "api/admin/observer/reports", public: "o8/r2", admin: true },
    AdminObserverReportGenerate => { ts: "adminObserverReportGenerate", readable: "api/admin/observer/reports/generate", public: "o8/r2/g7", admin: true },
    AdminObserverReportDetail => { ts: "adminObserverReportDetail", readable: "api/admin/observer/reports/<report_id>", public: "o8/r2/<report_id>", admin: true },
    AdminObserverBenchmarkRuns => { ts: "adminObserverBenchmarkRuns", readable: "api/admin/observer/benchmarks/runs", public: "o8/b1/runs", admin: true },
    AdminObserverBenchmarkBundles => { ts: "adminObserverBenchmarkBundles", readable: "api/admin/observer/benchmarks/bundles", public: "o8/b1/bundles", admin: true },
    AdminObserverBenchmarkRunDetail => { ts: "adminObserverBenchmarkRunDetail", readable: "api/admin/observer/benchmarks/runs/<run_id>", public: "o8/b1/runs/<run_id>", admin: true },
    AdminObserverBenchmarkCompare => { ts: "adminObserverBenchmarkCompare", readable: "api/admin/observer/benchmarks/compare", public: "o8/b1/compare", admin: true },
    AdminObserverDiagnosticBundles => { ts: "adminObserverDiagnosticBundles", readable: "api/admin/observer/diagnostics/bundles", public: "o8/g1/bundles", admin: true },
    AdminObserverDx12Parity => { ts: "adminObserverDx12Parity", readable: "api/admin/observer/dx12/parity", public: "o8/d1/parity", admin: true },
    AdminObserverDx12Regression => { ts: "adminObserverDx12Regression", readable: "api/admin/observer/dx12/regression", public: "o8/d1/regression", admin: true },
    AdminObserverDatasetsCollection => { ts: "adminObserverDatasetsCollection", readable: "api/admin/observer/datasets", public: "o8/s1", admin: true },
    AdminObserverDatasetSummary => { ts: "adminObserverDatasetSummary", readable: "api/admin/observer/datasets/<dataset_id>/summary", public: "o8/s1/<dataset_id>/summary", admin: true },
    AdminObserverDatasetTable => { ts: "adminObserverDatasetTable", readable: "api/admin/observer/datasets/<dataset_id>/table", public: "o8/s1/<dataset_id>/table", admin: true },
    AdminObserverWardenWorkflowBundles => { ts: "adminObserverWardenWorkflowBundles", readable: "api/admin/observer/warden/workflow-bundles", public: "o8/w1/bundles", admin: true },
    AdminUserRoleGrant => { ts: "adminUserRoleGrant", readable: "api/admin/users/<subject_id>/roles", public: "u4/<subject_id>/r7", admin: true },
    AdminUserRoleRevoke => { ts: "adminUserRoleRevoke", readable: "api/admin/users/<subject_id>/roles/<role_name>", public: "u4/<subject_id>/r7/<role_name>", admin: true },
    WardenChallenge => { ts: "wardenChallenge", readable: "api/warden/challenge", public: "x0", admin: false },
    WardenAttest => { ts: "wardenAttest", readable: "api/warden/attest", public: "x0", admin: false },
    WardenVariantCatalog => { ts: "wardenVariantCatalog", readable: "api/warden/variant/catalog", public: "x0", admin: false },
    WardenVariantTicket => { ts: "wardenVariantTicket", readable: "api/warden/variant/ticket", public: "x0", admin: false },
    WardenVmProgramUnlock => { ts: "wardenVmProgramUnlock", readable: "api/warden/vm-program/unlock", public: "x0", admin: false },
    WardenVmProgramBundle => { ts: "wardenVmProgramBundle", readable: "api/warden/vm-program/bundle/<bundle_ref>", public: "x0", admin: false },
    WardenEquivalenceReport => { ts: "wardenEquivalenceReport", readable: "api/warden/equivalence/report", public: "x0", admin: false },
    WardenRuntimeEvidence => { ts: "wardenRuntimeEvidence", readable: "api/warden/runtime/evidence", public: "x0", admin: false },
    AdminWardenUsersList => { ts: "adminWardenUsersList", readable: "api/admin/warden/users", public: "x0", admin: true },
    AdminWardenUserDetail => { ts: "adminWardenUserDetail", readable: "api/admin/warden/users/<subject_id>", public: "x0", admin: true },
    AdminWardenUserBlock => { ts: "adminWardenUserBlock", readable: "api/admin/warden/users/<subject_id>/block", public: "x0", admin: true },
    AdminWardenAccountBlock => { ts: "adminWardenAccountBlock", readable: "api/admin/warden/accounts/<subject_id>/block", public: "x0", admin: true },
    AdminWardenDeviceDetail => { ts: "adminWardenDeviceDetail", readable: "api/admin/warden/devices/<device_subject_id>", public: "x0", admin: true },
    AdminWardenDeviceBlock => { ts: "adminWardenDeviceBlock", readable: "api/admin/warden/devices/<device_subject_id>/block", public: "x0", admin: true },
    AdminWardenDeviceUnblock => { ts: "adminWardenDeviceUnblock", readable: "api/admin/warden/devices/<device_subject_id>/unblock", public: "x0", admin: true },
    AdminWardenDeviceUnblockRequest => { ts: "adminWardenDeviceUnblockRequest", readable: "api/admin/warden/devices/<device_subject_id>/unblock-request", public: "x0", admin: true },
    AdminWardenFlagResolve => { ts: "adminWardenFlagResolve", readable: "api/admin/warden/flags/<flag_id>/resolve", public: "x0", admin: true },
    AdminWardenArtifactsCollection => { ts: "adminWardenArtifactsCollection", readable: "api/admin/warden/artifacts", public: "x0", admin: true },
    AdminWardenArtifactDetail => { ts: "adminWardenArtifactDetail", readable: "api/admin/warden/artifacts/<artifact_id>", public: "x0", admin: true },
}

#[handler]
pub async fn issue_warden_wire_routes(depot: &Depot, req: &mut Request, res: &mut Response) {
    let state = match state_from_depot(depot) {
        Ok(state) => state,
        Err(error) => {
            render_error(res, error);
            return;
        }
    };
    let actor = match require_backend_role(state, req, AssignableRole::Developer).await {
        Ok(actor) => actor,
        Err(error) => {
            render_error(res, error);
            stamp_warden_response_digest(&state.config.warden_root_key, res);
            return;
        }
    };
    if ensure_current_warden_client_build(
        &state.config.warden_route_variants.min_client_build_id,
        &request_header_values(req),
    )
    .is_err()
    {
        render_warden_update_required(
            res,
            &state.config.warden_route_variants,
            WardenUpdateRequiredReason::ClientBuildTooOld,
            false,
        );
        stamp_warden_response_digest(&state.config.warden_root_key, res);
        return;
    }

    match warden_wire_route_map(state, &actor, OffsetDateTime::now_utc()).await {
        Ok(payload) => res.render(Json(payload)),
        Err(error) if is_update_required(&error) => render_warden_update_required(
            res,
            &state.config.warden_route_variants,
            WardenUpdateRequiredReason::RouteVariantRevoked,
            true,
        ),
        Err(error) => render_error(res, error),
    }
    stamp_warden_response_digest(&state.config.warden_root_key, res);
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
            } else if is_update_required(&error) {
                if let Ok(state) = state_from_depot(depot) {
                    render_warden_update_required(
                        res,
                        &state.config.warden_route_variants,
                        WardenUpdateRequiredReason::UnknownRouteVariant,
                        true,
                    );
                    stamp_warden_response_digest(&state.config.warden_root_key, res);
                } else {
                    render_error(res, error);
                }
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
    if let Ok(state) = state_from_depot(depot) {
        stamp_warden_response_digest(&state.config.warden_root_key, res);
    }
    ctrl.skip_rest();
}

pub type WardenWireRouteMapResponse = WardenSignedRouteManifest;

#[derive(Default)]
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

impl fmt::Debug for WardenRouteNonceReplayCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seen_count = self.seen.try_lock().map(|seen| seen.len()).ok();
        formatter
            .debug_struct("WardenRouteNonceReplayCache")
            .field("seen_count", &seen_count)
            .finish()
    }
}

#[derive(Default)]
pub struct WardenRouteVariantCache {
    roots: Mutex<WardenRouteCacheMap<WardenCachedRouteRoot>>,
    manifests: Mutex<WardenRouteCacheMap<WardenAccountRouteManifest>>,
}

impl WardenRouteVariantCache {
    fn root_or_insert_with(
        &self,
        key: WardenRouteCacheKey,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        derive: impl FnOnce() -> WardenCachedRouteRoot,
    ) -> Result<WardenCachedRouteRoot, BackendError> {
        let mut roots = self.roots.lock().map_err(|_| route_cache_unavailable())?;
        roots.prune(now);
        if let Some(cached) = roots.get(key, now) {
            return Ok(cached);
        }
        let root = derive();
        roots.insert(key, root, expires_at);
        Ok(root)
    }

    fn manifest_or_insert_with(
        &self,
        key: WardenRouteCacheKey,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        derive: impl FnOnce() -> Result<WardenAccountRouteManifest, BackendError>,
    ) -> Result<WardenAccountRouteManifest, BackendError> {
        let mut manifests = self
            .manifests
            .lock()
            .map_err(|_| route_cache_unavailable())?;
        manifests.prune(now);
        if let Some(cached) = manifests.get(key, now) {
            return Ok(cached);
        }
        let manifest = derive()?;
        manifests.insert(key, manifest.clone(), expires_at);
        Ok(manifest)
    }
}

struct WardenRouteCacheMap<T> {
    entries: BTreeMap<WardenRouteCacheKey, WardenCachedValue<T>>,
    order: VecDeque<WardenRouteCacheKey>,
}

impl<T> fmt::Debug for WardenRouteCacheMap<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenRouteCacheMap")
            .field("entry_count", &self.entries.len())
            .field("order_count", &self.order.len())
            .finish()
    }
}

impl<T> Default for WardenRouteCacheMap<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<T: Clone> WardenRouteCacheMap<T> {
    fn get(&mut self, key: WardenRouteCacheKey, now: OffsetDateTime) -> Option<T> {
        let entry = self.entries.get(&key)?;
        if entry.expires_at <= now {
            return None;
        }
        let value = entry.value.clone();
        self.touch(key);
        Some(value)
    }

    fn insert(&mut self, key: WardenRouteCacheKey, value: T, expires_at: OffsetDateTime) {
        if self.entries.contains_key(&key) {
            self.touch(key);
        } else {
            self.order.push_back(key);
        }
        self.entries
            .insert(key, WardenCachedValue { value, expires_at });
        while self.entries.len() > WARDEN_ROUTE_VARIANT_CACHE_CAPACITY {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    fn prune(&mut self, now: OffsetDateTime) {
        self.entries.retain(|_, entry| entry.expires_at > now);
        self.order.retain(|key| self.entries.contains_key(key));
    }

    fn touch(&mut self, key: WardenRouteCacheKey) {
        self.order.retain(|candidate| *candidate != key);
        self.order.push_back(key);
    }
}

#[derive(Debug, Clone)]
struct WardenCachedValue<T> {
    value: T,
    expires_at: OffsetDateTime,
}

impl fmt::Debug for WardenRouteVariantCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let root_count = self.roots.try_lock().map(|roots| roots.entries.len()).ok();
        let manifest_count = self
            .manifests
            .try_lock()
            .map(|manifests| manifests.entries.len())
            .ok();
        formatter
            .debug_struct("WardenRouteVariantCache")
            .field("root_count", &root_count)
            .field("manifest_count", &manifest_count)
            .finish()
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct WardenRouteCacheKey([u8; 32]);

impl fmt::Debug for WardenRouteCacheKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenRouteCacheKey")
            .field("digest_prefix", &warden::digest_prefix(&self.0))
            .finish()
    }
}

#[derive(Clone, Copy)]
struct WardenCachedRouteRoot {
    account_variant_root: WardenAccountVariantRoot,
    account_route_family_digest: [u8; 32],
}

impl fmt::Debug for WardenCachedRouteRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenCachedRouteRoot")
            .field("account_variant_root", &self.account_variant_root)
            .field(
                "account_route_family_digest_prefix",
                &warden::digest_prefix(&self.account_route_family_digest),
            )
            .finish()
    }
}

#[derive(Clone, Copy)]
struct WardenRouteContext {
    package_digest: ProtectedPackageId,
    runtime_binary_digest: WardenRuntimeBinaryDigest,
    account_policy_scope_digest: AccountPolicyScopeDigest,
    hardware_subject_digest: PairwiseDeviceSubjectDigest,
    hardware_run_proof_digest: [u8; 32],
    hardware_revocation_epoch: u64,
    account_variant_root: WardenAccountVariantRoot,
    account_route_family_digest: [u8; 32],
    cache_key: WardenRouteCacheKey,
    date_bucket: WardenDateBucket,
    release_epoch: u64,
    release_salt_digest: [u8; 32],
    codec_set_epoch: u64,
    body_shape_set_epoch: u64,
    backend_route_policy_epoch: u64,
}

impl fmt::Debug for WardenRouteContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WardenRouteContext")
            .field(
                "package_digest_prefix",
                &warden::digest_prefix(&self.package_digest.as_bytes()),
            )
            .field(
                "runtime_binary_digest_prefix",
                &warden::digest_prefix(&self.runtime_binary_digest.as_bytes()),
            )
            .field(
                "account_policy_scope_digest_prefix",
                &warden::digest_prefix(&self.account_policy_scope_digest.as_bytes()),
            )
            .field(
                "hardware_subject_digest_prefix",
                &warden::digest_prefix(&self.hardware_subject_digest.as_bytes()),
            )
            .field(
                "hardware_run_proof_digest_prefix",
                &warden::digest_prefix(&self.hardware_run_proof_digest),
            )
            .field("hardware_revocation_epoch", &self.hardware_revocation_epoch)
            .field("account_variant_root", &self.account_variant_root)
            .field(
                "account_route_family_digest_prefix",
                &warden::digest_prefix(&self.account_route_family_digest),
            )
            .field("cache_key", &self.cache_key)
            .field("date_bucket", &self.date_bucket)
            .field("release_epoch", &self.release_epoch)
            .field(
                "release_salt_digest_prefix",
                &warden::digest_prefix(&self.release_salt_digest),
            )
            .field("codec_set_epoch", &self.codec_set_epoch)
            .field("body_shape_set_epoch", &self.body_shape_set_epoch)
            .field(
                "backend_route_policy_epoch",
                &self.backend_route_policy_epoch,
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
struct WardenEndpointRuntimeContract {
    logical_endpoint: WardenBackendApiEndpoint,
    route: WireApiRoute,
    params: &'static [&'static str],
}

#[derive(Debug, Clone)]
struct RouteResolution {
    route: WireApiRoute,
    params: BTreeMap<&'static str, String>,
    method: Method,
    context: WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    body_shape_plan: WardenAccountBodyShapePlan,
    codegen_variant_plan: WardenAccountCodegenVariantPlan,
    routed_envelope: WardenAccountRoutedRequestEnvelope,
}

async fn warden_wire_route_map(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    now: OffsetDateTime,
) -> Result<WardenWireRouteMapResponse, BackendError> {
    let date_bucket = WardenDateBucket::daily_from_unix_seconds(unix_seconds(now)?);
    let not_before = now - WARDEN_ROUTE_MANIFEST_SKEW;
    let expires_at = now + WARDEN_ROUTE_MANIFEST_TTL;
    let context = warden_route_context(state, actor, date_bucket, now).await?;
    let manifest_key = context.cache_key;

    let manifest = state.warden_route_variant_cache.manifest_or_insert_with(
        manifest_key,
        now,
        expires_at,
        || build_warden_route_manifest(state, actor, &context, not_before, expires_at),
    )?;
    Ok(sign_warden_route_manifest(state, &manifest))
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
    let context = warden_route_context(state, actor, date_bucket, now).await?;
    ensure_active_release_epoch(state, &context)?;
    let nonce_expires_at = now + WARDEN_ROUTE_MANIFEST_TTL + WARDEN_ROUTE_MANIFEST_SKEW;
    let manifest = state.warden_route_variant_cache.manifest_or_insert_with(
        context.cache_key,
        now,
        now + WARDEN_ROUTE_MANIFEST_TTL,
        || {
            build_warden_route_manifest(
                state,
                actor,
                &context,
                now,
                now + WARDEN_ROUTE_MANIFEST_TTL,
            )
        },
    )?;

    for plan in manifest.endpoint_plans.iter().copied() {
        let Some(contract) = warden_endpoint_contract(plan.logical_endpoint) else {
            continue;
        };
        if !method_allowed(contract.route, method) {
            continue;
        }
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
        let template = derive_route_template(&context, contract, plan, request_nonce);
        if let Some(params) = match_route_template(path, &template) {
            let route_bindings =
                validated_route_bindings(&context, plan, request_nonce, query_pairs, headers)?;
            if plan.per_request_path_rotation {
                let replay_key = route_nonce_replay_key(
                    state,
                    actor,
                    plan.logical_endpoint,
                    request_nonce,
                    context.account_route_family_digest,
                );
                state
                    .warden_route_nonce_cache
                    .insert_once(replay_key, now, nonce_expires_at)?;
            }
            let body_shape_plan = body_shape_plan_for_context(&context, plan);
            let codegen_variant_plan =
                derive_warden_account_codegen_variant_plan(context.account_variant_root)
                    .map_err(|_| BackendError::Crypto)?;
            let routed_envelope = build_routed_request_envelope(
                &context,
                plan,
                &body_shape_plan,
                request_nonce,
                path,
                &route_bindings,
            );
            return Ok(RouteResolution {
                route: contract.route,
                params,
                method: method.clone(),
                context,
                plan,
                body_shape_plan,
                codegen_variant_plan,
                routed_envelope,
            });
        }
    }
    Err(BackendError::update_required())
}

async fn warden_route_context(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    date_bucket: WardenDateBucket,
    now: OffsetDateTime,
) -> Result<WardenRouteContext, BackendError> {
    let package_digest = ProtectedPackageId::new(state.config.warden_route_variants.package_digest)
        .map_err(|_| BackendError::Crypto)?;
    let runtime_binary_digest =
        WardenRuntimeBinaryDigest::new(state.config.warden_route_variants.runtime_binary_digest)
            .map_err(|_| BackendError::Crypto)?;
    let account_policy_scope_digest = account_policy_scope_digest(state, actor).await?;
    let hardware_subject_digest = hardware_subject_digest(state, actor).await?;
    let hardware_run_proof_digest = route_hardware_run_proof_digest(
        state,
        actor.token_binding_digest,
        actor.token_generation_epoch,
        hardware_subject_digest,
    );
    let hardware_revocation_epoch = 0;
    let input = WardenAccountVariantInput {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        seed_id: state.config.warden_route_variants.seed_id,
        seed_version: state.config.warden_route_variants.seed_version,
        release_epoch: state.config.warden_route_variants.release_epoch,
        release_salt_digest: state.config.warden_route_variants.release_salt_digest,
        codec_set_epoch: state.config.warden_route_variants.codec_set_epoch,
        body_shape_set_epoch: state.config.warden_route_variants.body_shape_set_epoch,
        backend_route_policy_epoch: state
            .config
            .warden_route_variants
            .backend_route_policy_epoch,
        date_bucket,
        package_digest,
        runtime_binary_digest,
        account_policy_scope_digest,
        token_binding_digest: actor.token_binding_digest,
        token_generation_epoch: actor.token_generation_epoch,
        hardware_subject_digest,
        hardware_run_proof_digest,
        hardware_revocation_epoch,
        route_purpose: WardenVariantPurpose::HttpRoute,
    };
    let cache_key = route_variant_cache_key(
        state,
        state.config.warden_route_variants.release_epoch,
        date_bucket,
        account_policy_scope_digest,
        actor.token_generation_epoch,
        hardware_subject_digest,
        hardware_run_proof_digest,
        hardware_revocation_epoch,
        None,
        "",
    );
    let cached_root = state.warden_route_variant_cache.root_or_insert_with(
        cache_key,
        now,
        now + WARDEN_ROUTE_MANIFEST_TTL,
        || {
            let root =
                derive_account_variant_root(state.config.warden_route_variants.global_seed, &input);
            WardenCachedRouteRoot {
                account_variant_root: root,
                account_route_family_digest: derive_warden_account_route_family_digest(root),
            }
        },
    )?;
    let context = WardenRouteContext {
        package_digest,
        runtime_binary_digest,
        account_policy_scope_digest,
        hardware_subject_digest,
        hardware_run_proof_digest,
        hardware_revocation_epoch,
        account_variant_root: cached_root.account_variant_root,
        account_route_family_digest: cached_root.account_route_family_digest,
        cache_key,
        date_bucket,
        release_epoch: state.config.warden_route_variants.release_epoch,
        release_salt_digest: state.config.warden_route_variants.release_salt_digest,
        codec_set_epoch: state.config.warden_route_variants.codec_set_epoch,
        body_shape_set_epoch: state.config.warden_route_variants.body_shape_set_epoch,
        backend_route_policy_epoch: state
            .config
            .warden_route_variants
            .backend_route_policy_epoch,
    };
    ensure_route_revocation_current(state, &context, actor)?;
    Ok(context)
}

fn build_warden_route_manifest(
    state: &AppState,
    actor: &AuthorizedBackendActor,
    context: &WardenRouteContext,
    not_before: OffsetDateTime,
    expires_at: OffsetDateTime,
) -> Result<WardenAccountRouteManifest, BackendError> {
    let endpoint_plans = warden_endpoint_contracts()
        .map(|contract| endpoint_plan_for_contract(context, contract))
        .collect::<Vec<_>>();
    let body_shape_plans = endpoint_plans
        .iter()
        .map(|plan| WardenAccountEndpointBodyShapePlan {
            logical_endpoint: plan.logical_endpoint,
            body_shape_plan: body_shape_plan_for_context(context, *plan),
        })
        .collect::<Vec<_>>();

    Ok(WardenAccountRouteManifest {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        release_epoch: state.config.warden_route_variants.release_epoch,
        seed_id: state.config.warden_route_variants.seed_id,
        seed_version: state.config.warden_route_variants.seed_version,
        release_salt_digest: context.release_salt_digest,
        codec_set_epoch: context.codec_set_epoch,
        body_shape_set_epoch: context.body_shape_set_epoch,
        backend_route_policy_epoch: context.backend_route_policy_epoch,
        date_bucket: context.date_bucket,
        account_policy_scope_digest: context.account_policy_scope_digest,
        hardware_subject_digest: context.hardware_subject_digest,
        token_generation_epoch: actor.token_generation_epoch,
        package_digest: context.package_digest,
        runtime_binary_digest: context.runtime_binary_digest,
        not_before_epoch_ms: unix_ms(not_before)?,
        expires_at_epoch_ms: unix_ms(expires_at)?,
        min_client_build_id: state
            .config
            .warden_route_variants
            .min_client_build_id
            .clone(),
        account_route_family_digest: context.account_route_family_digest,
        endpoint_plans,
        body_shape_plans,
    })
}

fn derive_route_template(
    context: &WardenRouteContext,
    contract: WardenEndpointRuntimeContract,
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
        contract.params,
    )
}

fn endpoint_plan_for_contract(
    context: &WardenRouteContext,
    contract: WardenEndpointRuntimeContract,
) -> WardenAccountEndpointPlan {
    let plan = derive_warden_account_endpoint_plan(
        context.account_variant_root,
        context.account_route_family_digest,
        contract.logical_endpoint,
    );
    debug_assert!(warden::body_codec::is_supported_warden_body_codec(
        plan.codec
    ));
    plan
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

fn warden_endpoint_contracts() -> impl Iterator<Item = WardenEndpointRuntimeContract> {
    WardenBackendApiEndpoint::ALL
        .iter()
        .copied()
        .filter_map(warden_endpoint_contract)
}

fn warden_endpoint_contract(
    logical_endpoint: WardenBackendApiEndpoint,
) -> Option<WardenEndpointRuntimeContract> {
    let (route, params) = match logical_endpoint {
        WardenBackendApiEndpoint::Challenge => (WireApiRoute::WardenChallenge, &[][..]),
        WardenBackendApiEndpoint::Attestation => (WireApiRoute::WardenAttest, &[][..]),
        WardenBackendApiEndpoint::VariantCatalog => (WireApiRoute::WardenVariantCatalog, &[][..]),
        WardenBackendApiEndpoint::VariantTicket => (WireApiRoute::WardenVariantTicket, &[][..]),
        WardenBackendApiEndpoint::VmProgramUnlock => (WireApiRoute::WardenVmProgramUnlock, &[][..]),
        WardenBackendApiEndpoint::VmProgramBundle => {
            (WireApiRoute::WardenVmProgramBundle, &["bundle_ref"][..])
        }
        WardenBackendApiEndpoint::EquivalenceReport => {
            (WireApiRoute::WardenEquivalenceReport, &[][..])
        }
        WardenBackendApiEndpoint::RuntimeEvidence => (WireApiRoute::WardenRuntimeEvidence, &[][..]),
        WardenBackendApiEndpoint::AdminWardenUsersList => {
            (WireApiRoute::AdminWardenUsersList, &[][..])
        }
        WardenBackendApiEndpoint::AdminWardenUserDetail => {
            (WireApiRoute::AdminWardenUserDetail, &["subject_id"][..])
        }
        WardenBackendApiEndpoint::AdminWardenUserBlock => {
            (WireApiRoute::AdminWardenUserBlock, &["subject_id"][..])
        }
        WardenBackendApiEndpoint::AdminWardenAccountBlock => {
            (WireApiRoute::AdminWardenAccountBlock, &["subject_id"][..])
        }
        WardenBackendApiEndpoint::AdminWardenDeviceDetail => (
            WireApiRoute::AdminWardenDeviceDetail,
            &["device_subject_id"][..],
        ),
        WardenBackendApiEndpoint::AdminWardenDeviceBlock => (
            WireApiRoute::AdminWardenDeviceBlock,
            &["device_subject_id"][..],
        ),
        WardenBackendApiEndpoint::AdminWardenDeviceUnblock => (
            WireApiRoute::AdminWardenDeviceUnblock,
            &["device_subject_id"][..],
        ),
        WardenBackendApiEndpoint::AdminWardenDeviceUnblockRequest => (
            WireApiRoute::AdminWardenDeviceUnblockRequest,
            &["device_subject_id"][..],
        ),
        WardenBackendApiEndpoint::AdminWardenFlagResolve => {
            (WireApiRoute::AdminWardenFlagResolve, &["flag_id"][..])
        }
        WardenBackendApiEndpoint::AdminWardenArtifactsCollection => {
            (WireApiRoute::AdminWardenArtifactsCollection, &[][..])
        }
        WardenBackendApiEndpoint::AdminWardenArtifactDetail => (
            WireApiRoute::AdminWardenArtifactDetail,
            &["artifact_id"][..],
        ),
        _ => return None,
    };
    Some(WardenEndpointRuntimeContract {
        logical_endpoint,
        route,
        params,
    })
}

fn request_nonce_for_plan(
    headers: &BTreeMap<String, String>,
    account_route_family_digest: [u8; 32],
    plan: WardenAccountEndpointPlan,
) -> Option<&str> {
    let header_name = derive_warden_route_nonce_header_name(account_route_family_digest, plan);
    headers.get(&header_name).map(String::as_str)
}

#[cfg(test)]
fn validate_route_binding_shapes(
    context: &WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    request_nonce: &str,
    query_pairs: &[(String, String)],
    headers: &BTreeMap<String, String>,
) -> Result<(), BackendError> {
    validated_route_bindings(context, plan, request_nonce, query_pairs, headers).map(|_| ())
}

fn validated_route_bindings(
    context: &WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    request_nonce: &str,
    query_pairs: &[(String, String)],
    headers: &BTreeMap<String, String>,
) -> Result<WardenHttpRouteBindings, BackendError> {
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

    Ok(expected)
}

fn build_routed_request_envelope(
    context: &WardenRouteContext,
    plan: WardenAccountEndpointPlan,
    body_shape_plan: &WardenAccountBodyShapePlan,
    request_nonce: &str,
    path: &str,
    route_bindings: &WardenHttpRouteBindings,
) -> WardenAccountRoutedRequestEnvelope {
    WardenAccountRoutedRequestEnvelope {
        schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        release_epoch: context.release_epoch,
        date_bucket: context.date_bucket,
        account_route_family_digest: context.account_route_family_digest,
        logical_endpoint: plan.logical_endpoint,
        codec: plan.codec,
        body_shape_id: body_shape_plan.body_shape_id,
        request_nonce_digest: digest_route_bytes(
            b"fun-backend:warden:routed_request:nonce:v1",
            request_nonce.as_bytes(),
        ),
        path_digest: digest_route_bytes(
            b"fun-backend:warden:routed_request:path:v1",
            path.as_bytes(),
        ),
        query_digest: digest_route_binding_pairs(
            b"fun-backend:warden:routed_request:query:v1",
            &route_bindings.query,
            &[],
        ),
        cookie_digest: digest_route_binding_pairs(
            b"fun-backend:warden:routed_request:cookie:v1",
            &route_bindings.cookies,
            &[(
                "cookie_envelope_header",
                route_bindings.cookie_envelope_header_name.as_str(),
            )],
        ),
        header_digest: digest_route_binding_pairs(
            b"fun-backend:warden:routed_request:header:v1",
            &route_bindings.headers,
            &[],
        ),
        canonical_logical_request_digest: digest_route_bytes(
            b"fun-backend:warden:routed_request:canonical_logical_empty:v1",
            &[],
        ),
    }
}

async fn install_warden_body_variant_payload(
    state: &AppState,
    req: &mut Request,
    resolution: &RouteResolution,
) -> Result<(), BackendError> {
    if resolution.method != Method::POST || !route_uses_variant_body(resolution.route) {
        req.extensions_mut()
            .insert(resolution.routed_envelope.clone());
        req.extensions_mut().insert(resolution.codegen_variant_plan);
        return Ok(());
    }
    if !warden::body_codec::is_supported_warden_body_codec(resolution.body_shape_plan.codec) {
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
    let decoded = decode_warden_body_variant_payload(resolution, &body, logical_limit)?;
    let mut routed_envelope = resolution.routed_envelope.clone();
    routed_envelope.canonical_logical_request_digest = decoded.canonical_logical_request_digest;
    req.extensions_mut().insert(routed_envelope);
    req.extensions_mut().insert(resolution.codegen_variant_plan);
    install_warden_encoded_body(req, decoded.encoded_body);
    install_canonical_json_payload(req, decoded.payload);
    Ok(())
}

#[derive(Debug, Clone)]
struct DecodedWardenBodyVariant {
    payload: Vec<u8>,
    encoded_body: fun_warden_core::WardenEncodedBody,
    canonical_logical_request_digest: [u8; 32],
}

fn decode_warden_body_variant_payload(
    resolution: &RouteResolution,
    body: &[u8],
    logical_limit: usize,
) -> Result<DecodedWardenBodyVariant, BackendError> {
    let canonical = warden::body_codec::decode_warden_body_variant(
        resolution.body_shape_plan.codec,
        &resolution.body_shape_plan,
        body,
    )?;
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
    let canonical_logical_request_digest = canonical_warden_body_digest(&canonical);
    let raw_transport_digest = raw_warden_transport_body_digest(resolution.plan.codec, body);
    let encoded_body = fun_warden_core::WardenEncodedBody {
        codec: resolution.plan.codec,
        raw_bytes: body.to_vec(),
        raw_transport_digest,
        canonical_logical_digest: canonical_logical_request_digest,
    };
    Ok(DecodedWardenBodyVariant {
        payload: canonical.payload,
        encoded_body,
        canonical_logical_request_digest,
    })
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
    logical_endpoint: WardenBackendApiEndpoint,
    request_nonce: &str,
    account_route_family_digest: [u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(&state.config.warden_route_variants.global_seed);
    update_hash_part(&mut hasher, b"fun-backend:warden:route_nonce_replay:v1");
    update_hash_part(&mut hasher, actor.account_id.as_bytes());
    update_hash_part(&mut hasher, actor.subject_id.as_bytes());
    update_hash_part(&mut hasher, logical_endpoint.as_str().as_bytes());
    update_hash_u16(&mut hasher, logical_endpoint.discriminant());
    update_hash_part(&mut hasher, request_nonce.as_bytes());
    update_hash_part(&mut hasher, &account_route_family_digest);
    update_hash_u64(
        &mut hasher,
        state.config.warden_route_variants.release_epoch,
    );
    *hasher.finalize().as_bytes()
}

fn route_hardware_run_proof_digest(
    state: &AppState,
    token_binding_digest: [u8; 32],
    token_generation_epoch: u64,
    hardware_subject_digest: PairwiseDeviceSubjectDigest,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(&state.config.warden_route_variants.global_seed);
    update_hash_part(
        &mut hasher,
        b"fun-backend:warden:route_hardware_run_proof_digest:v1",
    );
    update_hash_part(&mut hasher, &hardware_subject_digest.as_bytes());
    update_hash_part(&mut hasher, &token_binding_digest);
    update_hash_u64(&mut hasher, token_generation_epoch);
    update_hash_u64(
        &mut hasher,
        state.config.warden_route_variants.release_epoch,
    );
    *hasher.finalize().as_bytes()
}

fn stamp_warden_response_digest(root_key: &[u8; 32], res: &mut Response) {
    let body = res.take_body();
    match body {
        ResBody::Once(bytes) => {
            let digest = Sha256::digest(&bytes);
            let _ = res.add_header(WARDEN_RESPONSE_SCHEMA_HEADER, WARDEN_RESPONSE_SCHEMA, true);
            let _ = res.add_header(
                WARDEN_RESPONSE_DIGEST_HEADER,
                warden::encode_hex(&digest),
                true,
            );
            stamp_warden_response_signature(root_key, res, &digest);
            res.body(bytes);
        }
        other => {
            let _ = res.add_header(WARDEN_RESPONSE_SCHEMA_HEADER, WARDEN_RESPONSE_SCHEMA, true);
            res.replace_body(other);
        }
    }
}

fn stamp_warden_response_signature(root_key: &[u8; 32], res: &mut Response, digest: &[u8]) {
    let signing_key = warden_response_signing_key(root_key);
    let signature = signing_key.sign(digest);
    let _ = res.add_header(
        WARDEN_RESPONSE_SIGNATURE_ALGORITHM_HEADER,
        WARDEN_RESPONSE_SIGNATURE_ALGORITHM,
        true,
    );
    let _ = res.add_header(
        WARDEN_RESPONSE_PUBLIC_KEY_HEADER,
        warden::encode_hex(signing_key.verifying_key().as_bytes()),
        true,
    );
    let _ = res.add_header(
        WARDEN_RESPONSE_SIGNATURE_HEADER,
        warden::encode_hex(&signature.to_bytes()),
        true,
    );
}

fn warden_response_signing_key(root_key: &[u8; 32]) -> SigningKey {
    let mut hasher = blake3::Hasher::new_keyed(root_key);
    hasher.update(b"fun-backend:warden:response_signing_key:v1");
    SigningKey::from_bytes(hasher.finalize().as_bytes())
}

fn sign_warden_route_manifest(
    state: &AppState,
    manifest: &WardenAccountRouteManifest,
) -> WardenSignedRouteManifest {
    let signing_key =
        SigningKey::from_bytes(&state.config.warden_route_variants.manifest_signing_key);
    WardenSignedRouteManifest {
        schema_version: manifest.schema_version,
        manifest: manifest.clone(),
        signature: sign_route_manifest(
            &signing_key,
            manifest,
            state.config.warden_route_variants.manifest_signing_key_id,
        ),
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
            _ => render_error(res, BackendError::update_required()),
        },
        WireApiRoute::AdminWardenArtifactDetail => {
            Handler::handle(&warden::artifacts::get_artifact, req, depot, res, ctrl).await
        }
        _ => render_error(res, BackendError::update_required()),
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

    Err(BackendError::forbidden(
        "warden_hardware_subject_required",
        "Warden hardware subject validation is required.",
    ))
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

#[must_use]
pub fn is_admin_wire_path(path: &str) -> bool {
    let normalized = path.trim_matches('/');
    normalized.starts_with("u4/") || normalized.starts_with("o8/")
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
    BackendError::update_required()
}

fn is_update_required(error: &BackendError) -> bool {
    error.code() == "update_required"
}

fn render_warden_update_required(
    res: &mut Response,
    config: &WardenRouteVariantConfig,
    reason: WardenUpdateRequiredReason,
    route_epoch_expired: bool,
) {
    res.status_code(StatusCode::UPGRADE_REQUIRED);
    res.render(Json(WardenClientUpdateRequiredResponse::new(
        config.release_epoch,
        config.min_client_build_id.clone(),
        reason,
        route_epoch_expired,
    )));
}

fn route_cache_unavailable() -> BackendError {
    BackendError::service_unavailable(
        "warden_route_variant_cache_unavailable",
        "Warden route validation is temporarily unavailable.",
    )
}

fn ensure_current_warden_client_build(
    expected_client_build_id: &str,
    headers: &BTreeMap<String, String>,
) -> Result<(), BackendError> {
    if headers
        .get(WARDEN_CLIENT_BUILD_ID_HEADER)
        .map(String::as_str)
        == Some(expected_client_build_id)
    {
        return Ok(());
    }
    Err(BackendError::update_required())
}

fn ensure_active_release_epoch(
    state: &AppState,
    context: &WardenRouteContext,
) -> Result<(), BackendError> {
    if context.release_epoch != state.config.warden_route_variants.release_epoch {
        return Err(BackendError::update_required());
    }
    Ok(())
}

fn ensure_route_revocation_current(
    state: &AppState,
    context: &WardenRouteContext,
    actor: &AuthorizedBackendActor,
) -> Result<(), BackendError> {
    if route_revocation_requires_update(
        &state.config.warden_route_variants,
        actor.token_generation_epoch,
        context.hardware_revocation_epoch,
        context.account_route_family_digest,
    ) {
        return Err(BackendError::update_required());
    }
    Ok(())
}

fn route_revocation_requires_update(
    config: &WardenRouteVariantConfig,
    token_generation_epoch: u64,
    hardware_revocation_epoch: u64,
    account_route_family_digest: [u8; 32],
) -> bool {
    let revocations = &config.emergency_revocations;
    config.seed_version < revocations.min_seed_version
        || config.release_epoch < revocations.min_release_epoch
        || token_generation_epoch < revocations.min_token_generation_epoch
        || hardware_revocation_epoch < revocations.min_hardware_revocation_epoch
        || revocations
            .revoked_route_family_digests
            .contains(&account_route_family_digest)
}

#[allow(clippy::too_many_arguments)]
fn route_variant_cache_key(
    state: &AppState,
    release_epoch: u64,
    date_bucket: WardenDateBucket,
    account_policy_scope_digest: AccountPolicyScopeDigest,
    token_generation_epoch: u64,
    hardware_subject_digest: PairwiseDeviceSubjectDigest,
    hardware_run_proof_digest: [u8; 32],
    hardware_revocation_epoch: u64,
    logical_endpoint: Option<WardenBackendApiEndpoint>,
    request_nonce: &str,
) -> WardenRouteCacheKey {
    let mut hasher = blake3::Hasher::new_keyed(&state.config.warden_route_variants.global_seed);
    update_hash_part(&mut hasher, b"fun-backend:warden:route_variant_cache:v1");
    update_hash_u64(&mut hasher, release_epoch);
    update_hash_part(
        &mut hasher,
        &state.config.warden_route_variants.release_salt_digest,
    );
    update_hash_u64(
        &mut hasher,
        state.config.warden_route_variants.codec_set_epoch,
    );
    update_hash_u64(
        &mut hasher,
        state.config.warden_route_variants.body_shape_set_epoch,
    );
    update_hash_u64(
        &mut hasher,
        state
            .config
            .warden_route_variants
            .backend_route_policy_epoch,
    );
    update_hash_part(
        &mut hasher,
        state
            .config
            .warden_route_variants
            .min_client_build_id
            .as_bytes(),
    );
    update_hash_u32(&mut hasher, date_bucket.utc_day);
    update_hash_u16(&mut hasher, date_bucket.bucket_kind.discriminant());
    update_hash_part(&mut hasher, &account_policy_scope_digest.as_bytes());
    update_hash_u64(&mut hasher, token_generation_epoch);
    update_hash_part(&mut hasher, &hardware_subject_digest.as_bytes());
    update_hash_part(&mut hasher, &hardware_run_proof_digest);
    update_hash_u64(&mut hasher, hardware_revocation_epoch);
    match logical_endpoint {
        Some(endpoint) => {
            update_hash_part(&mut hasher, endpoint.as_str().as_bytes());
            update_hash_u16(&mut hasher, endpoint.discriminant());
        }
        None => update_hash_part(&mut hasher, b"route_family"),
    }
    update_hash_part(&mut hasher, request_nonce.as_bytes());
    WardenRouteCacheKey(*hasher.finalize().as_bytes())
}

fn digest_route_bytes(domain: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    update_hash_part(&mut hasher, domain);
    update_hash_part(&mut hasher, value);
    *hasher.finalize().as_bytes()
}

fn digest_route_binding_pairs(
    domain: &[u8],
    pairs: &[(String, String)],
    extra_pairs: &[(&str, &str)],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    update_hash_part(&mut hasher, domain);
    update_hash_u64(&mut hasher, pairs.len() as u64);
    for (name, value) in pairs {
        update_hash_part(&mut hasher, name.as_bytes());
        update_hash_part(&mut hasher, value.as_bytes());
    }
    update_hash_u64(&mut hasher, extra_pairs.len() as u64);
    for (name, value) in extra_pairs {
        update_hash_part(&mut hasher, name.as_bytes());
        update_hash_part(&mut hasher, value.as_bytes());
    }
    *hasher.finalize().as_bytes()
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
        endpoint_plan_for_contract, is_admin_route, is_admin_wire_path, match_route_template,
        method_allowed, public_path, readable_path, route_ts_key, validate_route_binding_shapes,
        warden_endpoint_contract, warden_endpoint_contracts,
    };
    use ed25519_dalek::{SigningKey, Verifier as _, VerifyingKey};
    use fun_warden_core::{
        AccountPolicyScopeDigest, PairwiseDeviceSubjectDigest, ProtectedPackageId,
        WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION, WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
        WardenAccountVariantInput, WardenBackendApiEndpoint, WardenBodyCodec, WardenCanonicalBody,
        WardenDateBucket, WardenDateBucketKind, WardenHttpPathDerivationInput,
        WardenHttpRouteBindingInput, WardenHttpRouteBindings, WardenRuntimeBinaryDigest,
        WardenUpdateRequiredReason, WardenVariantPurpose, canonical_warden_body_digest,
        derive_account_variant_root, derive_warden_account_codegen_variant_plan,
        derive_warden_account_endpoint_plan, derive_warden_account_route_family_digest,
        derive_warden_body_shape_digest, derive_warden_http_route_bindings,
        encode_warden_json_body_variant, encode_warden_msgpack_body_variant,
        encode_warden_protobuf_body_variant, raw_warden_transport_body_digest,
        render_warden_http_route_template, verify_route_manifest,
    };
    use salvo::{
        http::{Method, ResBody, StatusCode},
        prelude::Response,
    };
    use sha2::{Digest as _, Sha256};
    use time::{Duration, OffsetDateTime};
    use uuid::Uuid;

    use crate::{
        authorization::{AuthorizedBackendActor, BackendAuthKind},
        config::{RegistrationDefaultRole, WardenRouteVariantConfig},
        test_support,
    };

    fn bytes(value: u8) -> [u8; 32] {
        [value; 32]
    }

    fn signature_hex(value: &str) -> [u8; 64] {
        assert_eq!(value.len(), 128);
        let mut output = [0_u8; 64];
        for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
            output[index] = u8::from_str_radix(std::str::from_utf8(chunk).expect("hex chunk"), 16)
                .expect("signature hex");
        }
        output
    }

    fn context(family: [u8; 32]) -> WardenRouteContext {
        let mut context = derived_context(19, bytes(4), 19_847, 17);
        context.account_route_family_digest = family;
        context.cache_key = super::WardenRouteCacheKey(bytes(6));
        context
    }

    fn derived_context(
        token_generation_epoch: u64,
        hardware_subject_bytes: [u8; 32],
        utc_day: u32,
        release_epoch: u64,
    ) -> WardenRouteContext {
        let package_digest = ProtectedPackageId::new(bytes(1)).expect("package");
        let runtime_binary_digest = WardenRuntimeBinaryDigest::new(bytes(2)).expect("runtime");
        let account_policy_scope_digest = AccountPolicyScopeDigest::new(bytes(3)).expect("policy");
        let hardware_subject_digest =
            PairwiseDeviceSubjectDigest::new(hardware_subject_bytes).expect("hardware");
        let date_bucket = WardenDateBucket::new(utc_day, WardenDateBucketKind::Daily);
        let root = derive_account_variant_root(
            bytes(9),
            &WardenAccountVariantInput {
                schema_version: WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION,
                seed_id: 1,
                seed_version: 1,
                release_epoch,
                release_salt_digest: bytes(7),
                codec_set_epoch: 1,
                body_shape_set_epoch: 1,
                backend_route_policy_epoch: 1,
                date_bucket,
                package_digest,
                runtime_binary_digest,
                account_policy_scope_digest,
                token_binding_digest: bytes(5),
                token_generation_epoch,
                hardware_subject_digest,
                hardware_run_proof_digest: bytes(6),
                hardware_revocation_epoch: 0,
                route_purpose: WardenVariantPurpose::HttpRoute,
            },
        );
        let family = derive_warden_account_route_family_digest(root);
        WardenRouteContext {
            package_digest,
            runtime_binary_digest,
            account_policy_scope_digest,
            hardware_subject_digest,
            hardware_run_proof_digest: bytes(6),
            hardware_revocation_epoch: 0,
            account_variant_root: root,
            account_route_family_digest: family,
            cache_key: super::WardenRouteCacheKey(family),
            date_bucket,
            release_epoch,
            release_salt_digest: bytes(7),
            codec_set_epoch: 1,
            body_shape_set_epoch: 1,
            backend_route_policy_epoch: 1,
        }
    }

    fn actor(account_id: Uuid, subject_id: Uuid) -> AuthorizedBackendActor {
        AuthorizedBackendActor {
            account_id,
            subject_id,
            display_name: String::from("Warden Route Actor"),
            handle: String::from("warden_route_actor"),
            capabilities: Vec::new(),
            auth_kind: BackendAuthKind::Session,
            ticket_id: None,
            ticket_issued_at: None,
            token_binding_digest: bytes(5),
            token_generation_epoch: 42,
        }
    }

    async fn insert_active_account(pool: &sqlx::PgPool, subject_id: Uuid) -> Uuid {
        let account_id = Uuid::new_v4();
        let mut email_lookup_hash = [0_u8; 32];
        email_lookup_hash[..16].copy_from_slice(account_id.as_bytes());
        email_lookup_hash[16..].copy_from_slice(subject_id.as_bytes());
        sqlx::query(
            r#"
            INSERT INTO accounts (
              id,
              subject_id,
              status,
              email_lookup_hash,
              email_ciphertext,
              email_nonce,
              email_key_id,
              email_verified_at
            )
            VALUES ($1, $2, 'active', $3, $4, $5, 'v1', now())
            "#,
        )
        .bind(account_id)
        .bind(subject_id)
        .bind(email_lookup_hash.as_slice())
        .bind([8_u8; 16].as_slice())
        .bind([9_u8; 12].as_slice())
        .execute(pool)
        .await
        .expect("insert account");
        account_id
    }

    async fn insert_warden_device_link(
        pool: &sqlx::PgPool,
        account_id: Uuid,
        subject_digest: [u8; 32],
    ) {
        let device_subject_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO warden_device_subjects (
              id,
              subject_digest,
              device_key_attestation_kind,
              device_key_attestation_status,
              confidence_score
            )
            VALUES (
              $1,
              $2,
              'tpm_sealed_device_key'::warden_device_attestation_kind,
              'verified'::warden_device_attestation_status,
              90
            )
            "#,
        )
        .bind(device_subject_id)
        .bind(subject_digest.as_slice())
        .execute(pool)
        .await
        .expect("insert device subject");
        sqlx::query(
            r#"
            INSERT INTO warden_account_device_links (
              account_id,
              device_subject_id,
              status,
              confidence_score
            )
            VALUES ($1, $2, 'active'::warden_account_device_link_status, 90)
            "#,
        )
        .bind(account_id)
        .bind(device_subject_id)
        .execute(pool)
        .await
        .expect("insert device link");
    }

    fn contract(route: WireApiRoute) -> super::WardenEndpointRuntimeContract {
        warden_endpoint_contracts()
            .find(|contract| contract.route == route)
            .expect("route contract")
    }

    fn endpoint_plan_for_route(
        context: &WardenRouteContext,
        route: WireApiRoute,
    ) -> fun_warden_core::WardenAccountEndpointPlan {
        endpoint_plan_for_contract(context, contract(route))
    }

    fn binding_headers(
        context: &WardenRouteContext,
        plan: fun_warden_core::WardenAccountEndpointPlan,
        request_nonce: &str,
        request_counter: u64,
        use_cookie_envelope: bool,
    ) -> (Vec<(String, String)>, BTreeMap<String, String>) {
        let bindings = route_bindings(context, plan, request_nonce, request_counter);
        let mut headers = BTreeMap::new();
        for (name, value) in bindings.headers.clone() {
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

    fn route_bindings(
        context: &WardenRouteContext,
        plan: fun_warden_core::WardenAccountEndpointPlan,
        request_nonce: &str,
        request_counter: u64,
    ) -> WardenHttpRouteBindings {
        derive_warden_http_route_bindings(WardenHttpRouteBindingInput {
            account_route_family_digest: context.account_route_family_digest,
            plan,
            date_bucket: context.date_bucket,
            release_epoch: context.release_epoch,
            request_nonce,
            request_counter,
        })
    }

    fn routed_envelope(
        context: &WardenRouteContext,
        plan: fun_warden_core::WardenAccountEndpointPlan,
        body_shape_plan: &fun_warden_core::WardenAccountBodyShapePlan,
    ) -> fun_warden_core::WardenAccountRoutedRequestEnvelope {
        let bindings = route_bindings(context, plan, "nonce_AAAAAAAAAAAAAAAA", 1);
        super::build_routed_request_envelope(
            context,
            plan,
            body_shape_plan,
            "nonce_AAAAAAAAAAAAAAAA",
            "wx/test/path",
            &bindings,
        )
    }

    fn encode_body_variant_bytes(
        plan: fun_warden_core::WardenAccountEndpointPlan,
        body_shape_plan: &fun_warden_core::WardenAccountBodyShapePlan,
        canonical: &WardenCanonicalBody,
    ) -> Vec<u8> {
        crate::warden::body_codec::encode_warden_body_variant(
            plan.codec,
            body_shape_plan,
            canonical,
        )
        .expect("encoded body")
        .raw_bytes
    }

    fn encode_specific_body_variant_bytes(
        codec: WardenBodyCodec,
        body_shape_plan: &fun_warden_core::WardenAccountBodyShapePlan,
        canonical: &WardenCanonicalBody,
    ) -> Vec<u8> {
        match codec {
            WardenBodyCodec::Json => {
                serde_json::to_vec(&encode_warden_json_body_variant(body_shape_plan, canonical))
                    .expect("json body")
            }
            WardenBodyCodec::Msgpack => {
                encode_warden_msgpack_body_variant(body_shape_plan, canonical)
            }
            WardenBodyCodec::Protobuf => {
                encode_warden_protobuf_body_variant(body_shape_plan, canonical)
            }
        }
    }

    fn response_body_string(response: &mut Response) -> String {
        match response.take_body() {
            ResBody::Once(bytes) => String::from_utf8(bytes.as_ref().to_vec()).expect("utf8 body"),
            other => panic!("unexpected response body: {other:?}"),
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
    fn warden_routes_have_no_static_public_catalog_paths() {
        for contract in warden_endpoint_contracts() {
            assert_eq!(public_path(contract.route), "x0");
        }
    }

    #[test]
    fn route_template_derivation_is_account_seeded_and_captures_params() {
        let route = WireApiRoute::AdminWardenUserDetail;
        let route_context = context(bytes(1));
        let changed_context = context(bytes(3));
        let contract = contract(route);
        let plan = endpoint_plan_for_route(&route_context, route);
        let changed_plan = endpoint_plan_for_route(&changed_context, route);
        let baseline = derive_route_template(&route_context, contract, plan, "");
        let changed = derive_route_template(&changed_context, contract, changed_plan, "");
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
        let context = context(bytes(1));
        let contract = contract(route);
        let plan = endpoint_plan_for_route(&context, route);
        assert!(plan.per_request_path_rotation);

        let nonce_a = derive_route_template(&context, contract, plan, "nonce_AAAAAAAAAAAAAAAA");
        let nonce_b = derive_route_template(&context, contract, plan, "nonce_BBBBBBBBBBBBBBBB");
        assert_ne!(nonce_a, nonce_b);
        assert!(
            !endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList)
                .per_request_path_rotation
        );
    }

    #[test]
    fn backend_generates_routes_on_demand_without_static_route_table() {
        let context = derived_context(19, bytes(4), 19_847, 17);
        let contract = contract(WireApiRoute::WardenVmProgramUnlock);
        let plan = endpoint_plan_for_contract(&context, contract);
        let derived = derive_route_template(&context, contract, plan, "nonce_AAAAAAAAAAAAAAAA");

        for contract in warden_endpoint_contracts() {
            assert_eq!(public_path(contract.route), "x0");
        }
        assert_ne!(derived, public_path(WireApiRoute::WardenVmProgramUnlock));
        assert!(!derived.contains("warden"));
        assert!(!derived.contains("unlock"));
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn route_manifest_requires_linked_warden_hardware_subject(pool: sqlx::PgPool) {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false)
            .await
            .expect("state");
        let subject_id = Uuid::new_v4();
        let account_id = insert_active_account(&state.pool, subject_id).await;
        let actor = actor(account_id, subject_id);
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);

        let missing = super::warden_wire_route_map(&state, &actor, now)
            .await
            .expect_err("manifest requires hardware subject");
        assert_eq!(missing.code(), "warden_hardware_subject_required");

        insert_warden_device_link(&state.pool, account_id, bytes(77)).await;
        let manifest = super::warden_wire_route_map(&state, &actor, now)
            .await
            .expect("manifest with linked hardware subject");

        assert_eq!(
            manifest.manifest.hardware_subject_digest,
            PairwiseDeviceSubjectDigest::new(bytes(77)).expect("subject")
        );
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn account_route_manifest_is_token_bound_and_hardware_bound(pool: sqlx::PgPool) {
        let state = test_support::app_state(pool, RegistrationDefaultRole::None, false)
            .await
            .expect("state");
        let first_subject_id = Uuid::new_v4();
        let first_account_id = insert_active_account(&state.pool, first_subject_id).await;
        insert_warden_device_link(&state.pool, first_account_id, bytes(81)).await;
        let first = actor(first_account_id, first_subject_id);
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_001);

        let first_manifest = super::warden_wire_route_map(&state, &first, now)
            .await
            .expect("first manifest");
        let verifying_key = VerifyingKey::from(&SigningKey::from_bytes(
            &state.config.warden_route_variants.manifest_signing_key,
        ));
        verify_route_manifest(&verifying_key, &first_manifest)
            .expect("route manifest signature verifies");

        let mut mutated_manifest = first_manifest.clone();
        mutated_manifest.manifest.release_salt_digest[0] ^= 0x55;
        assert!(
            verify_route_manifest(&verifying_key, &mutated_manifest).is_err(),
            "manifest payload mutation must invalidate the signature"
        );
        let wrong_key = VerifyingKey::from(&SigningKey::from_bytes(&bytes(99)));
        assert!(
            verify_route_manifest(&wrong_key, &first_manifest).is_err(),
            "wrong key must not verify a route manifest"
        );
        let manifest_json = serde_json::to_string(&first_manifest).expect("manifest json");
        assert!(!manifest_json.contains("global_seed"));
        assert!(!manifest_json.contains("account_variant_root"));
        assert!(!manifest_json.contains(&crate::warden::encode_hex(
            &state.config.warden_route_variants.global_seed
        )));

        let mut rotated_token = first.clone();
        rotated_token.token_generation_epoch += 1;
        rotated_token.token_binding_digest = bytes(82);
        let rotated_token_manifest = super::warden_wire_route_map(&state, &rotated_token, now)
            .await
            .expect("rotated token manifest");

        let second_subject_id = Uuid::new_v4();
        let second_account_id = insert_active_account(&state.pool, second_subject_id).await;
        insert_warden_device_link(&state.pool, second_account_id, bytes(83)).await;
        let second = actor(second_account_id, second_subject_id);
        let second_manifest = super::warden_wire_route_map(&state, &second, now)
            .await
            .expect("second manifest");

        assert_ne!(
            first_manifest.manifest.account_route_family_digest,
            rotated_token_manifest.manifest.account_route_family_digest
        );
        assert_ne!(
            first_manifest.signature.signature_bytes,
            rotated_token_manifest.signature.signature_bytes
        );
        assert_ne!(
            first_manifest.manifest.account_route_family_digest,
            second_manifest.manifest.account_route_family_digest
        );
        assert_ne!(
            first_manifest.manifest.hardware_subject_digest,
            second_manifest.manifest.hardware_subject_digest
        );
    }

    #[test]
    fn policy_route_is_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(20, bytes(4), 19_847, 17);
        let first_plan = derive_warden_account_endpoint_plan(
            first.account_variant_root,
            first.account_route_family_digest,
            WardenBackendApiEndpoint::Policy,
        );
        let second_plan = derive_warden_account_endpoint_plan(
            second.account_variant_root,
            second.account_route_family_digest,
            WardenBackendApiEndpoint::Policy,
        );
        let first_path = render_warden_http_route_template(
            WardenHttpPathDerivationInput {
                account_route_family_digest: first.account_route_family_digest,
                logical_endpoint: WardenBackendApiEndpoint::Policy,
                route_shape_id: first_plan.route_shape_id,
                request_nonce: "nonce_AAAAAAAAAAAAAAAA",
                codec: first_plan.codec,
                body_shape_id: first_plan.body_shape_id,
            },
            &[],
        );
        let second_path = render_warden_http_route_template(
            WardenHttpPathDerivationInput {
                account_route_family_digest: second.account_route_family_digest,
                logical_endpoint: WardenBackendApiEndpoint::Policy,
                route_shape_id: second_plan.route_shape_id,
                request_nonce: "nonce_AAAAAAAAAAAAAAAA",
                codec: second_plan.codec,
                body_shape_id: second_plan.body_shape_id,
            },
            &[],
        );

        assert_ne!(first_path, second_path);
        assert!(!first_path.contains("policy"));
    }

    #[test]
    fn unlock_route_is_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(19, bytes(44), 19_847, 17);
        let contract = contract(WireApiRoute::WardenVmProgramUnlock);
        let first_plan = endpoint_plan_for_contract(&first, contract);
        let second_plan = endpoint_plan_for_contract(&second, contract);

        assert_ne!(
            derive_route_template(&first, contract, first_plan, "nonce_AAAAAAAAAAAAAAAA"),
            derive_route_template(&second, contract, second_plan, "nonce_AAAAAAAAAAAAAAAA")
        );
    }

    #[test]
    fn query_names_are_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(20, bytes(4), 19_847, 17);
        let plan = endpoint_plan_for_route(&first, WireApiRoute::AdminWardenUsersList);
        let first_bindings = route_bindings(&first, plan, "", 1);
        let second_plan = endpoint_plan_for_route(&second, WireApiRoute::AdminWardenUsersList);
        let second_bindings = route_bindings(&second, second_plan, "", 1);

        assert_ne!(
            first_bindings
                .query
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            second_bindings
                .query
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn cookie_names_are_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(19, bytes(44), 19_847, 17);
        let first_plan = endpoint_plan_for_route(&first, WireApiRoute::AdminWardenUsersList);
        let second_plan = endpoint_plan_for_route(&second, WireApiRoute::AdminWardenUsersList);

        assert_ne!(
            route_bindings(&first, first_plan, "", 1)
                .cookies
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            route_bindings(&second, second_plan, "", 1)
                .cookies
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn header_names_are_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(19, bytes(4), 19_848, 17);
        let first_plan = endpoint_plan_for_route(&first, WireApiRoute::WardenVariantTicket);
        let second_plan = endpoint_plan_for_route(&second, WireApiRoute::WardenVariantTicket);

        assert_ne!(
            route_bindings(&first, first_plan, "nonce_AAAAAAAAAAAAAAAA", 1)
                .headers
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
            route_bindings(&second, second_plan, "nonce_AAAAAAAAAAAAAAAA", 1)
                .headers
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn body_shape_is_account_specific() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(20, bytes(4), 19_847, 17);
        let first_plan = endpoint_plan_for_route(&first, WireApiRoute::WardenVariantCatalog);
        let second_plan = endpoint_plan_for_route(&second, WireApiRoute::WardenVariantCatalog);

        assert_ne!(
            derive_warden_body_shape_digest(&body_shape_plan_for_context(&first, first_plan)),
            derive_warden_body_shape_digest(&body_shape_plan_for_context(&second, second_plan))
        );
    }

    #[test]
    fn token_rotation_invalidates_routes() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let rotated = derived_context(20, bytes(4), 19_847, 17);
        let contract = contract(WireApiRoute::WardenVariantTicket);
        let first_plan = endpoint_plan_for_contract(&first, contract);
        let rotated_plan = endpoint_plan_for_contract(&rotated, contract);

        assert_ne!(
            derive_route_template(&first, contract, first_plan, "nonce_AAAAAAAAAAAAAAAA"),
            derive_route_template(&rotated, contract, rotated_plan, "nonce_AAAAAAAAAAAAAAAA")
        );
    }

    #[test]
    fn hardware_revocation_invalidates_routes() {
        let mut config = WardenRouteVariantConfig::test_default();
        config.emergency_revocations =
            crate::config::WardenRouteEmergencyRevocations::new(0, 0, 0, 2, Vec::new())
                .expect("hardware revocation floor");

        assert!(super::route_revocation_requires_update(
            &config,
            19,
            1,
            bytes(42)
        ));
    }

    #[test]
    fn old_release_route_returns_update_required() {
        let config = WardenRouteVariantConfig::test_default();
        let mut response = Response::default();

        super::render_warden_update_required(
            &mut response,
            &config,
            WardenUpdateRequiredReason::ReleaseEpochExpired,
            true,
        );

        assert_eq!(response.status_code, Some(StatusCode::UPGRADE_REQUIRED));
        let body = response_body_string(&mut response);
        assert!(body.contains("release_epoch_expired"));
        assert!(!body.contains("unlock_material"));
    }

    #[test]
    fn route_binding_shapes_accept_expected_query_headers_and_cookie_envelope() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&context, plan, "", 7, true);

        validate_route_binding_shapes(&context, plan, "", &query, &headers)
            .expect("derived route binding shape should validate");
    }

    #[test]
    fn route_binding_shapes_accept_cookie_header_for_non_browser_client() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&context, plan, "", 8, false);

        validate_route_binding_shapes(&context, plan, "", &query, &headers)
            .expect("cookie-style non-browser route binding should validate");
    }

    #[test]
    fn route_binding_shapes_reject_missing_or_reordered_query_bindings() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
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
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&stale_context, plan, "", 10, true);

        assert!(validate_route_binding_shapes(&context, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn old_date_bucket_route_rejected() {
        let active = derived_context(19, bytes(4), 19_847, 17);
        let old = derived_context(19, bytes(4), 19_846, 17);
        let plan = endpoint_plan_for_route(&active, WireApiRoute::AdminWardenUsersList);
        let (query, headers) = binding_headers(&old, plan, "", 11, true);

        assert!(validate_route_binding_shapes(&active, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn backend_rejects_route_mismatch_before_logical_dispatch() {
        let first = derived_context(19, bytes(4), 19_847, 17);
        let second = derived_context(20, bytes(4), 19_847, 17);
        let contract = contract(WireApiRoute::WardenVariantTicket);
        let first_plan = endpoint_plan_for_contract(&first, contract);
        let second_plan = endpoint_plan_for_contract(&second, contract);
        let first_path =
            derive_route_template(&first, contract, first_plan, "nonce_AAAAAAAAAAAAAAAA");
        let second_template =
            derive_route_template(&second, contract, second_plan, "nonce_AAAAAAAAAAAAAAAA");

        assert!(match_route_template(&first_path, &second_template).is_none());
    }

    #[test]
    fn backend_rejects_replayed_request_nonce() {
        let cache = WardenRouteNonceReplayCache::default();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::seconds(10);
        let key = bytes(99);

        cache
            .insert_once(key, now, now + Duration::minutes(10))
            .expect("first nonce use");
        let error = cache
            .insert_once(key, now, now + Duration::minutes(10))
            .expect_err("nonce replay rejects");

        assert_eq!(error.code(), "warden_route_nonce_replay");
    }

    #[test]
    fn backend_rejects_wrong_cookie_shape() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
        let (query, mut headers) = binding_headers(&context, plan, "", 12, true);
        let bindings = route_bindings(&context, plan, "", 12);

        headers.insert(
            bindings.cookie_envelope_header_name,
            String::from("fw_wrong=shape"),
        );

        assert!(validate_route_binding_shapes(&context, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn backend_rejects_wrong_query_shape() {
        let context = context(bytes(1));
        let plan = endpoint_plan_for_route(&context, WireApiRoute::AdminWardenUsersList);
        let (mut query, headers) = binding_headers(&context, plan, "", 13, true);

        query[0].1 = String::from("bad_shape");

        assert!(validate_route_binding_shapes(&context, plan, "", &query, &headers).is_err());
    }

    #[test]
    fn backend_route_cache_key_does_not_contain_raw_token() {
        let context = derived_context(1_714_000_000, bytes(4), 19_847, 17);
        let debug = format!("{:?}", context.cache_key);
        let token_hex = crate::warden::encode_hex(&bytes(5));

        assert!(debug.contains("digest_prefix"));
        assert!(!debug.contains(&token_hex));
        assert!(!debug.contains("1714000000"));
    }

    #[test]
    fn routed_request_envelope_records_derived_shape_digests() {
        let context = context(bytes(1));
        let route = WireApiRoute::WardenVariantTicket;
        let contract = contract(route);
        let plan = endpoint_plan_for_route(&context, route);
        let request_nonce = "nonce_AAAAAAAAAAAAAAAA";
        let path = derive_route_template(&context, contract, plan, request_nonce);
        let bindings = route_bindings(&context, plan, request_nonce, 7);
        let body_shape_plan = body_shape_plan_for_context(&context, plan);

        let envelope = super::build_routed_request_envelope(
            &context,
            plan,
            &body_shape_plan,
            request_nonce,
            &path,
            &bindings,
        );

        assert_eq!(
            envelope.schema_version,
            WARDEN_ACCOUNT_VARIANT_SCHEMA_VERSION
        );
        assert_eq!(envelope.release_epoch, context.release_epoch);
        assert_eq!(envelope.date_bucket, context.date_bucket);
        assert_eq!(envelope.logical_endpoint, plan.logical_endpoint);
        assert_eq!(envelope.codec, plan.codec);
        assert_eq!(envelope.body_shape_id, body_shape_plan.body_shape_id);
        assert_ne!(envelope.request_nonce_digest, [0; 32]);
        assert_ne!(envelope.path_digest, [0; 32]);
        assert_ne!(envelope.query_digest, [0; 32]);
        assert_ne!(envelope.cookie_digest, [0; 32]);
        assert_ne!(envelope.header_digest, [0; 32]);

        let debug = format!("{envelope:?}");
        assert!(debug.contains("path_digest_prefix"));
        assert!(!debug.contains(&path));
        assert!(!debug.contains(&crate::warden::encode_hex(
            &context.account_route_family_digest
        )));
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
    fn nonce_replay_cache_debug_redacts_nonce_keys() {
        let cache = WardenRouteNonceReplayCache::default();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::seconds(10);
        let key = bytes(9);

        cache
            .insert_once(key, now, now + Duration::minutes(10))
            .expect("first nonce use should insert");

        let debug = format!("{cache:?}");
        assert!(debug.contains("seen_count"));
        assert!(!debug.contains(&format!("{key:?}")));
        assert!(!debug.contains(&crate::warden::encode_hex(&key)));
    }

    #[test]
    fn route_context_debug_redacts_derivation_material() {
        let context = context(bytes(42));
        let family_hex = crate::warden::encode_hex(&context.account_route_family_digest);
        let hardware_hex = crate::warden::encode_hex(&context.hardware_subject_digest.as_bytes());
        let hardware_run_proof_hex = crate::warden::encode_hex(&context.hardware_run_proof_digest);
        let root_raw_debug = format!("{:?}", context.account_variant_root.as_bytes());

        let debug = format!("{context:?}");

        assert!(debug.contains("account_route_family_digest_prefix"));
        assert!(debug.contains(&crate::warden::digest_prefix(
            &context.account_route_family_digest
        )));
        assert!(debug.contains("hardware_subject_digest_prefix"));
        assert!(debug.contains("hardware_run_proof_digest_prefix"));
        assert!(debug.contains("<redacted:account_variant_root>"));
        assert!(!debug.contains(&family_hex));
        assert!(!debug.contains(&hardware_hex));
        assert!(!debug.contains(&hardware_run_proof_hex));
        assert!(!debug.contains(&root_raw_debug));
    }

    #[test]
    fn route_variant_cache_debug_reports_counts_only() {
        let cache = super::WardenRouteVariantCache::default();
        let context = context(bytes(42));
        let now = OffsetDateTime::UNIX_EPOCH + Duration::seconds(10);
        let expires_at = now + Duration::minutes(10);

        cache
            .root_or_insert_with(
                super::WardenRouteCacheKey(bytes(6)),
                now,
                expires_at,
                || super::WardenCachedRouteRoot {
                    account_variant_root: context.account_variant_root,
                    account_route_family_digest: context.account_route_family_digest,
                },
            )
            .expect("cache insert");

        let debug = format!("{cache:?}");
        assert!(debug.contains("root_count"));
        assert!(debug.contains("1"));
        assert!(!debug.contains(&crate::warden::encode_hex(
            &context.account_route_family_digest
        )));
        assert!(!debug.contains(&format!("{:?}", context.account_variant_root.as_bytes())));
    }

    #[test]
    fn manifest_bootstrap_requires_current_client_build_header() {
        let mut headers = BTreeMap::new();

        assert!(super::ensure_current_warden_client_build("developer-current", &headers).is_err());

        headers.insert(
            String::from(super::WARDEN_CLIENT_BUILD_ID_HEADER),
            String::from("old-client"),
        );
        let stale = super::ensure_current_warden_client_build("developer-current", &headers)
            .expect_err("stale client build must not receive a manifest");
        assert_eq!(stale.code(), "update_required");

        headers.insert(
            String::from(super::WARDEN_CLIENT_BUILD_ID_HEADER),
            String::from("developer-current"),
        );
        super::ensure_current_warden_client_build("developer-current", &headers)
            .expect("current client build may load the manifest");
    }

    #[test]
    fn update_required_response_uses_tier10_shape_without_error_or_secret_fields() {
        let config = WardenRouteVariantConfig::test_default();
        let mut response = Response::default();

        super::render_warden_update_required(
            &mut response,
            &config,
            WardenUpdateRequiredReason::ClientBuildTooOld,
            false,
        );

        assert_eq!(response.status_code, Some(StatusCode::UPGRADE_REQUIRED));
        let body = response_body_string(&mut response);
        let value = serde_json::from_str::<serde_json::Value>(&body).expect("json body");
        assert_eq!(
            value.get("current_release_epoch").and_then(|v| v.as_u64()),
            Some(config.release_epoch)
        );
        assert_eq!(
            value
                .get("minimum_client_build_id")
                .and_then(|v| v.as_str()),
            Some(config.min_client_build_id.as_str())
        );
        assert_eq!(
            value.get("reason").and_then(|v| v.as_str()),
            Some("client_build_too_old")
        );
        assert_eq!(
            value.get("route_epoch_expired").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert!(value.get("error").is_none());
        assert!(value.get("message").is_none());
    }

    #[test]
    fn emergency_route_revocation_invalidates_old_route_material() {
        let family_digest = bytes(42);
        let mut config = WardenRouteVariantConfig::test_default();

        assert!(!super::route_revocation_requires_update(
            &config,
            100,
            0,
            family_digest
        ));

        config.emergency_revocations =
            crate::config::WardenRouteEmergencyRevocations::new(0, 0, 101, 0, Vec::new())
                .expect("token floor revocation");
        assert!(super::route_revocation_requires_update(
            &config,
            100,
            0,
            family_digest
        ));

        config.emergency_revocations =
            crate::config::WardenRouteEmergencyRevocations::new(0, 0, 0, 1, Vec::new())
                .expect("hardware floor revocation");
        assert!(super::route_revocation_requires_update(
            &config,
            100,
            0,
            family_digest
        ));

        config.emergency_revocations =
            crate::config::WardenRouteEmergencyRevocations::new(0, 0, 0, 0, vec![family_digest])
                .expect("family digest revocation");
        assert!(super::route_revocation_requires_update(
            &config,
            100,
            0,
            family_digest
        ));
    }

    #[test]
    fn warden_response_digest_stamp_preserves_json_body() {
        let mut response = Response::default();
        response.body(r#"{"ok":true}"#);

        let root_key = [7; 32];
        super::stamp_warden_response_digest(&root_key, &mut response);

        assert_eq!(
            response
                .headers()
                .get(super::WARDEN_RESPONSE_SCHEMA_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(super::WARDEN_RESPONSE_SCHEMA)
        );
        let expected_digest =
            crate::warden::encode_hex(&Sha256::digest(r#"{"ok":true}"#.as_bytes()));
        assert_eq!(
            response
                .headers()
                .get(super::WARDEN_RESPONSE_DIGEST_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(expected_digest.as_str())
        );
        assert_eq!(
            response
                .headers()
                .get(super::WARDEN_RESPONSE_SIGNATURE_ALGORITHM_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some(super::WARDEN_RESPONSE_SIGNATURE_ALGORITHM)
        );
        let public_key_header = response
            .headers()
            .get(super::WARDEN_RESPONSE_PUBLIC_KEY_HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("public key header");
        let signature_header = response
            .headers()
            .get(super::WARDEN_RESPONSE_SIGNATURE_HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("signature header");
        let public_key = crate::warden::decode_digest_hex(public_key_header).expect("public key");
        let verifying_key = VerifyingKey::from_bytes(&public_key).expect("verifying key");
        let signature_bytes = signature_hex(signature_header);
        let signature =
            ed25519_dalek::Signature::try_from(signature_bytes.as_slice()).expect("signature");
        verifying_key
            .verify(&Sha256::digest(r#"{"ok":true}"#.as_bytes()), &signature)
            .expect("signature verifies response digest");
        match response.take_body() {
            ResBody::Once(bytes) => assert_eq!(bytes.as_ref(), br#"{"ok":true}"#),
            other => panic!("unexpected response body after digest stamp: {other:?}"),
        }
    }

    #[test]
    fn route_variant_cache_evicts_least_recently_used_entry() {
        fn cache_key(index: u64) -> super::WardenRouteCacheKey {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&index.to_le_bytes());
            super::WardenRouteCacheKey(key)
        }

        let mut cache = super::WardenRouteCacheMap::default();
        let now = OffsetDateTime::UNIX_EPOCH + Duration::seconds(10);
        let expires_at = now + Duration::minutes(10);

        for index in 0..super::WARDEN_ROUTE_VARIANT_CACHE_CAPACITY {
            cache.insert(cache_key(index as u64), index, expires_at);
        }

        assert_eq!(cache.get(cache_key(0), now), Some(0));
        cache.insert(cache_key(999), 999, expires_at);

        assert_eq!(cache.get(cache_key(0), now), Some(0));
        assert_eq!(cache.get(cache_key(1), now), None);
        assert_eq!(cache.get(cache_key(999), now), Some(999));
    }

    #[test]
    fn route_metadata_matches_policy_boundaries() {
        assert!(is_admin_route(WireApiRoute::AdminUserRoleGrant));
        assert!(is_admin_route(WireApiRoute::AdminWardenArtifactsCollection));
        assert!(!is_admin_route(WireApiRoute::WardenChallenge));
        assert_eq!(
            warden_endpoint_contract(WardenBackendApiEndpoint::Challenge)
                .map(|contract| contract.route),
            Some(WireApiRoute::WardenChallenge)
        );
        assert!(warden_endpoint_contract(WardenBackendApiEndpoint::RouteManifest).is_none());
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
    fn admin_path_classifier_marks_static_admin_routes() {
        assert!(is_admin_wire_path(public_path(
            WireApiRoute::AdminUserRoleGrant
        )));
        assert!(is_admin_wire_path(public_path(
            WireApiRoute::AdminObserverArtifactsCollection
        )));
        assert!(!is_admin_wire_path(public_path(WireApiRoute::AccountLogin)));
        assert!(!is_admin_wire_path(public_path(
            WireApiRoute::WardenChallenge
        )));
    }

    #[test]
    fn body_shape_manifest_plan_exists_for_every_warden_endpoint() {
        let context = context(bytes(1));
        for contract in warden_endpoint_contracts() {
            let plan = endpoint_plan_for_contract(&context, contract);
            let body_plan = body_shape_plan_for_context(&context, plan);
            assert!(crate::warden::body_codec::is_supported_warden_body_codec(
                plan.codec
            ));
            assert_eq!(body_plan.body_shape_id, plan.body_shape_id);
            assert_eq!(body_plan.codec, plan.codec);
            assert!(body_plan.protobuf_descriptor.expires_with_release_epoch);
            assert!(body_plan.protobuf_descriptor.expires_with_date_bucket);
        }
    }

    #[test]
    fn backend_does_not_advertise_unimplemented_codecs() {
        let mut advertised = Vec::new();
        for epoch in 17..23 {
            let context = derived_context(epoch, bytes(4), 19_847, epoch);
            for contract in warden_endpoint_contracts() {
                let codec = endpoint_plan_for_contract(&context, contract).codec;
                assert!(crate::warden::body_codec::is_supported_warden_body_codec(
                    codec
                ));
                if !advertised.contains(&codec) {
                    advertised.push(codec);
                }
            }
        }

        assert!(advertised.contains(&WardenBodyCodec::Json));
        assert!(advertised.contains(&WardenBodyCodec::Msgpack));
        assert!(advertised.contains(&WardenBodyCodec::Protobuf));
    }

    #[test]
    fn json_msgpack_protobuf_canonicalize_to_same_request() {
        let mut expected_digest = None;
        for codec in [
            WardenBodyCodec::Json,
            WardenBodyCodec::Msgpack,
            WardenBodyCodec::Protobuf,
        ] {
            let context = context(bytes(1));
            let route = WireApiRoute::AdminWardenDeviceBlock;
            let mut plan = endpoint_plan_for_route(&context, route);
            plan.codec = codec;
            let body_shape_plan = body_shape_plan_for_context(&context, plan);
            let canonical_payload =
                br#"{"reason_class":"manual_review","confirmation":"block_device_subject"}"#
                    .to_vec();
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
            let body = encode_body_variant_bytes(plan, &body_shape_plan, &canonical);
            let routed_envelope = routed_envelope(&context, plan, &body_shape_plan);
            let resolution = RouteResolution {
                route,
                params: BTreeMap::new(),
                method: Method::POST,
                context,
                plan,
                body_shape_plan,
                codegen_variant_plan: derive_warden_account_codegen_variant_plan(
                    context.account_variant_root,
                )
                .expect("codegen plan"),
                routed_envelope,
            };

            let decoded = decode_warden_body_variant_payload(&resolution, &body, 1024)
                .expect("derived body variant should decode");

            assert_eq!(decoded.payload, canonical_payload);
            if let Some(expected) = expected_digest {
                assert_eq!(decoded.canonical_logical_request_digest, expected);
            } else {
                expected_digest = Some(decoded.canonical_logical_request_digest);
            }
        }
    }

    #[test]
    fn body_variant_decoder_installs_canonical_logical_payload() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(&context, route);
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
        let body = encode_body_variant_bytes(plan, &body_shape_plan, &canonical);
        let routed_envelope = routed_envelope(&context, plan, &body_shape_plan);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
            codegen_variant_plan: derive_warden_account_codegen_variant_plan(
                context.account_variant_root,
            )
            .expect("codegen plan"),
            routed_envelope,
        };

        let decoded = decode_warden_body_variant_payload(&resolution, &body, 1024)
            .expect("derived body variant should decode");

        assert_eq!(decoded.payload, canonical_payload);
        assert_eq!(
            decoded.canonical_logical_request_digest,
            canonical_warden_body_digest(&canonical)
        );
        assert_eq!(
            decoded.encoded_body.raw_transport_digest,
            raw_warden_transport_body_digest(plan.codec, &body)
        );
    }

    #[test]
    fn body_variant_decoder_rejects_stale_release_epoch() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(&context, route);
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
        let body = encode_body_variant_bytes(plan, &body_shape_plan, &canonical);
        let routed_envelope = routed_envelope(&context, plan, &body_shape_plan);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
            codegen_variant_plan: derive_warden_account_codegen_variant_plan(
                context.account_variant_root,
            )
            .expect("codegen plan"),
            routed_envelope,
        };

        let error = decode_warden_body_variant_payload(&resolution, &body, 1024)
            .expect_err("stale body route epoch should be rejected");

        assert_eq!(error.code(), "invalid_warden_body_shape");
    }

    #[test]
    fn backend_rejects_wrong_body_shape() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(&context, route);
        let body_shape_plan = body_shape_plan_for_context(&context, plan);
        let canonical = WardenCanonicalBody {
            schema_version: WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION,
            route_epoch: context.release_epoch,
            logical_endpoint: plan.logical_endpoint,
            codec: plan.codec,
            body_shape_digest: bytes(99),
            context: br#"{"endpoint":"admin_warden_device_block"}"#.to_vec(),
            payload: br#"{"reason_class":"manual_review"}"#.to_vec(),
            nonce: b"nonce_AAAAAAAAAAAAAAAA".to_vec(),
            proof: b"proof_1".to_vec(),
        };
        let body = encode_specific_body_variant_bytes(plan.codec, &body_shape_plan, &canonical);
        let routed_envelope = routed_envelope(&context, plan, &body_shape_plan);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
            codegen_variant_plan: derive_warden_account_codegen_variant_plan(
                context.account_variant_root,
            )
            .expect("codegen plan"),
            routed_envelope,
        };

        let error = decode_warden_body_variant_payload(&resolution, &body, 1024)
            .expect_err("wrong body shape digest rejects");

        assert_eq!(error.code(), "invalid_warden_body_shape");
    }

    #[test]
    fn backend_rejects_wrong_codec() {
        let context = context(bytes(1));
        let route = WireApiRoute::AdminWardenDeviceBlock;
        let plan = endpoint_plan_for_route(&context, route);
        let body_shape_plan = body_shape_plan_for_context(&context, plan);
        let wrong_codec = if plan.codec == WardenBodyCodec::Json {
            WardenBodyCodec::Msgpack
        } else {
            WardenBodyCodec::Json
        };
        let canonical = WardenCanonicalBody {
            schema_version: WARDEN_ACCOUNT_BODY_SHAPE_SCHEMA_VERSION,
            route_epoch: context.release_epoch,
            logical_endpoint: plan.logical_endpoint,
            codec: wrong_codec,
            body_shape_digest: derive_warden_body_shape_digest(&body_shape_plan),
            context: br#"{"endpoint":"admin_warden_device_block"}"#.to_vec(),
            payload: br#"{"reason_class":"manual_review"}"#.to_vec(),
            nonce: b"nonce_AAAAAAAAAAAAAAAA".to_vec(),
            proof: b"proof_1".to_vec(),
        };
        let body = encode_specific_body_variant_bytes(plan.codec, &body_shape_plan, &canonical);
        let routed_envelope = routed_envelope(&context, plan, &body_shape_plan);
        let resolution = RouteResolution {
            route,
            params: BTreeMap::new(),
            method: Method::POST,
            context,
            plan,
            body_shape_plan,
            codegen_variant_plan: derive_warden_account_codegen_variant_plan(
                context.account_variant_root,
            )
            .expect("codegen plan"),
            routed_envelope,
        };

        let error = decode_warden_body_variant_payload(&resolution, &body, 1024)
            .expect_err("wrong codec rejects");

        assert_eq!(error.code(), "invalid_warden_body_shape");
    }

    #[test]
    fn backend_never_returns_unlock_material_on_old_route() {
        let config = WardenRouteVariantConfig::test_default();
        let mut response = Response::default();

        super::render_warden_update_required(
            &mut response,
            &config,
            WardenUpdateRequiredReason::UnknownRouteVariant,
            true,
        );
        let body = response_body_string(&mut response);

        assert!(!body.contains("unlock"));
        assert!(!body.contains("server_run_secret_share"));
        assert!(!body.contains("sealed_program_bundle"));
    }
}
