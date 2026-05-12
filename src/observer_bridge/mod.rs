use std::collections::BTreeSet;

use fun_observer_core::{
    ArtifactListQueryV1, ArtifactService, AuthContext, BenchmarkCompareRequestV1, BenchmarkService,
    Capability, DatasetService, Dx12Service, FunBackendBridgeAuthMode, GenerateReportRequestV1,
    OBSERVER_SCHEMA_VERSION, ObserverError, ObserverStatusCode, Principal,
    RegisterArtifactRequestV1, RegisterDatasetRequestV1, ReportService,
    TELEMETRY_VENDOR_PROTOBUF_CONTENT_TYPE, TelemetryBundleIngestKindV1,
    TelemetryBundleIngestRequestV1, TelemetryBundleReadModeV1, TelemetryBundleService,
};
use salvo::{
    http::{StatusCode, header},
    prelude::*,
};
use serde::{Deserialize, Serialize};

use crate::{
    authorization::{AuthorizedBackendActor, require_backend_actor, require_backend_capability},
    error::{BackendError, render_error, render_result},
    http::state_from_depot,
    model::AuthCapability,
    request_body::parse_json_limited,
    state::AppState,
    wire_api::{WireApiRoute, public_path, readable_path},
};

#[derive(Clone, Copy)]
struct ObserverRouteContract {
    route: WireApiRoute,
    required_capability: AuthCapability,
    methods: &'static [&'static str],
}

const GET: &[&str] = &["GET"];
const POST: &[&str] = &["POST"];

const OBSERVER_ROUTE_CONTRACTS: &[ObserverRouteContract] = &[
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverRoutes,
        required_capability: AuthCapability::ObserverArtifactsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverArtifactsCollection,
        required_capability: AuthCapability::ObserverArtifactsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverArtifactsCollection,
        required_capability: AuthCapability::ObserverArtifactsWrite,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverArtifactDetail,
        required_capability: AuthCapability::ObserverArtifactsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverArtifactRaw,
        required_capability: AuthCapability::ObserverArtifactsRawRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverTelemetryBundles,
        required_capability: AuthCapability::ObserverArtifactsWrite,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverTelemetryBundleDetail,
        required_capability: AuthCapability::ObserverArtifactsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverTelemetryBundleRaw,
        required_capability: AuthCapability::ObserverArtifactsRawRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverReportsCollection,
        required_capability: AuthCapability::ObserverReportsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverReportGenerate,
        required_capability: AuthCapability::ObserverReportsGenerate,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverReportDetail,
        required_capability: AuthCapability::ObserverReportsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverBenchmarkRuns,
        required_capability: AuthCapability::ObserverBenchmarksRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverBenchmarkBundles,
        required_capability: AuthCapability::ObserverArtifactsWrite,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverBenchmarkRunDetail,
        required_capability: AuthCapability::ObserverBenchmarksRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverBenchmarkCompare,
        required_capability: AuthCapability::ObserverBenchmarksRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDiagnosticBundles,
        required_capability: AuthCapability::ObserverArtifactsWrite,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDx12Parity,
        required_capability: AuthCapability::ObserverDx12Read,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDx12Regression,
        required_capability: AuthCapability::ObserverDx12Read,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDatasetsCollection,
        required_capability: AuthCapability::ObserverDatasetsWrite,
        methods: POST,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDatasetSummary,
        required_capability: AuthCapability::ObserverDatasetsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverDatasetTable,
        required_capability: AuthCapability::ObserverDatasetsRead,
        methods: GET,
    },
    ObserverRouteContract {
        route: WireApiRoute::AdminObserverWardenWorkflowBundles,
        required_capability: AuthCapability::ObserverArtifactsWrite,
        methods: POST,
    },
];

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct ObserverRouteDiscoveryV1 {
    schema_version: fun_data::schema::SchemaVersion,
    bridge: &'static str,
    routes: Vec<ObserverRouteSummaryV1>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct ObserverRouteSummaryV1 {
    route_id: &'static str,
    readable_path: &'static str,
    public_path: &'static str,
    methods: &'static [&'static str],
    required_capability: AuthCapability,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PagingQuery {
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompareQuery {
    baseline_run_id: Option<String>,
    current_run_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryReadQuery {
    mode: Option<TelemetryBundleReadModeV1>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[handler]
pub async fn route_discovery(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let actor = require_any_observer_capability(state, req).await?;
        Ok(discoverable_routes(&actor))
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn list_artifacts(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsRead).await?;
        let paging = paging_query(req)?;
        observer_result(
            state
                .observer
                .list_artifacts(
                    &auth,
                    ArtifactListQueryV1 {
                        offset: paging.offset.unwrap_or(0),
                        limit: paging.limit.unwrap_or(50),
                        ..ArtifactListQueryV1::default()
                    },
                )
                .await,
        )
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn register_artifact(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsWrite).await?;
        let body = parse_json_limited::<RegisterArtifactRequestV1>(
            req,
            state.observer.max_api_bytes(),
            "invalid_observer_artifact",
            "Could not parse observer artifact request.",
        )
        .await?;
        observer_result(state.observer.register_artifact(&auth, body).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_artifact(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsRead).await?;
        let artifact_id = artifact_id_param(req)?;
        observer_result(
            state
                .observer
                .fetch_artifact_metadata(&auth, &artifact_id)
                .await,
        )
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_raw_artifact(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth = bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsRawRead)
            .await?;
        let artifact_id = artifact_id_param(req)?;
        observer_result(state.observer.fetch_raw_artifact(&auth, &artifact_id).await)
    }
    .await;
    match result {
        Ok(raw) => {
            let _ = res.add_header(header::CONTENT_TYPE, "application/octet-stream", true);
            let _ = res.add_header("x-fun-artifact-id", raw.metadata.artifact_id.as_str(), true);
            if res.write_body(raw.bytes).is_err() {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
        Err(error) => render_error(res, error),
    }
}

#[handler]
pub async fn ingest_telemetry_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    ingest_bundle_for_kind(depot, req, res, TelemetryBundleIngestKindV1::Telemetry).await;
}

#[handler]
pub async fn ingest_benchmark_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    ingest_bundle_for_kind(depot, req, res, TelemetryBundleIngestKindV1::Benchmark).await;
}

#[handler]
pub async fn ingest_diagnostic_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    ingest_bundle_for_kind(depot, req, res, TelemetryBundleIngestKindV1::Diagnostic).await;
}

#[handler]
pub async fn ingest_warden_workflow_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    ingest_bundle_for_kind(depot, req, res, TelemetryBundleIngestKindV1::WardenWorkflow).await;
}

async fn ingest_bundle_for_kind(
    depot: &Depot,
    req: &mut Request,
    res: &mut Response,
    ingest_kind: TelemetryBundleIngestKindV1,
) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsWrite).await?;
        let content_type = request_content_type(req)?;
        let bytes = parse_binary_limited(req, state.observer.max_api_bytes()).await?;
        observer_result(
            state
                .observer
                .ingest_telemetry_bundle(
                    &auth,
                    TelemetryBundleIngestRequestV1 {
                        ingest_kind,
                        content_type,
                        source_path: source_path_header(req),
                        allow_uncompressed_fixture: allow_uncompressed_fixture(req),
                        bytes,
                    },
                )
                .await,
        )
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn read_telemetry_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsRead).await?;
        let artifact_id = artifact_id_param(req)?;
        let query = req
            .parse_queries::<TelemetryReadQuery>()
            .map_err(|_error| {
                BackendError::bad_request("invalid_telemetry_query", "Telemetry query is invalid.")
            })?;
        observer_result(
            state
                .observer
                .read_telemetry_bundle(
                    &auth,
                    &artifact_id,
                    query.mode.unwrap_or(TelemetryBundleReadModeV1::Summary),
                    query.offset.unwrap_or(0),
                    query.limit.unwrap_or(50),
                )
                .await,
        )
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn download_telemetry_bundle(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth = bridge_auth_for_capability(state, req, AuthCapability::ObserverArtifactsRawRead)
            .await?;
        let artifact_id = artifact_id_param(req)?;
        observer_result(
            state
                .observer
                .download_telemetry_bundle(&auth, &artifact_id)
                .await,
        )
    }
    .await;
    match result {
        Ok(raw) => {
            let _ = res.add_header(
                header::CONTENT_TYPE,
                TELEMETRY_VENDOR_PROTOBUF_CONTENT_TYPE,
                true,
            );
            let _ = res.add_header("x-fun-artifact-id", raw.metadata.artifact_id.as_str(), true);
            if res.write_body(raw.bytes).is_err() {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
        Err(error) => render_error(res, error),
    }
}

#[handler]
pub async fn list_reports(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverReportsRead).await?;
        observer_result(state.observer.list_reports(&auth).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn generate_report(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverReportsGenerate).await?;
        let body = parse_json_limited::<GenerateReportRequestV1>(
            req,
            state.observer.max_api_bytes(),
            "invalid_observer_report",
            "Could not parse observer report request.",
        )
        .await?;
        observer_result(state.observer.generate_report(&auth, body).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_report(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverReportsRead).await?;
        let report_id = report_id_param(req)?;
        observer_result(state.observer.fetch_report(&auth, &report_id).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn list_benchmark_runs(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverBenchmarksRead).await?;
        observer_result(state.observer.list_runs(&auth).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn get_benchmark_run(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverBenchmarksRead).await?;
        let run_id = run_id_param(req)?;
        observer_result(state.observer.fetch_lane_metrics(&auth, &run_id).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn compare_benchmarks(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverBenchmarksRead).await?;
        let request = compare_request(req)?;
        observer_result(state.observer.compare_runs(&auth, request).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn dx12_parity(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth = bridge_auth_for_capability(state, req, AuthCapability::ObserverDx12Read).await?;
        observer_result(state.observer.parity_matrix(&auth).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn dx12_regression(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth = bridge_auth_for_capability(state, req, AuthCapability::ObserverDx12Read).await?;
        let request = optional_compare_request(req)?;
        observer_result(state.observer.regression_status(&auth, request).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn register_dataset(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverDatasetsWrite).await?;
        let body = parse_json_limited::<RegisterDatasetRequestV1>(
            req,
            state.observer.max_api_bytes(),
            "invalid_observer_dataset",
            "Could not parse observer dataset request.",
        )
        .await?;
        observer_result(state.observer.register_dataset(&auth, body).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn dataset_summary(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverDatasetsRead).await?;
        let dataset_id = dataset_id_param(req)?;
        observer_result(state.observer.query_summary(&auth, &dataset_id).await)
    }
    .await;
    render_result(res, result);
}

#[handler]
pub async fn dataset_table(depot: &Depot, req: &mut Request, res: &mut Response) {
    let result = async {
        let state = state_from_depot(depot)?;
        let auth =
            bridge_auth_for_capability(state, req, AuthCapability::ObserverDatasetsRead).await?;
        let dataset_id = dataset_id_param(req)?;
        let paging = paging_query(req)?;
        observer_result(
            state
                .observer
                .query_paged_table(
                    &auth,
                    &dataset_id,
                    paging.offset.unwrap_or(0),
                    paging.limit.unwrap_or(50),
                )
                .await,
        )
    }
    .await;
    render_result(res, result);
}

async fn require_any_observer_capability(
    state: &AppState,
    req: &mut Request,
) -> Result<AuthorizedBackendActor, BackendError> {
    let actor = require_backend_actor(state, req).await?;
    if actor.capabilities.iter().any(|capability| {
        OBSERVER_ROUTE_CONTRACTS
            .iter()
            .any(|contract| contract.required_capability == *capability)
    }) {
        return Ok(actor);
    }
    Err(BackendError::forbidden(
        "capability_denied",
        "Requested capability is not authorized.",
    ))
}

async fn bridge_auth_for_capability(
    state: &AppState,
    req: &mut Request,
    capability: AuthCapability,
) -> Result<AuthContext, BackendError> {
    let actor = require_backend_capability(state, req, capability).await?;
    Ok(auth_context_from_actor(&actor))
}

pub(crate) fn auth_context_from_actor(actor: &AuthorizedBackendActor) -> AuthContext {
    AuthContext {
        principal: Principal {
            subject: actor.subject_id.to_string(),
            label: "fun-backend-actor".to_owned(),
            capabilities: actor
                .capabilities
                .iter()
                .filter_map(|capability| observer_capability(*capability))
                .collect::<BTreeSet<_>>(),
            anonymous: false,
        },
        standalone_mode: None,
        fun_backend_bridge_mode: Some(FunBackendBridgeAuthMode::TrustedPrincipalHeaders),
    }
}

fn observer_capability(capability: AuthCapability) -> Option<Capability> {
    match capability {
        AuthCapability::ObserverArtifactsRead => Some(Capability::ArtifactsRead),
        AuthCapability::ObserverArtifactsWrite => Some(Capability::ArtifactsRegister),
        AuthCapability::ObserverArtifactsRawRead => Some(Capability::ArtifactsRawRead),
        AuthCapability::ObserverReportsRead => Some(Capability::ReportsRead),
        AuthCapability::ObserverReportsGenerate => Some(Capability::ReportsGenerate),
        AuthCapability::ObserverBenchmarksRead => Some(Capability::BenchmarksRead),
        AuthCapability::ObserverDx12Read => Some(Capability::Dx12Read),
        AuthCapability::ObserverDatasetsRead => Some(Capability::DatasetsRead),
        AuthCapability::ObserverDatasetsWrite => Some(Capability::DatasetsWrite),
        AuthCapability::ObserverDiagnosticsLive => Some(Capability::DiagnosticsLive),
        _ => None,
    }
}

fn discoverable_routes(actor: &AuthorizedBackendActor) -> ObserverRouteDiscoveryV1 {
    let routes = OBSERVER_ROUTE_CONTRACTS
        .iter()
        .filter(|contract| actor.capabilities.contains(&contract.required_capability))
        .map(|contract| ObserverRouteSummaryV1 {
            route_id: crate::wire_api::route_ts_key(contract.route),
            readable_path: readable_path(contract.route),
            public_path: public_path(contract.route),
            methods: contract.methods,
            required_capability: contract.required_capability,
        })
        .collect();
    ObserverRouteDiscoveryV1 {
        schema_version: OBSERVER_SCHEMA_VERSION,
        bridge: "fun_backend",
        routes,
    }
}

fn paging_query(req: &mut Request) -> Result<PagingQuery, BackendError> {
    req.parse_queries::<PagingQuery>()
        .map_err(|_error| BackendError::bad_request("invalid_paging", "Paging query is invalid."))
}

async fn parse_binary_limited(req: &mut Request, max_size: usize) -> Result<Vec<u8>, BackendError> {
    req.payload_with_max_size(max_size)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|error| {
            if matches!(error, salvo::http::ParseError::PayloadTooLarge) {
                BackendError::payload_too_large()
            } else {
                BackendError::bad_request(
                    "invalid_binary_payload",
                    "Could not read binary request body.",
                )
            }
        })
}

fn request_content_type(req: &Request) -> Result<String, BackendError> {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| {
            BackendError::bad_request(
                "unsupported_content_type",
                "Telemetry uploads must use the protobuf content type.",
            )
        })
}

fn allow_uncompressed_fixture(req: &Request) -> bool {
    cfg!(test)
        || req
            .headers()
            .get("x-fun-dev-fixture")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}

fn source_path_header(req: &Request) -> Option<String> {
    req.headers()
        .get("x-fun-source-path")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn compare_request(req: &mut Request) -> Result<BenchmarkCompareRequestV1, BackendError> {
    optional_compare_request(req)?.ok_or_else(|| {
        BackendError::bad_request(
            "missing_compare_runs",
            "baseline_run_id and current_run_id are required.",
        )
    })
}

fn optional_compare_request(
    req: &mut Request,
) -> Result<Option<BenchmarkCompareRequestV1>, BackendError> {
    let query = req.parse_queries::<CompareQuery>().map_err(|_error| {
        BackendError::bad_request("invalid_compare", "Compare query is invalid.")
    })?;
    match (query.baseline_run_id, query.current_run_id) {
        (Some(baseline), Some(current)) => Ok(Some(BenchmarkCompareRequestV1 {
            baseline_run_id: fun_data::schema::RunId::new(baseline).map_err(|_error| {
                BackendError::bad_request("invalid_run_id", "Run ID is invalid.")
            })?,
            current_run_id: fun_data::schema::RunId::new(current).map_err(|_error| {
                BackendError::bad_request("invalid_run_id", "Run ID is invalid.")
            })?,
        })),
        (None, None) => Ok(None),
        _ => Err(BackendError::bad_request(
            "missing_compare_runs",
            "baseline_run_id and current_run_id must be provided together.",
        )),
    }
}

fn artifact_id_param(req: &Request) -> Result<fun_data::schema::ArtifactId, BackendError> {
    let value = req
        .param::<String>("artifact_id")
        .ok_or_else(|| BackendError::bad_request("missing_artifact_id", "Missing artifact ID."))?;
    fun_data::schema::ArtifactId::new(value).map_err(|_error| {
        BackendError::bad_request("invalid_artifact_id", "Artifact ID is invalid.")
    })
}

fn report_id_param(req: &Request) -> Result<fun_data::schema::ReportId, BackendError> {
    let value = req
        .param::<String>("report_id")
        .ok_or_else(|| BackendError::bad_request("missing_report_id", "Missing report ID."))?;
    fun_data::schema::ReportId::new(value)
        .map_err(|_error| BackendError::bad_request("invalid_report_id", "Report ID is invalid."))
}

fn run_id_param(req: &Request) -> Result<fun_data::schema::RunId, BackendError> {
    let value = req
        .param::<String>("run_id")
        .ok_or_else(|| BackendError::bad_request("missing_run_id", "Missing run ID."))?;
    fun_data::schema::RunId::new(value)
        .map_err(|_error| BackendError::bad_request("invalid_run_id", "Run ID is invalid."))
}

fn dataset_id_param(req: &Request) -> Result<fun_data::schema::DatasetId, BackendError> {
    let value = req
        .param::<String>("dataset_id")
        .ok_or_else(|| BackendError::bad_request("missing_dataset_id", "Missing dataset ID."))?;
    fun_data::schema::DatasetId::new(value)
        .map_err(|_error| BackendError::bad_request("invalid_dataset_id", "Dataset ID is invalid."))
}

fn observer_result<T>(result: Result<T, ObserverError>) -> Result<T, BackendError> {
    result.map_err(observer_error)
}

fn observer_error(error: ObserverError) -> BackendError {
    match error.status() {
        ObserverStatusCode::BadRequest => {
            BackendError::bad_request(error.code(), error.safe_message())
        }
        ObserverStatusCode::Unauthorized => {
            BackendError::unauthorized(error.code(), error.safe_message())
        }
        ObserverStatusCode::Forbidden => {
            BackendError::forbidden(error.code(), error.safe_message())
        }
        ObserverStatusCode::NotFound => BackendError::not_found(error.code(), error.safe_message()),
        ObserverStatusCode::Conflict => BackendError::conflict(error.code(), error.safe_message()),
        ObserverStatusCode::PayloadTooLarge => BackendError::payload_too_large(),
        ObserverStatusCode::TooManyRequests => BackendError::rate_limited(60),
        ObserverStatusCode::InternalServerError | ObserverStatusCode::NotImplemented => {
            BackendError::service_unavailable(error.code(), error.safe_message())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, sync::Arc};

    use salvo::{http::StatusCode, test::TestClient};
    use sqlx::postgres::PgPoolOptions;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use crate::{
        authorization::{AuthorizedBackendActor, BackendAuthKind},
        config::RegistrationDefaultRole,
        model::AuthCapability,
        state::AppState,
        test_support,
        wire_api::{WireApiRoute, is_admin_route, is_admin_wire_path, public_path, readable_path},
    };

    use super::{auth_context_from_actor, discoverable_routes, observer_capability};

    fn actor(capabilities: Vec<AuthCapability>) -> AuthorizedBackendActor {
        AuthorizedBackendActor {
            account_id: Uuid::new_v4(),
            subject_id: Uuid::new_v4(),
            display_name: "Sensitive Operator Name".to_owned(),
            handle: "sensitive_operator_handle".to_owned(),
            capabilities,
            auth_kind: BackendAuthKind::FunBackendTicket,
            ticket_id: Some(Uuid::new_v4()),
            ticket_issued_at: Some(OffsetDateTime::now_utc()),
            token_binding_digest: [3; 32],
            token_generation_epoch: 1,
        }
    }

    #[test]
    fn bridge_auth_maps_backend_capabilities_without_identity_leakage() {
        let actor = actor(vec![
            AuthCapability::ObserverArtifactsRead,
            AuthCapability::ObserverReportsRead,
            AuthCapability::WardenRead,
        ]);

        let auth = auth_context_from_actor(&actor);
        let capabilities = auth.principal.capabilities;

        assert_eq!(auth.principal.subject, actor.subject_id.to_string());
        assert_eq!(auth.principal.label, "fun-backend-actor");
        assert!(!auth.principal.anonymous);
        assert!(!auth.principal.label.contains("Sensitive"));
        assert_eq!(
            capabilities,
            [
                fun_observer_core::Capability::ArtifactsRead,
                fun_observer_core::Capability::ReportsRead,
            ]
            .into_iter()
            .collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn route_discovery_filters_by_granted_backend_capabilities() {
        let actor = actor(vec![
            AuthCapability::ObserverArtifactsRead,
            AuthCapability::ObserverReportsRead,
        ]);

        let discovery = discoverable_routes(&actor);
        let route_ids = discovery
            .routes
            .iter()
            .map(|route| route.route_id)
            .collect::<Vec<_>>();

        assert!(route_ids.contains(&"adminObserverArtifactsCollection"));
        assert!(route_ids.contains(&"adminObserverReportsCollection"));
        assert!(!route_ids.contains(&"adminObserverArtifactRaw"));
        assert!(!route_ids.contains(&"adminObserverReportGenerate"));
    }

    #[test]
    fn observer_routes_stay_admin_scoped_and_preserve_opaque_public_paths() {
        for route in [
            WireApiRoute::AdminObserverRoutes,
            WireApiRoute::AdminObserverArtifactsCollection,
            WireApiRoute::AdminObserverReportsCollection,
            WireApiRoute::AdminObserverDx12Parity,
        ] {
            assert!(is_admin_route(route));
            assert!(is_admin_wire_path(public_path(route)));
            assert!(readable_path(route).starts_with("api/admin/observer/"));
            assert!(!public_path(route).contains("observer"));
        }
    }

    #[test]
    fn observer_backend_capability_mapping_is_explicit() {
        assert_eq!(
            observer_capability(AuthCapability::ObserverDx12Read),
            Some(fun_observer_core::Capability::Dx12Read)
        );
        assert_eq!(observer_capability(AuthCapability::WardenRead), None);
    }

    #[tokio::test]
    async fn mounted_observer_routes_reject_anonymous_requests_before_database_use() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
            .expect("lazy pool should not connect during anonymous rejection");
        let state = Arc::new(
            AppState::try_new(
                pool,
                Arc::new(test_support::config(RegistrationDefaultRole::None, false)),
            )
            .expect("test observer state should initialize"),
        );
        let service = salvo::Service::new(crate::router(state));
        let response = TestClient::get(format!(
            "http://127.0.0.1/{}",
            public_path(WireApiRoute::AdminObserverArtifactsCollection)
        ))
        .send(&service)
        .await;

        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
    }
}
