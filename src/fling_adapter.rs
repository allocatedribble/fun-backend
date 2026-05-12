use std::net::{IpAddr, Ipv4Addr};

use fling_auth::{
    FlingAuthEnvelope, FlingCapabilityClass, FlingCredentialEvidence, FlingCredentialKind,
    FlingPrincipal, FlingRouteAuthPolicy, FlingSubjectRef,
};
use fling_rvelte_ssr::{
    RvelteHydrationMode, RvelteSsrAccessPolicy, RvelteSsrArtifactHash, RvelteSsrContext,
    RvelteSsrError, RvelteSsrInput, RvelteSsrManifestHash, RvelteSsrMode, RvelteSsrNamedValue,
    RvelteSsrPlan, RvelteSsrPlanSpec, RvelteSsrProp, RvelteSsrPropValue, RvelteSsrResourceManifest,
    RvelteSsrTemplateSegment,
};
use fun_observer_core::AuthContext as ObserverAuthContext;
use fun_scheduler_types::{
    BackendWorkClass, HttpExecutionPolicy, HttpSchedulerCounters, HttpWorkClass, ScheduleDomain,
    ScheduleLane, schedule_http_batch,
};
use secrecy::SecretString;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::{
    accounts::{self, AccountRequest, VerifyEmailRequest},
    admin_roles::{self, RoleGrantRequest},
    auth::{
        self,
        types::{LogoutRequest, TicketRequest, TicketRevokeRequest, TicketVerifyRequest},
    },
    authorization::{self, AssignableRole, AuthorizedBackendActor},
    error::BackendError,
    http,
    model::{AuthAudience, AuthCapability},
    observer_bridge,
    rate_limit::ClientIdentity,
    state::AppState,
    wire_api::{self, WireApiRoute},
};

pub const ADAPTER_NAME: &str = "fun-backend-fling";
pub const HOSTED_ACCOUNT_ROUTE_ID: u32 = 10_001;
pub const HOSTED_ACCOUNT_COMPONENT_ID: u64 = 0x4655_4e41_4343_5455;
pub const HOSTED_ACCOUNT_COMPONENT_SOURCE: &str = "rvelte/HostedAccountPage.rvt";
pub const HOSTED_ACCOUNT_COMPONENT_MANIFEST: &str = "rvelte/HostedAccountPage.rvelte.yaml";
pub const HOSTED_ACCOUNT_SOURCE_MAP: &str = "rvelte/HostedAccountPage.rvt:1:1";
const JSON_CONTENT_TYPE: &str = "application/json";
const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
const TEXT_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const GET: &[BackendFlingMethod] = &[BackendFlingMethod::Get];
const POST: &[BackendFlingMethod] = &[BackendFlingMethod::Post];
const DELETE: &[BackendFlingMethod] = &[BackendFlingMethod::Delete];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendFlingMethod {
    Get,
    Post,
    Delete,
}

impl BackendFlingMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendFlingRouteKind {
    Health,
    Metrics,
    Account,
    AuthSession,
    Profile,
    Admin,
    ObserverMount,
    WardenWire,
    DynamicWardenWire,
    HostedAccountSsr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendFlingAuthorityOwner {
    FunBackend,
    FunObserverCore,
    FlingRvelteSsr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingRoute {
    pub route_key: &'static str,
    pub readable_path: &'static str,
    pub public_path: &'static str,
    pub methods: &'static [BackendFlingMethod],
    pub kind: BackendFlingRouteKind,
    pub authority_owner: BackendFlingAuthorityOwner,
    pub auth_policy: FlingRouteAuthPolicy,
    pub salvo_handler: &'static str,
    pub fling_handler: &'static str,
    pub scheduler_work: &'static [BackendFlingWorkDeclaration],
    pub rvelte_component: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingWorkDeclaration {
    pub http_class: Option<HttpWorkClass>,
    pub backend_class: Option<BackendWorkClass>,
}

impl BackendFlingWorkDeclaration {
    pub const ROUTE_DISPATCH: Self = Self {
        http_class: Some(HttpWorkClass::RouteDispatch),
        backend_class: None,
    };
    pub const SERVICE_CALL: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::BackendRequest),
    };
    pub const DB_READ: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::DbRead),
    };
    pub const DB_WRITE: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::DbWrite),
    };
    pub const AUTH_TICKET: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::AuthTicket),
    };
    pub const PASSWORD: Self = Self {
        http_class: Some(HttpWorkClass::BlockingOffload),
        backend_class: Some(BackendWorkClass::PasswordVerify),
    };
    pub const CRYPTO: Self = Self {
        http_class: Some(HttpWorkClass::BlockingOffload),
        backend_class: Some(BackendWorkClass::Crypto),
    };
    pub const ADMIN: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::AdminDestructive),
    };
    pub const OBSERVER: Self = Self {
        http_class: Some(HttpWorkClass::ServiceCall),
        backend_class: Some(BackendWorkClass::BackendRequest),
    };
    pub const RVELTE_SSR: Self = Self {
        http_class: Some(HttpWorkClass::RvelteSsrRender),
        backend_class: Some(BackendWorkClass::BackendRequest),
    };
}

const HEALTH_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::DB_READ,
];
const METRICS_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::SERVICE_CALL,
];
const ACCOUNT_REGISTER_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::PASSWORD,
    BackendFlingWorkDeclaration::CRYPTO,
    BackendFlingWorkDeclaration::DB_WRITE,
];
const ACCOUNT_LOGIN_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::PASSWORD,
    BackendFlingWorkDeclaration::AUTH_TICKET,
    BackendFlingWorkDeclaration::DB_WRITE,
];
const ACCOUNT_VERIFY_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::CRYPTO,
    BackendFlingWorkDeclaration::DB_WRITE,
];
const AUTH_SESSION_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::AUTH_TICKET,
    BackendFlingWorkDeclaration::CRYPTO,
    BackendFlingWorkDeclaration::DB_WRITE,
];
const PROFILE_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::AUTH_TICKET,
    BackendFlingWorkDeclaration::DB_READ,
];
const ADMIN_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::AUTH_TICKET,
    BackendFlingWorkDeclaration::ADMIN,
    BackendFlingWorkDeclaration::DB_WRITE,
];
const OBSERVER_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::AUTH_TICKET,
    BackendFlingWorkDeclaration::OBSERVER,
];
const RVELTE_SSR_WORK: &[BackendFlingWorkDeclaration] = &[
    BackendFlingWorkDeclaration::ROUTE_DISPATCH,
    BackendFlingWorkDeclaration::RVELTE_SSR,
];

macro_rules! wire_route {
    (
        $route:ident,
        $methods:expr,
        $kind:expr,
        $owner:expr,
        $policy:expr,
        $salvo:literal,
        $fling:literal,
        $work:expr
    ) => {
        BackendFlingRoute {
            route_key: wire_api::route_ts_key(WireApiRoute::$route),
            readable_path: wire_api::readable_path(WireApiRoute::$route),
            public_path: wire_api::public_path(WireApiRoute::$route),
            methods: $methods,
            kind: $kind,
            authority_owner: $owner,
            auth_policy: $policy,
            salvo_handler: $salvo,
            fling_handler: $fling,
            scheduler_work: $work,
            rvelte_component: None,
        }
    };
}

pub static BACKEND_FLING_ROUTES: &[BackendFlingRoute] = &[
    wire_route!(
        Health,
        GET,
        BackendFlingRouteKind::Health,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "http::ready",
        "BackendFlingAdapter::ready",
        HEALTH_WORK
    ),
    wire_route!(
        HealthLive,
        GET,
        BackendFlingRouteKind::Health,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "http::live",
        "BackendFlingAdapter::live",
        HEALTH_WORK
    ),
    wire_route!(
        HealthReady,
        GET,
        BackendFlingRouteKind::Health,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "http::ready",
        "BackendFlingAdapter::ready",
        HEALTH_WORK
    ),
    wire_route!(
        Metrics,
        GET,
        BackendFlingRouteKind::Metrics,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "http::metrics",
        "BackendFlingAdapter::metrics",
        METRICS_WORK
    ),
    wire_route!(
        AccountRegister,
        POST,
        BackendFlingRouteKind::Account,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "accounts::register_account",
        "BackendFlingAdapter::register_account",
        ACCOUNT_REGISTER_WORK
    ),
    wire_route!(
        AccountVerifyEmail,
        POST,
        BackendFlingRouteKind::Account,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "accounts::verify_email",
        "BackendFlingAdapter::verify_email",
        ACCOUNT_VERIFY_WORK
    ),
    wire_route!(
        AccountLogin,
        POST,
        BackendFlingRouteKind::Account,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "accounts::login_account",
        "BackendFlingAdapter::login_account",
        ACCOUNT_LOGIN_WORK
    ),
    wire_route!(
        AuthTicketIssue,
        POST,
        BackendFlingRouteKind::AuthSession,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "auth::request_ticket",
        "BackendFlingAdapter::request_ticket",
        AUTH_SESSION_WORK
    ),
    wire_route!(
        AuthTicketVerify,
        POST,
        BackendFlingRouteKind::AuthSession,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "auth::verify_ticket",
        "BackendFlingAdapter::verify_ticket",
        AUTH_SESSION_WORK
    ),
    wire_route!(
        AuthTicketRevoke,
        POST,
        BackendFlingRouteKind::AuthSession,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::PUBLIC,
        "auth::revoke_ticket",
        "BackendFlingAdapter::revoke_ticket",
        AUTH_SESSION_WORK
    ),
    wire_route!(
        AuthLogout,
        POST,
        BackendFlingRouteKind::AuthSession,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::AUTHENTICATED,
        "auth::logout",
        "BackendFlingAdapter::logout",
        AUTH_SESSION_WORK
    ),
    wire_route!(
        ProfileMe,
        GET,
        BackendFlingRouteKind::Profile,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::AUTHENTICATED,
        "auth::profile_me",
        "BackendFlingAdapter::profile_me",
        PROFILE_WORK
    ),
    wire_route!(
        ProfileCapabilities,
        GET,
        BackendFlingRouteKind::Profile,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::AUTHENTICATED,
        "auth::profile_capabilities",
        "BackendFlingAdapter::profile_capabilities",
        PROFILE_WORK
    ),
    wire_route!(
        WardenWireRoutes,
        GET,
        BackendFlingRouteKind::WardenWire,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::AUTHENTICATED,
        "wire_api::issue_warden_wire_routes",
        "BackendFlingAdapter::warden_wire_routes_deferred",
        AUTH_SESSION_WORK
    ),
    wire_route!(
        AdminObserverRoutes,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::route_discovery",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverArtifactsCollection,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::list_artifacts",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverArtifactsCollection,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::register_artifact",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverArtifactDetail,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::get_artifact",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverArtifactRaw,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::RAW_ARTIFACT,
        "observer_bridge::get_raw_artifact",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverTelemetryBundles,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::ingest_telemetry_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverTelemetryBundleDetail,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::read_telemetry_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverTelemetryBundleRaw,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::RAW_ARTIFACT,
        "observer_bridge::download_telemetry_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverReportsCollection,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::list_reports",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverReportGenerate,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::generate_report",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverReportDetail,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::get_report",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverBenchmarkRuns,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::list_benchmark_runs",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverBenchmarkBundles,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::ingest_benchmark_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverBenchmarkRunDetail,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::get_benchmark_run",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverBenchmarkCompare,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::compare_benchmarks",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDiagnosticBundles,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::ingest_diagnostic_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDx12Parity,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::dx12_parity",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDx12Regression,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::dx12_regression",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDatasetsCollection,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::register_dataset",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDatasetSummary,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::dataset_summary",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverDatasetTable,
        GET,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::dataset_table",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminObserverWardenWorkflowBundles,
        POST,
        BackendFlingRouteKind::ObserverMount,
        BackendFlingAuthorityOwner::FunObserverCore,
        FlingRouteAuthPolicy::ADMIN,
        "observer_bridge::ingest_warden_workflow_bundle",
        "BackendFlingAdapter::observer_auth_context",
        OBSERVER_WORK
    ),
    wire_route!(
        AdminUserRoleGrant,
        POST,
        BackendFlingRouteKind::Admin,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::ADMIN,
        "admin_roles::grant_user_role",
        "BackendFlingAdapter::grant_user_role",
        ADMIN_WORK
    ),
    wire_route!(
        AdminUserRoleRevoke,
        DELETE,
        BackendFlingRouteKind::Admin,
        BackendFlingAuthorityOwner::FunBackend,
        FlingRouteAuthPolicy::ADMIN,
        "admin_roles::revoke_user_role",
        "BackendFlingAdapter::revoke_user_role",
        ADMIN_WORK
    ),
    BackendFlingRoute {
        route_key: "hostedAccountSsr",
        readable_path: "account/<section>",
        public_path: "account/<section>",
        methods: GET,
        kind: BackendFlingRouteKind::HostedAccountSsr,
        authority_owner: BackendFlingAuthorityOwner::FlingRvelteSsr,
        auth_policy: FlingRouteAuthPolicy::PUBLIC,
        salvo_handler: "frontend::router",
        fling_handler: "BackendFlingAdapter::render_hosted_account_page",
        scheduler_work: RVELTE_SSR_WORK,
        rvelte_component: Some(HOSTED_ACCOUNT_COMPONENT_SOURCE),
    },
    BackendFlingRoute {
        route_key: "dynamicWardenWireFallback",
        readable_path: "{**wire_path}",
        public_path: "{**wire_path}",
        methods: &[BackendFlingMethod::Get, BackendFlingMethod::Post],
        kind: BackendFlingRouteKind::DynamicWardenWire,
        authority_owner: BackendFlingAuthorityOwner::FunBackend,
        auth_policy: FlingRouteAuthPolicy::AUTHENTICATED,
        salvo_handler: "wire_api::dispatch_warden_wire_route",
        fling_handler: "BackendFlingAdapter::warden_wire_dispatch_deferred",
        scheduler_work: AUTH_SESSION_WORK,
        rvelte_component: None,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingInventory {
    pub adapter: &'static str,
    pub routes: &'static [BackendFlingRoute],
    pub salvo_parity_required_before_removal: bool,
}

#[must_use]
pub const fn route_inventory() -> BackendFlingInventory {
    BackendFlingInventory {
        adapter: ADAPTER_NAME,
        routes: BACKEND_FLING_ROUTES,
        salvo_parity_required_before_removal: true,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingHeader<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingParam<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingRequest<'a> {
    pub body: &'a [u8],
    pub headers: &'a [BackendFlingHeader<'a>],
    pub params: &'a [BackendFlingParam<'a>],
    pub source_ip: Option<IpAddr>,
    pub auth_envelope: FlingAuthEnvelope,
}

impl<'a> BackendFlingRequest<'a> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            body: &[],
            headers: &[],
            params: &[],
            source_ip: None,
            auth_envelope: FlingAuthEnvelope::ANONYMOUS,
        }
    }

    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }

    #[must_use]
    pub fn param(&self, name: &str) -> Option<&'a str> {
        self.params
            .iter()
            .find(|param| param.name == name)
            .map(|param| param.value)
    }

    #[must_use]
    pub fn client_identity(&self) -> ClientIdentity {
        ClientIdentity::from_fling_parts(
            self.source_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            self.header("user-agent"),
            self.header("x-request-id"),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendFlingResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub scheduled_work: Vec<BackendFlingScheduledWork>,
}

impl BackendFlingResponse {
    #[must_use]
    pub fn text(status: u16, content_type: &'static str, body: String) -> Self {
        Self {
            status,
            content_type,
            body: body.into_bytes(),
            scheduled_work: Vec::new(),
        }
    }

    #[must_use]
    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            scheduled_work: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_work(mut self, work: &[BackendFlingWorkDeclaration]) -> Self {
        self.scheduled_work = work.iter().copied().map(schedule_work).collect();
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFlingScheduledWork {
    pub domain: ScheduleDomain,
    pub lane: ScheduleLane,
    pub http_class: Option<HttpWorkClass>,
    pub backend_class: Option<BackendWorkClass>,
    pub execution_policy: HttpExecutionPolicy,
    pub graph_node_count: u32,
}

pub struct BackendFlingAdapter<'a> {
    state: &'a AppState,
}

impl<'a> BackendFlingAdapter<'a> {
    #[must_use]
    pub const fn new(state: &'a AppState) -> Self {
        Self { state }
    }

    #[must_use]
    pub fn live(&self) -> BackendFlingResponse {
        json_response(Ok(http::live_response(self.state.uptime_ms()))).with_work(HEALTH_WORK)
    }

    pub async fn ready(&self) -> BackendFlingResponse {
        let result = http::ready_response(self.state).await;
        let status = result
            .as_ref()
            .map(
                |response| {
                    if response.status == "ready" { 200 } else { 503 }
                },
            )
            .unwrap_or_else(|error| error.status().as_u16());
        json_response_with_status(status, result).with_work(HEALTH_WORK)
    }

    #[must_use]
    pub fn metrics(&self) -> BackendFlingResponse {
        BackendFlingResponse::text(200, TEXT_CONTENT_TYPE, http::metrics_text(self.state))
            .with_work(METRICS_WORK)
    }

    pub async fn register_account(
        &self,
        request: &BackendFlingRequest<'_>,
    ) -> BackendFlingResponse {
        self.state.metrics.record_registration_attempt();
        let client = request.client_identity();
        let payload = parse_json_body::<AccountRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_account_request",
            "Could not parse account request.",
        );
        let result = match payload {
            Ok(payload) => accounts::register_account_inner(self.state, &client, payload).await,
            Err(error) => Err(error),
        };
        json_response(result).with_work(ACCOUNT_REGISTER_WORK)
    }

    pub async fn login_account(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let client = request.client_identity();
        let payload = parse_json_body::<AccountRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_account_request",
            "Could not parse account request.",
        );
        let result = match payload {
            Ok(payload) => accounts::login_account_inner(self.state, &client, payload).await,
            Err(error) => Err(error),
        };
        self.state.metrics.record_login_result(result.is_ok());
        json_response(result).with_work(ACCOUNT_LOGIN_WORK)
    }

    pub async fn verify_email(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let client = request.client_identity();
        let payload = parse_json_body::<VerifyEmailRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_account_request",
            "Could not parse account request.",
        );
        let result = match payload {
            Ok(payload) => accounts::verify_email_inner(self.state, &client, payload).await,
            Err(error) => Err(error),
        };
        json_response(result).with_work(ACCOUNT_VERIFY_WORK)
    }

    pub async fn request_ticket(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let client = request.client_identity();
        let payload = parse_json_body::<TicketRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket request.",
        );
        let result = match payload {
            Ok(payload) => auth::service::request_ticket_inner(self.state, &client, payload).await,
            Err(error) => Err(error),
        };
        self.state
            .metrics
            .record_ticket_issue_result(result.is_ok());
        json_response(result).with_work(AUTH_SESSION_WORK)
    }

    pub async fn verify_ticket(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let client = request.client_identity();
        let payload = parse_json_body::<TicketVerifyRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket verification request.",
        );
        let result = match payload {
            Ok(payload) => {
                let ticket = match payload.ticket {
                    Some(ticket) => Ok(SecretString::from(ticket)),
                    None => bearer_token(request),
                };
                match ticket {
                    Ok(ticket) => match payload.expected_audience.parse::<AuthAudience>() {
                        Ok(audience) => {
                            auth::service::verify_ticket_inner(
                                self.state, &client, &ticket, audience,
                            )
                            .await
                        }
                        Err(_) => Err(BackendError::bad_request(
                            "invalid_audience",
                            "Audience is not supported.",
                        )),
                    },
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        json_response(result).with_work(AUTH_SESSION_WORK)
    }

    pub async fn revoke_ticket(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let client = request.client_identity();
        let payload = parse_json_body::<TicketRevokeRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
            "invalid_ticket_request",
            "Could not parse ticket revoke request.",
        );
        let result = match payload {
            Ok(payload) => {
                auth::service::revoke_ticket_inner(
                    self.state,
                    &client,
                    SecretString::from(payload.ticket),
                    None,
                )
                .await
            }
            Err(error) => Err(error),
        };
        json_response(result).with_work(AUTH_SESSION_WORK)
    }

    pub async fn logout(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let payload = parse_optional_json_body::<LogoutRequest>(
            request,
            self.state.config.request_body_limits.max_json_body_bytes(),
        );
        let result = match payload {
            Ok(payload) => {
                let token = match payload.and_then(|payload| payload.session_token) {
                    Some(token) => Ok(SecretString::from(token)),
                    None => bearer_token(request),
                };
                match token {
                    Ok(token) => auth::service::logout_inner(self.state, &token, None).await,
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        json_response(result).with_work(AUTH_SESSION_WORK)
    }

    pub async fn profile_me(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let result = match bearer_token(request) {
            Ok(token) => auth::service::authenticate_bearer(self.state, None, &token).await,
            Err(error) => Err(error),
        };
        json_response(result).with_work(PROFILE_WORK)
    }

    pub async fn profile_capabilities(
        &self,
        request: &BackendFlingRequest<'_>,
    ) -> BackendFlingResponse {
        let result = match bearer_token(request) {
            Ok(token) => auth::service::profile_capabilities_inner(self.state, &token, None).await,
            Err(error) => Err(error),
        };
        json_response(result).with_work(PROFILE_WORK)
    }

    pub async fn grant_user_role(&self, request: &BackendFlingRequest<'_>) -> BackendFlingResponse {
        let result = async {
            let actor = self
                .require_backend_capability(request, AuthCapability::AdminUsersWrite)
                .await?;
            let subject_id = uuid_param(request, "subject_id", "invalid_subject_id")?;
            let payload = parse_json_body::<RoleGrantRequest>(
                request,
                self.state.config.request_body_limits.max_json_body_bytes(),
                "invalid_role_request",
                "Could not parse role request.",
            )?;
            let role = AssignableRole::parse_wire(payload.role.as_str())?;
            admin_roles::grant_user_role_inner(self.state, &actor, subject_id, role, None).await
        }
        .await;
        json_response(result).with_work(ADMIN_WORK)
    }

    pub async fn revoke_user_role(
        &self,
        request: &BackendFlingRequest<'_>,
    ) -> BackendFlingResponse {
        let result = async {
            let actor = self
                .require_backend_capability(request, AuthCapability::AdminUsersWrite)
                .await?;
            let subject_id = uuid_param(request, "subject_id", "invalid_subject_id")?;
            let role_name = request.param("role_name").ok_or_else(|| {
                BackendError::bad_request("invalid_role", "Missing role identifier.")
            })?;
            let role = AssignableRole::parse_wire(role_name)?;
            admin_roles::revoke_user_role_inner(self.state, &actor, subject_id, role, None).await
        }
        .await;
        json_response(result).with_work(ADMIN_WORK)
    }

    pub async fn observer_auth_context(
        &self,
        request: &BackendFlingRequest<'_>,
        capability: AuthCapability,
    ) -> Result<ObserverAuthContext, BackendError> {
        let actor = self.require_backend_capability(request, capability).await?;
        Ok(observer_bridge::auth_context_from_actor(&actor))
    }

    pub async fn observer_fling_auth_envelope(
        &self,
        request: &BackendFlingRequest<'_>,
        capability: AuthCapability,
    ) -> Result<FlingAuthEnvelope, BackendError> {
        let actor = self.require_backend_capability(request, capability).await?;
        Ok(fling_auth_envelope_from_actor(&actor, capability))
    }

    pub fn render_hosted_account_page(
        &self,
        request: &BackendFlingRequest<'_>,
        notice: &[u8],
    ) -> BackendFlingResponse {
        match render_hosted_account_ssr(request.auth_envelope, notice) {
            Ok(html) => {
                BackendFlingResponse::bytes(200, HTML_CONTENT_TYPE, html).with_work(RVELTE_SSR_WORK)
            }
            Err(error) => json_response::<()>(Err(map_ssr_error(error))).with_work(RVELTE_SSR_WORK),
        }
    }

    async fn require_backend_capability(
        &self,
        request: &BackendFlingRequest<'_>,
        capability: AuthCapability,
    ) -> Result<AuthorizedBackendActor, BackendError> {
        let token = bearer_token(request)?;
        authorization::require_backend_capability_for_token(self.state, &token, capability).await
    }
}

pub fn render_hosted_account_ssr(
    auth_envelope: FlingAuthEnvelope,
    notice: &[u8],
) -> Result<Vec<u8>, RvelteSsrError> {
    let plan = hosted_account_ssr_plan()?;
    let props = [RvelteSsrProp {
        name: "notice",
        value: RvelteSsrPropValue::Text(notice),
    }];
    let route_params = [RvelteSsrNamedValue {
        name: "section",
        value: b"account",
    }];
    let input = RvelteSsrInput {
        route_id: HOSTED_ACCOUNT_ROUTE_ID,
        component_id: HOSTED_ACCOUNT_COMPONENT_ID,
        revision: 1,
        title: Some("Fun Account"),
        props: &props,
        resources: &[],
        route_params: &route_params,
        query_params: &[],
        allowed_headers: &[],
        request_body_resource: None,
        host: None,
    };
    let context = RvelteSsrContext {
        principal_class: auth_envelope.principal.class as u32,
        capability_class: auth_envelope.capability as u32,
        route_permits_ssr: true,
        route_permits_hydration: false,
        route_permits_wasm_secondary: false,
    };
    plan.render(input, context).map(|output| output.html.bytes)
}

pub fn hosted_account_ssr_plan() -> Result<RvelteSsrPlan, RvelteSsrError> {
    RvelteSsrPlan::compile_with_artifacts(RvelteSsrPlanSpec {
        component_id: HOSTED_ACCOUNT_COMPONENT_ID,
        manifest_ref: Some(HOSTED_ACCOUNT_COMPONENT_MANIFEST),
        source_map_ref: HOSTED_ACCOUNT_SOURCE_MAP,
        mode: RvelteSsrMode::RequestScoped,
        hydration_mode: RvelteHydrationMode::None,
        segments: HOSTED_ACCOUNT_SEGMENTS,
        resource_manifest: RvelteSsrResourceManifest { resources: &[] },
        component_artifact_hash: RvelteSsrArtifactHash(0xA11C_E55),
        manifest_hash: RvelteSsrManifestHash(0xC0FF_EE),
        access_policy: RvelteSsrAccessPolicy::PUBLIC,
    })
}

static HOSTED_ACCOUNT_SEGMENTS: &[RvelteSsrTemplateSegment] = &[
    RvelteSsrTemplateSegment::StaticHtml(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Fun Account</title></head><body><main data-rvelte-component=\"hosted-account\"><h1>Fun Account</h1><p>",
    ),
    RvelteSsrTemplateSegment::EscapedTextProp("notice"),
    RvelteSsrTemplateSegment::StaticHtml("</p></main></body></html>"),
];

#[must_use]
pub fn fling_auth_envelope_from_actor(
    actor: &AuthorizedBackendActor,
    capability: AuthCapability,
) -> FlingAuthEnvelope {
    let subject = FlingSubjectRef {
        pseudonymous_id: subject_digest_u64(&actor.token_binding_digest),
    };
    let principal = if actor
        .capabilities
        .contains(&AuthCapability::AdminUsersWrite)
        || actor.capabilities.contains(&AuthCapability::AdminUsersRead)
    {
        FlingPrincipal::admin(subject)
    } else {
        FlingPrincipal::authenticated(subject)
    };
    FlingAuthEnvelope::new(
        principal,
        fling_capability_class(capability),
        Some(FlingCredentialEvidence {
            kind: fling_credential_kind(capability),
            byte_len: 0,
            redacted_fingerprint: subject.pseudonymous_id,
        }),
    )
}

fn fling_capability_class(capability: AuthCapability) -> FlingCapabilityClass {
    match capability {
        AuthCapability::AdminUsersRead
        | AuthCapability::AdminUsersWrite
        | AuthCapability::ObserverArtifactsWrite
        | AuthCapability::ObserverReportsGenerate
        | AuthCapability::ObserverDatasetsWrite => FlingCapabilityClass::Admin,
        AuthCapability::ObserverArtifactsRawRead => FlingCapabilityClass::RawArtifact,
        _ => FlingCapabilityClass::SessionBearer,
    }
}

fn fling_credential_kind(capability: AuthCapability) -> FlingCredentialKind {
    match fling_capability_class(capability) {
        FlingCapabilityClass::Admin => FlingCredentialKind::AdminCapability,
        FlingCapabilityClass::RawArtifact => FlingCredentialKind::RawArtifactCapability,
        _ => FlingCredentialKind::SessionBearer,
    }
}

fn subject_digest_u64(bytes: &[u8; 32]) -> u64 {
    let mut digest = [0_u8; 8];
    digest.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(digest)
}

fn schedule_work(declaration: BackendFlingWorkDeclaration) -> BackendFlingScheduledWork {
    let mut counters = HttpSchedulerCounters::new();
    let http_class = declaration.http_class.unwrap_or(HttpWorkClass::ServiceCall);
    let execution_policy = if declaration
        .backend_class
        .is_some_and(|class| matches!(class.schedule_lane(), ScheduleLane::Blocking))
        || http_class.requires_graph_execution()
    {
        HttpExecutionPolicy::FairParallel
    } else {
        HttpExecutionPolicy::HotPathInline
    };
    let decision = schedule_http_batch(&mut counters, http_class, execution_policy, 1);
    let lane = declaration
        .backend_class
        .map_or(decision.lane, BackendWorkClass::schedule_lane);
    BackendFlingScheduledWork {
        domain: decision.domain,
        lane,
        http_class: declaration.http_class,
        backend_class: declaration.backend_class,
        execution_policy,
        graph_node_count: decision.graph_node_count,
    }
}

fn parse_json_body<T>(
    request: &BackendFlingRequest<'_>,
    max_size: usize,
    invalid_code: &'static str,
    invalid_message: &'static str,
) -> Result<T, BackendError>
where
    T: DeserializeOwned,
{
    if request.body.len() > max_size {
        return Err(BackendError::payload_too_large());
    }
    serde_json::from_slice::<T>(request.body)
        .map_err(|_| BackendError::bad_request(invalid_code, invalid_message))
}

fn parse_optional_json_body<T>(
    request: &BackendFlingRequest<'_>,
    max_size: usize,
) -> Result<Option<T>, BackendError>
where
    T: DeserializeOwned,
{
    if request.body.is_empty() {
        return Ok(None);
    }
    parse_json_body::<T>(
        request,
        max_size,
        "invalid_json",
        "Could not parse request body.",
    )
    .map(Some)
}

fn bearer_token(request: &BackendFlingRequest<'_>) -> Result<SecretString, BackendError> {
    let value = request
        .header("authorization")
        .ok_or_else(|| BackendError::unauthorized("session_required", "Missing bearer token."))?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next();
    let token = parts.next();
    if scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
        && token.is_some_and(|token| !token.is_empty())
        && parts.next().is_none()
    {
        return Ok(SecretString::from(token.unwrap_or_default().to_owned()));
    }
    Err(BackendError::unauthorized(
        "session_required",
        "Authorization must use a single bearer token.",
    ))
}

fn uuid_param(
    request: &BackendFlingRequest<'_>,
    name: &'static str,
    error_code: &'static str,
) -> Result<Uuid, BackendError> {
    request
        .param(name)
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| BackendError::bad_request(error_code, "Identifier is invalid."))
}

fn json_response<T>(result: Result<T, BackendError>) -> BackendFlingResponse
where
    T: Serialize,
{
    let status = result
        .as_ref()
        .map(|_| 200)
        .unwrap_or_else(|error| error.status().as_u16());
    json_response_with_status(status, result)
}

fn json_response_with_status<T>(
    status: u16,
    result: Result<T, BackendError>,
) -> BackendFlingResponse
where
    T: Serialize,
{
    match result {
        Ok(payload) => match serde_json::to_vec(&payload) {
            Ok(body) => BackendFlingResponse::bytes(status, JSON_CONTENT_TYPE, body),
            Err(_) => safe_error_response(BackendError::service_unavailable(
                "response_encode_failed",
                "Could not encode response.",
            )),
        },
        Err(error) => safe_error_response(error),
    }
}

fn safe_error_response(error: BackendError) -> BackendFlingResponse {
    #[derive(Serialize)]
    struct ErrorResponse {
        error: &'static str,
        message: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_seconds: Option<u64>,
    }
    let payload = ErrorResponse {
        error: error.code(),
        message: error.safe_message(),
        retry_after_seconds: error.retry_after_seconds(),
    };
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| {
        b"{\"error\":\"response_encode_failed\",\"message\":\"Could not encode response.\"}"
            .to_vec()
    });
    BackendFlingResponse::bytes(error.status().as_u16(), JSON_CONTENT_TYPE, body)
}

fn map_ssr_error(_error: RvelteSsrError) -> BackendError {
    BackendError::service_unavailable(
        "rvelte_ssr_unavailable",
        "Hosted account page is temporarily unavailable.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::BackendAuthKind;

    fn request_with_body(body: &[u8]) -> BackendFlingRequest<'_> {
        BackendFlingRequest {
            body,
            ..BackendFlingRequest::empty()
        }
    }

    #[test]
    fn inventory_names_salvo_routes_and_defers_salvo_removal() {
        let inventory = route_inventory();

        assert_eq!(inventory.adapter, ADAPTER_NAME);
        assert!(inventory.salvo_parity_required_before_removal);
        assert!(
            inventory
                .routes
                .iter()
                .any(|route| route.salvo_handler == "accounts::login_account")
        );
        assert!(
            inventory
                .routes
                .iter()
                .any(|route| route.salvo_handler == "observer_bridge::route_discovery")
        );
        assert!(
            inventory
                .routes
                .iter()
                .any(|route| route.salvo_handler == "frontend::router"
                    && route.rvelte_component == Some(HOSTED_ACCOUNT_COMPONENT_SOURCE))
        );
    }

    #[test]
    fn account_routes_keep_fun_backend_authority() {
        let account_routes = BACKEND_FLING_ROUTES
            .iter()
            .filter(|route| route.kind == BackendFlingRouteKind::Account);

        for route in account_routes {
            assert_eq!(
                route.authority_owner,
                BackendFlingAuthorityOwner::FunBackend
            );
            assert_eq!(route.auth_policy, FlingRouteAuthPolicy::PUBLIC);
        }
    }

    #[test]
    fn password_and_crypto_work_are_blocking_lane_visible() {
        let login = BACKEND_FLING_ROUTES
            .iter()
            .find(|route| route.route_key == "accountLogin")
            .expect("login route is inventoried");
        let scheduled = login
            .scheduler_work
            .iter()
            .copied()
            .map(schedule_work)
            .collect::<Vec<_>>();

        assert!(scheduled.iter().any(|work| {
            work.backend_class == Some(BackendWorkClass::PasswordVerify)
                && work.lane == ScheduleLane::Blocking
                && work.graph_node_count > 0
        }));
        assert!(scheduled.iter().any(|work| {
            work.backend_class == Some(BackendWorkClass::AuthTicket)
                && work.lane == ScheduleLane::Blocking
        }));
    }

    #[test]
    fn hosted_account_ssr_escapes_user_controlled_notice() {
        let html = render_hosted_account_ssr(
            FlingAuthEnvelope::ANONYMOUS,
            b"<img src=x onerror=alert(1)>",
        )
        .expect("hosted account SSR renders");
        let rendered = String::from_utf8(html).expect("SSR emits utf8");

        assert!(rendered.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!rendered.contains("<img src=x"));
        assert!(!rendered.contains("<script"));
    }

    #[test]
    fn oversized_body_rejects_without_echoing_payload() {
        let marker = "hostile-password-token";
        let body = format!(r#"{{"value":"{marker}{marker}"}}"#);
        let request = request_with_body(body.as_bytes());

        let error = parse_json_body::<serde_json::Value>(
            &request,
            12,
            "invalid_test",
            "Could not parse test request.",
        )
        .expect_err("oversized body rejected");
        let response = safe_error_response(error);
        let rendered = String::from_utf8(response.body).expect("json utf8");

        assert_eq!(response.status, 413);
        assert!(!rendered.contains(marker));
    }

    #[test]
    fn fling_auth_envelope_uses_pseudonymous_subject() {
        let actor = AuthorizedBackendActor {
            account_id: Uuid::new_v4(),
            subject_id: Uuid::new_v4(),
            display_name: "Operator".to_owned(),
            handle: "operator".to_owned(),
            capabilities: vec![AuthCapability::AdminUsersWrite],
            auth_kind: BackendAuthKind::FunBackendTicket,
            ticket_id: Some(Uuid::new_v4()),
            ticket_issued_at: None,
            token_binding_digest: [7_u8; 32],
            token_generation_epoch: 1,
        };

        let envelope = fling_auth_envelope_from_actor(&actor, AuthCapability::AdminUsersWrite);

        assert_eq!(
            envelope.principal.class,
            fling_auth::FlingPrincipalClass::Admin
        );
        assert_eq!(envelope.capability, FlingCapabilityClass::Admin);
        assert_ne!(envelope.principal.subject.pseudonymous_id, 0);
    }
}
