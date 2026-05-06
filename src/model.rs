use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize, ser::SerializeStruct};
use uuid::Uuid;

use crate::error::BackendError;

macro_rules! id_newtype {
    ($name:ident) => {
        #[allow(
            dead_code,
            reason = "typed ID wrappers are part of the backend contract while repository coverage grows"
        )]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name(pub Uuid);

        #[allow(
            dead_code,
            reason = "typed ID wrappers are part of the backend contract while repository coverage grows"
        )]
        impl $name {
            #[must_use]
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

id_newtype!(AccountId);
id_newtype!(SubjectId);
id_newtype!(SessionId);
id_newtype!(TicketId);
id_newtype!(VerificationId);
id_newtype!(WardenDeviceSubjectId);
id_newtype!(WardenAttestationId);
id_newtype!(WardenFlagId);
id_newtype!(WardenBlockId);
id_newtype!(WardenArtifactId);

macro_rules! postgres_enum {
    (
        $name:ident,
        $sql_type:literal,
        $error_code:literal,
        [$($variant:ident => $wire:literal),+ $(,)?]
    ) => {
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            Hash,
            Serialize,
            Deserialize,
            sqlx::Type,
        )]
        #[serde(rename_all = "snake_case")]
        #[sqlx(type_name = $sql_type, rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        #[allow(
            dead_code,
            reason = "enum wire helpers are used incrementally across route and repository layers"
        )]
        impl $name {
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = BackendError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(BackendError::bad_request($error_code, "Unknown enum value.")),
                }
            }
        }
    };
}

postgres_enum!(
    AccountStatus,
    "account_status",
    "invalid_account_status",
    [
        PendingVerification => "pending_verification",
        Active => "active",
        Disabled => "disabled",
        WardenBlocked => "warden_blocked",
        Deleted => "deleted",
    ]
);

postgres_enum!(
    CredentialKind,
    "credential_kind",
    "invalid_credential_kind",
    [PasswordArgon2id => "password_argon2id"]
);

postgres_enum!(
    VerificationPurpose,
    "verification_purpose",
    "invalid_verification_purpose",
    [
        EmailLogin => "email_login",
        EmailChange => "email_change",
        AccountRecovery => "account_recovery",
    ]
);

postgres_enum!(
    AuthAudience,
    "auth_audience",
    "invalid_audience",
    [
        FunBackend => "fun_backend",
        FunEditor => "fun_editor",
        GameLauncher => "game_launcher",
        GameServer => "game_server",
        Cdn => "cdn",
    ]
);

postgres_enum!(
    AuthCapability,
    "auth_capability",
    "invalid_capability",
    [
        ReadEntities => "read_entities",
        ReadComponents => "read_components",
        ReadResources => "read_resources",
        ReadDiagnostics => "read_diagnostics",
        ControlRuntime => "control_runtime",
        MutateEntities => "mutate_entities",
        ApplyScenePatch => "apply_scene_patch",
        ExecuteServerCode => "execute_server_code",
        ExecuteClientCode => "execute_client_code",
        PersistIteration => "persist_iteration",
        WardenRead => "warden_read",
        WardenInvestigate => "warden_investigate",
        WardenBlock => "warden_block",
        WardenArtifactUpload => "warden_artifact_upload",
        AdminUsersRead => "admin_users_read",
        AdminUsersWrite => "admin_users_write",
        ObserverArtifactsRead => "observer_artifacts_read",
        ObserverArtifactsWrite => "observer_artifacts_write",
        ObserverArtifactsRawRead => "observer_artifacts_raw_read",
        ObserverReportsRead => "observer_reports_read",
        ObserverReportsGenerate => "observer_reports_generate",
        ObserverBenchmarksRead => "observer_benchmarks_read",
        ObserverDx12Read => "observer_dx12_read",
        ObserverDatasetsRead => "observer_datasets_read",
        ObserverDatasetsWrite => "observer_datasets_write",
        ObserverDiagnosticsLive => "observer_diagnostics_live",
    ]
);

impl AuthCapability {
    pub const EDITOR_DEFAULT_CAPABILITIES: [Self; 7] = [
        Self::ReadEntities,
        Self::ReadComponents,
        Self::ReadResources,
        Self::ReadDiagnostics,
        Self::ControlRuntime,
        Self::MutateEntities,
        Self::ApplyScenePatch,
    ];

    pub const EDITOR_ELEVATED_CAPABILITIES: [Self; 3] = [
        Self::ExecuteServerCode,
        Self::ExecuteClientCode,
        Self::PersistIteration,
    ];

    pub const USER_CAPABILITIES: [Self; 7] = Self::EDITOR_DEFAULT_CAPABILITIES;

    pub const MODERATOR_CAPABILITIES: [Self; 9] = [
        Self::ReadEntities,
        Self::ReadComponents,
        Self::ReadResources,
        Self::ReadDiagnostics,
        Self::ControlRuntime,
        Self::MutateEntities,
        Self::ApplyScenePatch,
        Self::WardenRead,
        Self::WardenInvestigate,
    ];

    pub const ADMIN_CAPABILITIES: [Self; 23] = [
        Self::ReadEntities,
        Self::ReadComponents,
        Self::ReadResources,
        Self::ReadDiagnostics,
        Self::ControlRuntime,
        Self::MutateEntities,
        Self::ApplyScenePatch,
        Self::WardenRead,
        Self::WardenInvestigate,
        Self::WardenBlock,
        Self::WardenArtifactUpload,
        Self::AdminUsersRead,
        Self::AdminUsersWrite,
        Self::ObserverArtifactsRead,
        Self::ObserverArtifactsWrite,
        Self::ObserverArtifactsRawRead,
        Self::ObserverReportsRead,
        Self::ObserverReportsGenerate,
        Self::ObserverBenchmarksRead,
        Self::ObserverDx12Read,
        Self::ObserverDatasetsRead,
        Self::ObserverDatasetsWrite,
        Self::ObserverDiagnosticsLive,
    ];

    pub const DEVELOPER_CAPABILITIES: [Self; 26] = [
        Self::ReadEntities,
        Self::ReadComponents,
        Self::ReadResources,
        Self::ReadDiagnostics,
        Self::ControlRuntime,
        Self::MutateEntities,
        Self::ApplyScenePatch,
        Self::ExecuteServerCode,
        Self::ExecuteClientCode,
        Self::PersistIteration,
        Self::WardenRead,
        Self::WardenInvestigate,
        Self::WardenBlock,
        Self::WardenArtifactUpload,
        Self::AdminUsersRead,
        Self::AdminUsersWrite,
        Self::ObserverArtifactsRead,
        Self::ObserverArtifactsWrite,
        Self::ObserverArtifactsRawRead,
        Self::ObserverReportsRead,
        Self::ObserverReportsGenerate,
        Self::ObserverBenchmarksRead,
        Self::ObserverDx12Read,
        Self::ObserverDatasetsRead,
        Self::ObserverDatasetsWrite,
        Self::ObserverDiagnosticsLive,
    ];

    #[must_use]
    pub const fn is_elevated(self) -> bool {
        matches!(
            self,
            Self::ExecuteServerCode
                | Self::ExecuteClientCode
                | Self::PersistIteration
                | Self::WardenInvestigate
                | Self::WardenBlock
                | Self::WardenArtifactUpload
                | Self::AdminUsersRead
                | Self::AdminUsersWrite
                | Self::ObserverArtifactsRead
                | Self::ObserverArtifactsWrite
                | Self::ObserverArtifactsRawRead
                | Self::ObserverReportsRead
                | Self::ObserverReportsGenerate
                | Self::ObserverBenchmarksRead
                | Self::ObserverDx12Read
                | Self::ObserverDatasetsRead
                | Self::ObserverDatasetsWrite
                | Self::ObserverDiagnosticsLive
        )
    }

    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::ReadEntities => "Read entities",
            Self::ReadComponents => "Read components",
            Self::ReadResources => "Read resources",
            Self::ReadDiagnostics => "Read diagnostics",
            Self::ControlRuntime => "Control runtime",
            Self::MutateEntities => "Mutate entities",
            Self::ApplyScenePatch => "Apply scene patches",
            Self::ExecuteServerCode => "Execute server code",
            Self::ExecuteClientCode => "Execute client code",
            Self::PersistIteration => "Persist iterations",
            Self::WardenRead => "Read Warden users",
            Self::WardenInvestigate => "Investigate Warden cases",
            Self::WardenBlock => "Block Warden devices",
            Self::WardenArtifactUpload => "Upload Warden artifacts",
            Self::AdminUsersRead => "Read admin users",
            Self::AdminUsersWrite => "Edit admin users",
            Self::ObserverArtifactsRead => "Read observer artifacts",
            Self::ObserverArtifactsWrite => "Register observer artifacts",
            Self::ObserverArtifactsRawRead => "Read raw observer artifacts",
            Self::ObserverReportsRead => "Read observer reports",
            Self::ObserverReportsGenerate => "Generate observer reports",
            Self::ObserverBenchmarksRead => "Read observer benchmarks",
            Self::ObserverDx12Read => "Read observer DX12 data",
            Self::ObserverDatasetsRead => "Read observer datasets",
            Self::ObserverDatasetsWrite => "Write observer datasets",
            Self::ObserverDiagnosticsLive => "Read live observer diagnostics",
        }
    }
}

postgres_enum!(
    AccountEventKind,
    "account_event_kind",
    "invalid_account_event_kind",
    [
        AccountRegistered => "account_registered",
        AccountVerified => "account_verified",
        ProfileUpdated => "profile_updated",
        PasswordChanged => "password_changed",
        LoginSucceeded => "login_succeeded",
        LoginFailed => "login_failed",
        TicketIssued => "ticket_issued",
        TicketRevoked => "ticket_revoked",
        SessionRevoked => "session_revoked",
        WardenDeviceLinked => "warden_device_linked",
        WardenDeviceBlocked => "warden_device_blocked",
        AccountDeleted => "account_deleted",
    ]
);

#[derive(Debug, Clone, Serialize)]
pub struct AccountProfileSummary {
    pub subject: String,
    pub display_name: String,
    pub handle: String,
    pub avatar_url: String,
    pub authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_redacted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActorRoleSummary {
    pub role: String,
    pub label: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityDisplaySummary {
    pub capability: AuthCapability,
    pub label: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityDiscoveryResponse {
    pub actor_id: String,
    pub roles: Vec<ActorRoleSummary>,
    pub effective_capabilities_by_audience:
        std::collections::BTreeMap<&'static str, Vec<CapabilityDisplaySummary>>,
}

#[derive(Clone)]
pub struct BackendAuthTicket {
    pub ticket_token: String,
    pub audience: String,
    pub backend_base_url: String,
    pub subject: String,
    pub profile: AccountProfileSummary,
    pub capabilities: Vec<AuthCapability>,
    pub expires_unix_ms: i128,
}

impl fmt::Debug for BackendAuthTicket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BackendAuthTicket")
            .field("ticket_token", &"<redacted>")
            .field("deprecated_ticket_id", &"<redacted>")
            .field("audience", &self.audience)
            .field("backend_base_url", &self.backend_base_url)
            .field("subject", &self.subject)
            .field("profile", &self.profile)
            .field("capabilities", &self.capabilities)
            .field("expires_unix_ms", &self.expires_unix_ms)
            .finish()
    }
}

impl Serialize for BackendAuthTicket {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut state = serializer.serialize_struct("BackendAuthTicket", 8)?;
        state.serialize_field("ticket_token", &self.ticket_token)?;
        state.serialize_field("ticket_id", &self.ticket_token)?;
        state.serialize_field("audience", &self.audience)?;
        state.serialize_field("backend_base_url", &self.backend_base_url)?;
        state.serialize_field("subject", &self.subject)?;
        state.serialize_field("profile", &self.profile)?;
        state.serialize_field("capabilities", &self.capabilities)?;
        state.serialize_field("expires_unix_ms", &self.expires_unix_ms)?;
        state.end()
    }
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub profile: AccountProfileSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<BackendAuthTicket>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<i128>,
    pub verification_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dev_only_verification_token: Option<String>,
}

impl fmt::Debug for AuthResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthResponse")
            .field("profile", &self.profile)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("ticket", &self.ticket)
            .field("expires_unix_ms", &self.expires_unix_ms)
            .field("verification_required", &self.verification_required)
            .field(
                "dev_only_verification_token",
                &self
                    .dev_only_verification_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct VerificationResponse {
    pub verified: bool,
    pub profile: AccountProfileSummary,
}

#[derive(Debug, Serialize)]
pub struct TicketVerificationResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub capabilities: Vec<AuthCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_unix_ms: Option<i128>,
}

#[cfg(test)]
mod tests {
    use super::{AccountProfileSummary, AuthCapability, AuthResponse, BackendAuthTicket};

    #[test]
    fn auth_ticket_serializes_ticket_token_and_deprecated_alias() {
        let ticket = sample_ticket("fun_tkt_test_secret");
        let value = serde_json::to_value(&ticket).unwrap();

        assert_eq!(value["ticket_token"], "fun_tkt_test_secret");
        assert_eq!(value["ticket_id"], "fun_tkt_test_secret");
        assert_eq!(value["audience"], "fun_backend");
    }

    #[test]
    fn auth_ticket_debug_redacts_bearer_token() {
        let ticket = sample_ticket("fun_tkt_debug_secret");
        let debug = format!("{ticket:?}");

        assert!(debug.contains("ticket_token"));
        assert!(debug.contains("deprecated_ticket_id"));
        assert!(!debug.contains("fun_tkt_debug_secret"));
    }

    #[test]
    fn auth_response_debug_redacts_session_and_dev_tokens() {
        let response = AuthResponse {
            profile: sample_profile(),
            session_token: Some("session-secret".to_owned()),
            ticket: Some(sample_ticket("fun_tkt_response_secret")),
            expires_unix_ms: Some(1_700_000_000_000),
            verification_required: false,
            dev_only_verification_token: Some("verification-secret".to_owned()),
        };

        let debug = format!("{response:?}");

        assert!(!debug.contains("session-secret"));
        assert!(!debug.contains("fun_tkt_response_secret"));
        assert!(!debug.contains("verification-secret"));
    }

    fn sample_ticket(ticket_token: &str) -> BackendAuthTicket {
        BackendAuthTicket {
            ticket_token: ticket_token.to_owned(),
            audience: "fun_backend".to_owned(),
            backend_base_url: "http://127.0.0.1:8787".to_owned(),
            subject: "00000000-0000-0000-0000-000000000001".to_owned(),
            profile: sample_profile(),
            capabilities: vec![AuthCapability::ReadEntities],
            expires_unix_ms: 1_700_000_000_000,
        }
    }

    fn sample_profile() -> AccountProfileSummary {
        AccountProfileSummary {
            subject: "00000000-0000-0000-0000-000000000001".to_owned(),
            display_name: "Test Operator".to_owned(),
            handle: "test_operator".to_owned(),
            avatar_url: "data:image/svg+xml;utf8,<svg/>".to_owned(),
            authorized: true,
            email_redacted: None,
            email_verified: Some(true),
        }
    }
}
