use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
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

    pub const MODERATOR_CAPABILITIES: [Self; 1] = [Self::ReadDiagnostics];

    pub const WARDEN_DEVELOPER_CAPABILITIES: [Self; 3] = [
        Self::WardenRead,
        Self::WardenInvestigate,
        Self::WardenArtifactUpload,
    ];

    pub const WARDEN_ADMIN_CAPABILITIES: [Self; 6] = [
        Self::WardenRead,
        Self::WardenInvestigate,
        Self::WardenBlock,
        Self::WardenArtifactUpload,
        Self::AdminUsersRead,
        Self::AdminUsersWrite,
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
        )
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
pub struct BackendAuthTicket {
    pub ticket_id: String,
    pub audience: String,
    pub backend_base_url: String,
    pub subject: String,
    pub profile: AccountProfileSummary,
    pub capabilities: Vec<AuthCapability>,
    pub expires_unix_ms: i128,
}

#[derive(Debug, Serialize)]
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
