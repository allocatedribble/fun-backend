export type AuthCapability =
  | 'read_entities'
  | 'read_components'
  | 'read_resources'
  | 'read_diagnostics'
  | 'control_runtime'
  | 'mutate_entities'
  | 'apply_scene_patch'
  | 'execute_server_code'
  | 'execute_client_code'
  | 'persist_iteration'
  | 'warden_read'
  | 'warden_investigate'
  | 'warden_block'
  | 'warden_artifact_upload'
  | 'admin_users_read'
  | 'admin_users_write';

export type AccountProfileSummary = {
  subject: string;
  display_name: string;
  handle: string;
  avatar_url: string;
  authorized: boolean;
  email_redacted?: string;
  email_verified?: boolean;
};

export type BackendAuthTicket = {
  ticket_token: string;
  ticket_id?: string;
  audience: string;
  backend_base_url: string;
  subject: string;
  profile: AccountProfileSummary;
  capabilities: AuthCapability[];
  expires_unix_ms: number;
};

export type AuthResponse = {
  profile: AccountProfileSummary;
  session_token?: string;
  ticket?: BackendAuthTicket;
  expires_unix_ms?: number;
  verification_required: boolean;
  dev_only_verification_token?: string;
};

export type RegistrationResponse = {
  status: 'registration_pending';
  message: string;
  verification_required: boolean;
  dev_only_verification_token?: string;
};

export type VerificationResponse = {
  verified: boolean;
  profile: AccountProfileSummary;
};

export const editorCapabilities: AuthCapability[] = [
  'read_entities',
  'read_components',
  'read_resources',
  'read_diagnostics',
  'control_runtime',
  'mutate_entities',
  'apply_scene_patch'
];

export const wardenBackendCapabilities: AuthCapability[] = [
  'warden_read',
  'warden_investigate',
  'warden_artifact_upload',
  'warden_block',
  'admin_users_read',
  'admin_users_write'
];

export const wardenDeveloperCapabilities: AuthCapability[] = [
  'warden_read',
  'warden_investigate',
  'warden_artifact_upload'
];

export const wardenInvestigateCapabilities: AuthCapability[] = ['warden_read', 'warden_investigate'];

export const wardenBlockCapabilities: AuthCapability[] = ['warden_read', 'warden_block'];

export const wardenArtifactCapabilities: AuthCapability[] = ['warden_read', 'warden_artifact_upload'];

export function hasCapability(ticket: BackendAuthTicket | null, capability: AuthCapability): boolean {
  return ticket?.capabilities.includes(capability) ?? false;
}

export function hasAnyCapability(
  ticket: BackendAuthTicket | null,
  capabilities: AuthCapability[]
): boolean {
  return capabilities.some((capability) => hasCapability(ticket, capability));
}

export function hasWardenAdminAccess(ticket: BackendAuthTicket | null): boolean {
  return (
    hasCapability(ticket, 'warden_read') &&
    hasAnyCapability(ticket, ['warden_investigate', 'warden_artifact_upload', 'warden_block'])
  );
}

export function bearerHeaders(ticket: BackendAuthTicket): Record<string, string> {
  return {
    authorization: `Bearer ${ticket.ticket_token}`
  };
}
