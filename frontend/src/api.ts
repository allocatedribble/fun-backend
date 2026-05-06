import {
  bearerHeaders,
  type AuthCapability,
  type BackendAuthTicket,
  type CapabilityDiscoveryResponse
} from './auth';
import {
  installWardenRouteManifest,
  wardenWireRequest,
  wirePath,
  type WardenAccountRouteManifest
} from './wireApi';

export type ApiFailure = {
  error?: string;
  message?: string;
};

export type WardenWireRouteMapResponse = WardenAccountRouteManifest;

export type WardenUserListItem = {
  subject_id: string;
  display_name: string;
  handle: string;
  status: string;
  email_redacted?: string | null;
  open_flag_count: number;
  linked_device_count: number;
  last_warden_decision?: string | null;
  last_seen_at?: string | null;
};

export type WardenUsersResponse = {
  users: WardenUserListItem[];
  next_cursor?: string | null;
};

export type WardenFlag = {
  id: string;
  severity: string;
  status: string;
  reason_class: string;
  summary: string;
  created_at: string;
  account_subject_id?: string | null;
};

export type WardenUserDevice = {
  id: string;
  digest_prefix: string;
  status: string;
  confidence_score: number;
  last_seen_at: string;
  last_decision?: string | null;
};

export type WardenUserAttestation = {
  id: string;
  device_subject_id?: string | null;
  decision: string;
  reason_class: string;
  device_confidence_score: number;
  created_at: string;
};

export type WardenAuditItem = {
  id: string;
  action: string;
  request_id?: string | null;
  created_at: string;
  metadata: Record<string, unknown>;
};

export type WardenUserDetail = {
  subject_id: string;
  display_name: string;
  handle: string;
  status: string;
  email_redacted?: string | null;
  flags: WardenFlag[];
  linked_devices: WardenUserDevice[];
  recent_attestations: WardenUserAttestation[];
  audit_trail: WardenAuditItem[];
};

export type DeviceSignalSummary = {
  kind: string;
  stability: string;
  confidence: string;
  digest_prefix: string;
  source_version: string;
  seen_count: number;
  last_seen_at: string;
};

export type DeviceLinkedAccount = {
  subject_id: string;
  display_name: string;
  handle: string;
  account_status: string;
  first_seen_at: string;
  last_seen_at: string;
  seen_count: number;
  last_decision?: string | null;
};

export type DeviceRecentDecision = {
  attestation_id: string;
  account_subject_id?: string | null;
  decision: string;
  reason_class: string;
  created_at: string;
};

export type WardenDeviceDetail = {
  id: string;
  digest_prefix: string;
  status: string;
  confidence_score: number;
  strong_signal_count: number;
  medium_signal_count: number;
  weak_signal_count: number;
  first_seen_at: string;
  last_seen_at: string;
  signals: DeviceSignalSummary[];
  linked_accounts: DeviceLinkedAccount[];
  recent_decisions: DeviceRecentDecision[];
  flags: WardenFlag[];
};

export type WardenBlockPropagationResult = {
  block_id: string;
  linked_account_count: number;
  sessions_revoked: number;
  tickets_revoked: number;
  flags_created: number;
};

export type WardenUnblockPropagationResult = {
  device_subject_id: string;
  blocks_lifted: number;
  account_blocks_lifted: number;
  linked_account_count: number;
  account_statuses_restored: number;
  flags_cleared: number;
};

export type WardenArtifactListItem = {
  id: string;
  status: string;
  original_filename_redacted: string;
  byte_len: number;
  blake3_prefix: string;
  sha256_prefix: string;
  static_metadata: Record<string, unknown>;
  analysis_summary: Record<string, unknown>;
  created_at: string;
};

export type WardenArtifactListResponse = {
  artifacts: WardenArtifactListItem[];
  next_cursor?: string | null;
};

export type WardenArtifactDetail = WardenArtifactListItem;

export type WardenArtifactUploadResponse = {
  artifact_id: string;
  blake3_prefix: string;
  sha256_prefix: string;
  byte_len: number;
  status: string;
};

export async function apiJson<T>(
  path: string,
  init: RequestInit & { bearerToken?: string; ticket?: BackendAuthTicket } = {}
): Promise<T> {
  const { bearerToken, ticket, ...requestInit } = init;
  const headers = new Headers(requestInit.headers);
  if (requestInit.body && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  if (ticket) {
    Object.entries(bearerHeaders(ticket)).forEach(([key, value]) => headers.set(key, value));
  } else if (bearerToken) {
    headers.set('authorization', `Bearer ${bearerToken}`);
  }
  const response = await fetch(path, {
    ...requestInit,
    headers
  });
  const payload = (await response.json().catch(() => ({}))) as T & ApiFailure;
  if (!response.ok) {
    throw new Error(payload.message ?? payload.error ?? 'Backend request failed.');
  }
  return payload;
}

export async function getCapabilityDiscovery(
  sessionToken: string
): Promise<CapabilityDiscoveryResponse> {
  return apiJson<CapabilityDiscoveryResponse>(wirePath('profileCapabilities'), {
    bearerToken: sessionToken
  });
}

export async function loadWardenWireRoutes(
  sessionToken: string
): Promise<WardenWireRouteMapResponse> {
  const response = await apiJson<WardenWireRouteMapResponse>(wirePath('wardenWireRoutes'), {
    bearerToken: sessionToken
  });
  installWardenRouteManifest(response);
  return response;
}

export async function requestBackendTicket(
  sessionToken: string,
  capabilities: AuthCapability[]
): Promise<BackendAuthTicket> {
  return apiJson<BackendAuthTicket>(wirePath('authTicketIssue'), {
    method: 'POST',
    body: JSON.stringify({
      session_token: sessionToken,
      audience: 'fun_backend',
      requested_capabilities: capabilities
    })
  });
}

export async function listWardenUsers(
  ticket: BackendAuthTicket,
  query: Record<string, string>
): Promise<WardenUsersResponse> {
  const params = new URLSearchParams(query);
  const queryString = params.toString();
  const request = await wardenWireRequest('adminWardenUsersList');
  const path = appendQueryString(request.path, queryString);
  return apiJson<WardenUsersResponse>(path, { ticket, headers: request.headers });
}

export async function getWardenUser(
  ticket: BackendAuthTicket,
  subjectId: string
): Promise<WardenUserDetail> {
  const request = await wardenWireRequest('adminWardenUserDetail', { subject_id: subjectId });
  return apiJson<WardenUserDetail>(request.path, { ticket, headers: request.headers });
}

export async function getWardenDevice(
  ticket: BackendAuthTicket,
  deviceSubjectId: string
): Promise<WardenDeviceDetail> {
  const request = await wardenWireRequest('adminWardenDeviceDetail', {
    device_subject_id: deviceSubjectId
  });
  return apiJson<WardenDeviceDetail>(request.path, { ticket, headers: request.headers });
}

export async function blockWardenDevice(
  ticket: BackendAuthTicket,
  deviceSubjectId: string,
  reasonClass: string
): Promise<WardenBlockPropagationResult> {
  const body = {
    reason_class: reasonClass,
    confirmation: 'block_device_subject'
  };
  const request = await wardenWireRequest(
    'adminWardenDeviceBlock',
    {
      device_subject_id: deviceSubjectId
    },
    body
  );
  return apiJson<WardenBlockPropagationResult>(request.path, {
    method: 'POST',
    ticket,
    headers: request.headers,
    body: request.body
  });
}

export async function unblockWardenDevice(
  ticket: BackendAuthTicket,
  deviceSubjectId: string,
  reasonClass: string,
  clearAccountFlags: boolean
): Promise<WardenUnblockPropagationResult> {
  const body = {
    reason_class: reasonClass,
    confirmation: 'unblock_device_subject',
    clear_account_flags: clearAccountFlags
  };
  const request = await wardenWireRequest(
    'adminWardenDeviceUnblock',
    {
      device_subject_id: deviceSubjectId
    },
    body
  );
  return apiJson<WardenUnblockPropagationResult>(request.path, {
    method: 'POST',
    ticket,
    headers: request.headers,
    body: request.body
  });
}

export async function requestWardenDeviceUnblock(
  ticket: BackendAuthTicket,
  deviceSubjectId: string,
  reasonClass: string,
  notes: string
): Promise<{ requested: boolean; device_subject_id: string }> {
  const body = {
    reason_class: reasonClass,
    notes
  };
  const request = await wardenWireRequest(
    'adminWardenDeviceUnblockRequest',
    {
      device_subject_id: deviceSubjectId
    },
    body
  );
  return apiJson<{ requested: boolean; device_subject_id: string }>(request.path, {
    method: 'POST',
    ticket,
    headers: request.headers,
    body: request.body
  });
}

export async function blockWardenAccount(
  ticket: BackendAuthTicket,
  subjectId: string,
  reasonClass: string
): Promise<{ block_id: string; sessions_revoked: number; tickets_revoked: number }> {
  const body = {
    reason_class: reasonClass,
    confirmation: 'block_account'
  };
  const request = await wardenWireRequest(
    'adminWardenAccountBlock',
    { subject_id: subjectId },
    body
  );
  return apiJson<{ block_id: string; sessions_revoked: number; tickets_revoked: number }>(
    request.path,
    {
      method: 'POST',
      ticket,
      headers: request.headers,
      body: request.body
    }
  );
}

export async function resolveWardenFlag(
  ticket: BackendAuthTicket,
  flagId: string,
  status: 'confirmed' | 'cleared' | 'expired',
  summary?: string
): Promise<{ resolved: boolean; flag_id: string; status: string }> {
  const body = { status, summary };
  const request = await wardenWireRequest('adminWardenFlagResolve', { flag_id: flagId }, body);
  return apiJson<{ resolved: boolean; flag_id: string; status: string }>(request.path, {
    method: 'POST',
    ticket,
    headers: request.headers,
    body: request.body
  });
}

export async function listWardenArtifacts(
  ticket: BackendAuthTicket
): Promise<WardenArtifactListResponse> {
  const request = await wardenWireRequest('adminWardenArtifactsCollection');
  return apiJson<WardenArtifactListResponse>(request.path, {
    ticket,
    headers: request.headers
  });
}

export async function uploadWardenArtifact(
  ticket: BackendAuthTicket,
  payload: {
    artifact_type: string;
    bytes_base64: string;
    original_filename_redacted?: string;
    notes?: string;
  }
): Promise<WardenArtifactUploadResponse> {
  const request = await wardenWireRequest('adminWardenArtifactsCollection', {}, payload);
  return apiJson<WardenArtifactUploadResponse>(request.path, {
    method: 'POST',
    ticket,
    headers: request.headers,
    body: request.body
  });
}

function appendQueryString(path: string, queryString: string): string {
  if (!queryString) {
    return path;
  }
  return path.includes('?') ? `${path}&${queryString}` : `${path}?${queryString}`;
}
