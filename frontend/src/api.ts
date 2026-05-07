import {
  bearerHeaders,
  type AuthCapability,
  type BackendAuthTicket,
  type CapabilityDiscoveryResponse
} from './auth';
import {
  installWardenRouteManifest,
  clearWardenWireRoutes,
  wardenClientBuildHeader,
  wardenClientBuildId,
  wardenWireRequest,
  wirePath,
  type WardenSignedRouteManifest
} from './wireApi';

export type ApiFailure = {
  error?: string;
  message?: string;
  retry_after_seconds?: number;
};

export type WardenClientUpdateRequiredResponse = {
  schema_version?: number;
  current_release_epoch?: number;
  minimum_client_build_id?: string;
  reason?: string;
  route_epoch_expired?: boolean;
};

export class BackendApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;

  constructor(input: {
    status: number;
    code: string;
    message: string;
    retryAfterSeconds?: number;
  }) {
    super(input.message);
    this.name = 'BackendApiError';
    this.status = input.status;
    this.code = input.code;
    this.retryAfterSeconds = input.retryAfterSeconds;
  }
}

export function isUpdateRequiredError(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: unknown }).code === 'update_required'
  );
}

export type WardenWireRouteMapResponse = WardenSignedRouteManifest;

const wardenResponseSchema = 'json_sha256_body_v1';
const wardenResponseSignatureAlgorithm = 'ed25519_sha256_body_v1';
const wardenResponseWebCryptoAlgorithm = 'Ed25519';
const expectedWardenResponsePublicKeyHex = normalizeOptionalHex(
  import.meta.env.VITE_FUN_WARDEN_RESPONSE_PUBLIC_KEY_HEX,
  32,
  'Warden response signing key configuration is not valid for this client build.'
);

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
  init: RequestInit & {
    bearerToken?: string;
    ticket?: BackendAuthTicket;
    wardenResponse?: boolean;
  } = {}
): Promise<T> {
  const { bearerToken, ticket, wardenResponse = false, ...requestInit } = init;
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
  const responseText = await response.text();
  const payload = parseApiPayload<T>(responseText, response.ok);
  if (!response.ok) {
    const updateRequired = isWardenClientUpdateRequiredPayload(payload);
    const error = new BackendApiError({
      status: response.status,
      code: updateRequired ? 'update_required' : payload.error ?? 'backend_request_failed',
      message:
        payload.message ??
        payload.error ??
        (updateRequired
          ? 'Client update is required before protected Warden access.'
          : 'Backend request failed.'),
      retryAfterSeconds: payload.retry_after_seconds
    });
    if (error.code === 'update_required') {
      clearWardenWireRoutes();
    }
    throw error;
  }
  if (wardenResponse) {
    await verifyWardenResponseDigest(response, responseText);
  }
  return payload;
}

function isWardenClientUpdateRequiredPayload(
  payload: ApiFailure & Partial<WardenClientUpdateRequiredResponse>
): boolean {
  return (
    typeof payload.current_release_epoch === 'number' &&
    typeof payload.minimum_client_build_id === 'string' &&
    typeof payload.reason === 'string' &&
    typeof payload.route_epoch_expired === 'boolean'
  );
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
    bearerToken: sessionToken,
    headers: {
      [wardenClientBuildHeader]: wardenClientBuildId
    },
    wardenResponse: true
  });
  await installWardenRouteManifest(response);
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
  return apiJson<WardenUsersResponse>(path, {
    ticket,
    headers: request.headers,
    wardenResponse: true
  });
}

export async function getWardenUser(
  ticket: BackendAuthTicket,
  subjectId: string
): Promise<WardenUserDetail> {
  const request = await wardenWireRequest('adminWardenUserDetail', { subject_id: subjectId });
  return apiJson<WardenUserDetail>(request.path, {
    ticket,
    headers: request.headers,
    wardenResponse: true
  });
}

export async function getWardenDevice(
  ticket: BackendAuthTicket,
  deviceSubjectId: string
): Promise<WardenDeviceDetail> {
  const request = await wardenWireRequest('adminWardenDeviceDetail', {
    device_subject_id: deviceSubjectId
  });
  return apiJson<WardenDeviceDetail>(request.path, {
    ticket,
    headers: request.headers,
    wardenResponse: true
  });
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
    body: request.body,
    wardenResponse: true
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
    body: request.body,
    wardenResponse: true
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
    body: request.body,
    wardenResponse: true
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
      body: request.body,
      wardenResponse: true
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
    body: request.body,
    wardenResponse: true
  });
}

export async function listWardenArtifacts(
  ticket: BackendAuthTicket
): Promise<WardenArtifactListResponse> {
  const request = await wardenWireRequest('adminWardenArtifactsCollection');
  return apiJson<WardenArtifactListResponse>(request.path, {
    ticket,
    headers: request.headers,
    wardenResponse: true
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
    body: request.body,
    wardenResponse: true
  });
}

function parseApiPayload<T>(responseText: string, responseOk: boolean): T & ApiFailure {
  if (!responseText) {
    return {} as T & ApiFailure;
  }
  try {
    return JSON.parse(responseText) as T & ApiFailure;
  } catch {
    if (responseOk) {
      throw new BackendApiError({
        status: 200,
        code: 'invalid_json_response',
        message: 'Backend response could not be parsed.'
      });
    }
    return {} as T & ApiFailure;
  }
}

async function verifyWardenResponseDigest(response: Response, responseText: string): Promise<void> {
  const schema = response.headers.get('x-fun-warden-response-schema');
  const digest = response.headers.get('x-fun-warden-response-digest');
  if (schema !== wardenResponseSchema || !digest) {
    throw new BackendApiError({
      status: response.status,
      code: 'invalid_warden_response_schema',
      message: 'Warden response schema could not be verified.'
    });
  }
  const actualDigest = await sha256Bytes(new TextEncoder().encode(responseText));
  const actual = hexBytes(actualDigest);
  if (digest !== actual) {
    throw new BackendApiError({
      status: response.status,
      code: 'invalid_warden_response_digest',
      message: 'Warden response digest could not be verified.'
    });
  }
  await verifyWardenResponseSignature(response, actualDigest);
}

async function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', detachedArrayBuffer(bytes));
  return new Uint8Array(digest);
}

async function verifyWardenResponseSignature(
  response: Response,
  digestBytes: Uint8Array
): Promise<void> {
  const algorithm = response.headers.get('x-fun-warden-response-signature-algorithm');
  const publicKeyHex = response.headers.get('x-fun-warden-response-public-key-ed25519');
  const signatureHex = response.headers.get('x-fun-warden-response-signature-ed25519');
  if (algorithm !== wardenResponseSignatureAlgorithm || !publicKeyHex || !signatureHex) {
    throw new BackendApiError({
      status: response.status,
      code: 'invalid_warden_response_signature',
      message: 'Warden response signature could not be verified.'
    });
  }
  const normalizedPublicKeyHex = normalizeRequiredHex(publicKeyHex, 32);
  if (expectedWardenResponsePublicKeyHex) {
    if (normalizedPublicKeyHex !== expectedWardenResponsePublicKeyHex) {
      throw new BackendApiError({
        status: response.status,
        code: 'invalid_warden_response_signature_key',
        message: 'Warden response signing key is not trusted by this client build.'
      });
    }
  } else if (import.meta.env.PROD) {
    throw new BackendApiError({
      status: response.status,
      code: 'invalid_warden_response_signature_key',
      message: 'Warden response signing key is not pinned by this client build.'
    });
  }
  const signatureBytes = hexToBytes(normalizeRequiredHex(signatureHex, 64));
  const publicKey = await globalThis.crypto.subtle.importKey(
    'raw',
    detachedArrayBuffer(hexToBytes(normalizedPublicKeyHex)),
    wardenResponseWebCryptoAlgorithm,
    false,
    ['verify']
  );
  const verified = await globalThis.crypto.subtle.verify(
    wardenResponseWebCryptoAlgorithm,
    publicKey,
    detachedArrayBuffer(signatureBytes),
    detachedArrayBuffer(digestBytes)
  );
  if (!verified) {
    throw new BackendApiError({
      status: response.status,
      code: 'invalid_warden_response_signature',
      message: 'Warden response signature could not be verified.'
    });
  }
}

function hexBytes(bytes: Uint8Array): string {
  let hex = '';
  bytes.forEach((value) => {
    hex += (value & 0xff).toString(16).padStart(2, '0');
  });
  return hex;
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function detachedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function normalizeRequiredHex(value: string, byteLength: number): string {
  const normalized = value.trim().toLowerCase();
  if (!new RegExp(`^[0-9a-f]{${byteLength * 2}}$`).test(normalized)) {
    throw new BackendApiError({
      status: 200,
      code: 'invalid_warden_response_signature',
      message: 'Warden response signature could not be verified.'
    });
  }
  return normalized;
}

function normalizeOptionalHex(
  value: string | undefined,
  byteLength: number,
  message: string
): string | null {
  if (!value) {
    return null;
  }
  try {
    return normalizeRequiredHex(value, byteLength);
  } catch {
    throw new BackendApiError({
      status: 200,
      code: 'invalid_warden_response_signature_key',
      message
    });
  }
}

function appendQueryString(path: string, queryString: string): string {
  if (!queryString) {
    return path;
  }
  return path.includes('?') ? `${path}&${queryString}` : `${path}?${queryString}`;
}
