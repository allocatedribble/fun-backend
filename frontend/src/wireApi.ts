// Bootstrap wire routes are static; Warden route variants load on demand per account token.

export type WireRoute =
  | 'health'
  | 'healthLive'
  | 'healthReady'
  | 'metrics'
  | 'accountRegister'
  | 'accountVerifyEmail'
  | 'accountLogin'
  | 'authTicketIssue'
  | 'authTicketVerify'
  | 'authTicketRevoke'
  | 'authLogout'
  | 'profileMe'
  | 'profileCapabilities'
  | 'wardenWireRoutes'
  | 'adminUserRoleGrant'
  | 'adminUserRoleRevoke';

export type WardenWireRoute =
  | 'wardenChallenge'
  | 'wardenAttest'
  | 'wardenVariantCatalog'
  | 'wardenVariantTicket'
  | 'wardenVmProgramUnlock'
  | 'wardenVmProgramBundle'
  | 'wardenEquivalenceReport'
  | 'wardenRuntimeEvidence'
  | 'adminWardenUsersList'
  | 'adminWardenUserDetail'
  | 'adminWardenUserBlock'
  | 'adminWardenAccountBlock'
  | 'adminWardenDeviceDetail'
  | 'adminWardenDeviceBlock'
  | 'adminWardenDeviceUnblock'
  | 'adminWardenDeviceUnblockRequest'
  | 'adminWardenFlagResolve'
  | 'adminWardenArtifactsCollection'
  | 'adminWardenArtifactDetail';

type WardenBackendApiEndpoint =
  | 'challenge'
  | 'attestation'
  | 'variant_catalog'
  | 'variant_ticket'
  | 'vm_program_unlock'
  | 'vm_program_bundle'
  | 'equivalence_report'
  | 'runtime_evidence'
  | 'admin_warden_users_list'
  | 'admin_warden_user_detail'
  | 'admin_warden_user_block'
  | 'admin_warden_account_block'
  | 'admin_warden_device_detail'
  | 'admin_warden_device_block'
  | 'admin_warden_device_unblock'
  | 'admin_warden_device_unblock_request'
  | 'admin_warden_flag_resolve'
  | 'admin_warden_artifacts_collection'
  | 'admin_warden_artifact_detail';

type WardenBodyCodec = 'json' | 'msgpack' | 'protobuf';

export type WardenDateBucket = {
  utc_day: number;
  bucket_kind: string;
};

export type WardenAccountEndpointPlan = {
  logical_endpoint: WardenBackendApiEndpoint;
  route_shape_id: number;
  query_shape_id: number;
  cookie_shape_id: number;
  header_shape_id: number;
  body_shape_id: number;
  codec: WardenBodyCodec;
  per_request_path_rotation: boolean;
};

export type WardenAccountRouteManifest = {
  schema_version: number;
  release_epoch: number;
  seed_id: number;
  seed_version: number;
  date_bucket: WardenDateBucket;
  account_policy_scope_digest: number[];
  hardware_subject_digest: number[];
  token_generation_epoch: number;
  package_digest: number[];
  runtime_binary_digest: number[];
  not_before_epoch_ms: number;
  expires_at_epoch_ms: number;
  min_client_build_id: string;
  account_route_family_digest: number[];
  endpoint_plans: WardenAccountEndpointPlan[];
  signature: {
    schema_version: number;
    key_id: string;
    algorithm: string;
    signature_digest: number[];
  };
};

export type WardenWireRequest = {
  path: string;
  headers: Record<string, string>;
};

const wireRoutes: Record<WireRoute, string> = {
  health: '/a7/r4',
  healthLive: '/a7/r4/l8',
  healthReady: '/a7/r4/t3',
  metrics: '/a7/m6',
  accountRegister: '/c3/n9',
  accountVerifyEmail: '/c3/v4/k8',
  accountLogin: '/c3/l2',
  authTicketIssue: '/h6/q7',
  authTicketVerify: '/h6/t5',
  authTicketRevoke: '/h6/x4',
  authLogout: '/h6/d1',
  profileMe: '/p8/s2',
  profileCapabilities: '/p8/c5',
  wardenWireRoutes: '/p8/w9',
  adminUserRoleGrant: '/u4/<subject_id>/r7',
  adminUserRoleRevoke: '/u4/<subject_id>/r7/<role_name>'
};

const endpointByRoute: Record<WardenWireRoute, WardenBackendApiEndpoint> = {
  wardenChallenge: 'challenge',
  wardenAttest: 'attestation',
  wardenVariantCatalog: 'variant_catalog',
  wardenVariantTicket: 'variant_ticket',
  wardenVmProgramUnlock: 'vm_program_unlock',
  wardenVmProgramBundle: 'vm_program_bundle',
  wardenEquivalenceReport: 'equivalence_report',
  wardenRuntimeEvidence: 'runtime_evidence',
  adminWardenUsersList: 'admin_warden_users_list',
  adminWardenUserDetail: 'admin_warden_user_detail',
  adminWardenUserBlock: 'admin_warden_user_block',
  adminWardenAccountBlock: 'admin_warden_account_block',
  adminWardenDeviceDetail: 'admin_warden_device_detail',
  adminWardenDeviceBlock: 'admin_warden_device_block',
  adminWardenDeviceUnblock: 'admin_warden_device_unblock',
  adminWardenDeviceUnblockRequest: 'admin_warden_device_unblock_request',
  adminWardenFlagResolve: 'admin_warden_flag_resolve',
  adminWardenArtifactsCollection: 'admin_warden_artifacts_collection',
  adminWardenArtifactDetail: 'admin_warden_artifact_detail'
};

const routeParams: Record<WardenWireRoute, readonly string[]> = {
  wardenChallenge: [],
  wardenAttest: [],
  wardenVariantCatalog: [],
  wardenVariantTicket: [],
  wardenVmProgramUnlock: [],
  wardenVmProgramBundle: ['package', 'strategy'],
  wardenEquivalenceReport: [],
  wardenRuntimeEvidence: [],
  adminWardenUsersList: [],
  adminWardenUserDetail: ['subject_id'],
  adminWardenUserBlock: ['subject_id'],
  adminWardenAccountBlock: ['subject_id'],
  adminWardenDeviceDetail: ['device_subject_id'],
  adminWardenDeviceBlock: ['device_subject_id'],
  adminWardenDeviceUnblock: ['device_subject_id'],
  adminWardenDeviceUnblockRequest: ['device_subject_id'],
  adminWardenFlagResolve: ['flag_id'],
  adminWardenArtifactsCollection: [],
  adminWardenArtifactDetail: ['artifact_id']
};

const endpointDiscriminants: Record<WardenBackendApiEndpoint, number> = {
  challenge: 12,
  attestation: 2,
  variant_catalog: 6,
  variant_ticket: 7,
  vm_program_unlock: 9,
  vm_program_bundle: 8,
  equivalence_report: 10,
  runtime_evidence: 11,
  admin_warden_users_list: 100,
  admin_warden_user_detail: 101,
  admin_warden_user_block: 102,
  admin_warden_account_block: 103,
  admin_warden_device_detail: 104,
  admin_warden_device_block: 105,
  admin_warden_device_unblock: 106,
  admin_warden_device_unblock_request: 107,
  admin_warden_flag_resolve: 108,
  admin_warden_artifacts_collection: 109,
  admin_warden_artifact_detail: 110
};

const codecDiscriminants: Record<WardenBodyCodec, number> = {
  json: 1,
  msgpack: 2,
  protobuf: 3
};

let wardenRouteManifest: WardenAccountRouteManifest | null = null;

export function installWardenRouteManifest(manifest: WardenAccountRouteManifest): void {
  wardenRouteManifest = manifest;
}

export function clearWardenWireRoutes(): void {
  wardenRouteManifest = null;
}

export function hasWardenWireRoutes(): boolean {
  return wardenRouteManifest !== null;
}

export function wirePath(route: WireRoute, params: Record<string, string> = {}): string {
  return fillWirePath(wireRoutes[route], params);
}

export async function wardenWirePath(
  route: WardenWireRoute,
  params: Record<string, string> = {}
): Promise<string> {
  return (await wardenWireRequest(route, params)).path;
}

export async function wardenWireRequest(
  route: WardenWireRoute,
  params: Record<string, string> = {}
): Promise<WardenWireRequest> {
  const manifest = requireWardenRouteManifest();
  const endpoint = endpointByRoute[route];
  const plan = manifest.endpoint_plans.find((candidate) => candidate.logical_endpoint === endpoint);
  if (!plan) {
    throw new Error(`Warden wire route ${route} has no active endpoint plan.`);
  }

  const requestNonce = plan.per_request_path_rotation ? randomRouteNonce() : '';
  const template = await deriveRouteTemplate(manifest.account_route_family_digest, plan, requestNonce, routeParams[route]);
  const headers: Record<string, string> = {};
  if (plan.per_request_path_rotation) {
    headers[await deriveNonceHeaderName(manifest.account_route_family_digest, plan)] = requestNonce;
  }
  return {
    path: fillWirePath(`/${template}`, params),
    headers
  };
}

function requireWardenRouteManifest(): WardenAccountRouteManifest {
  if (!wardenRouteManifest) {
    throw new Error('Warden wire API routes have not been loaded.');
  }
  return wardenRouteManifest;
}

async function deriveRouteTemplate(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  requestNonce: string,
  params: readonly string[]
): Promise<string> {
  const seed = await derivePathSeed(familyDigest, plan, requestNonce);
  const segments = routeShapeSegments(seed, plan.route_shape_id);
  params.forEach((param, index) => {
    const insertAt = 1 + (seed[(24 + index) % seed.length] % segments.length);
    segments.splice(insertAt, 0, `<${param}>`);
  });
  return segments.join('/');
}

async function derivePathSeed(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  requestNonce: string
): Promise<Uint8Array> {
  let canonical = '';
  canonical += textPart('fun.warden.http.path.v1');
  canonical += hexBytesPart(familyDigest);
  canonical += textPart(plan.logical_endpoint);
  canonical += textPart(String(endpointDiscriminants[plan.logical_endpoint]));
  canonical += textPart(String(plan.route_shape_id));
  canonical += textPart(requestNonce);
  canonical += textPart(plan.codec);
  canonical += textPart(String(codecDiscriminants[plan.codec]));
  canonical += textPart(String(plan.body_shape_id));
  return sha256Ascii(canonical);
}

async function deriveNonceHeaderName(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan
): Promise<string> {
  let canonical = '';
  canonical += textPart('fun.warden.http.route_nonce_header.v1');
  canonical += hexBytesPart(familyDigest);
  canonical += textPart(plan.logical_endpoint);
  canonical += textPart(String(endpointDiscriminants[plan.logical_endpoint]));
  canonical += textPart(String(plan.header_shape_id));
  canonical += textPart(String(plan.route_shape_id));
  const seed = await sha256Ascii(canonical);
  return `x-fw-${pathToken(seed, 3)}`;
}

function routeShapeSegments(seed: Uint8Array, routeShapeId: number): string[] {
  const token0 = pathToken(seed, 0);
  const token1 = pathToken(seed, 7);
  const token2 = pathToken(seed, 14);
  switch (routeShapeId % 4) {
    case 0:
      return ['wx', token0, token1, token2];
    case 1:
      return ['r', token0, 'q', token1, token2];
    case 2:
      return [token0, pathToken(seed, 21), token1, 'v', token2];
    default:
      return ['_u', token0, '_', token1, token2];
  }
}

function pathToken(seed: Uint8Array, offset: number): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let token = '';
  for (let index = 0; index < 9; index += 1) {
    token += alphabet[seed[(offset + index) % seed.length] & 31];
  }
  return token;
}

async function sha256Ascii(value: string): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return new Uint8Array(digest);
}

function textPart(value: string): string {
  return `${value.length}:${value};`;
}

function hexBytesPart(bytes: number[]): string {
  let hex = '';
  bytes.forEach((value) => {
    hex += (value & 0xff).toString(16).padStart(2, '0');
  });
  return `64:${hex};`;
}

function randomRouteNonce(): string {
  const bytes = new Uint8Array(18);
  globalThis.crypto.getRandomValues(bytes);
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fillWirePath(template: string, params: Record<string, string>): string {
  return template.replace(/<([a-z_]+)>/g, (_match, key: string) => {
    const value = params[key];
    if (!value) {
      throw new Error(`Missing wire API path parameter: ${key}`);
    }
    return encodeURIComponent(value);
  });
}
