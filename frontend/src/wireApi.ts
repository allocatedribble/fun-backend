// Bootstrap wire routes are static; Warden route variants load on demand per account token.

import {
  deriveWardenWireRequest,
  verifySignedRouteManifest
} from './wardenDerive';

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
type WardenBodyWrapperFamily = 'nested_object' | 'split_object' | 'tuple_array';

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

export type WardenContextSplitPlan = {
  fragment_count: number;
  wrapper_family: WardenBodyWrapperFamily;
};

export type WardenPayloadSplitPlan = {
  fragment_count: number;
  wrapper_family: WardenBodyWrapperFamily;
};

export type WardenProofSlotPlan = {
  nonce_slot: number;
  proof_slot: number;
  commitment_slot: number;
};

export type WardenAccountBodyShapePlan = {
  schema_version: number;
  body_shape_id: number;
  codec: WardenBodyCodec;
  field_name_seed_digest: number[];
  field_order_seed_digest: number[];
  context_split_plan: WardenContextSplitPlan;
  payload_split_plan: WardenPayloadSplitPlan;
  proof_slot_plan: WardenProofSlotPlan;
  protobuf_descriptor: {
    schema_version: number;
    descriptor_digest: number[];
    manifest_binding_digest: number[];
    signature: {
      algorithm: string;
      signature_digest: number[];
    };
    expires_with_date_bucket: boolean;
    expires_with_release_epoch: boolean;
  };
};

export type WardenAccountEndpointBodyShapePlan = {
  logical_endpoint: WardenBackendApiEndpoint;
  body_shape_plan: WardenAccountBodyShapePlan;
};

export type WardenAccountRouteManifest = {
  schema_version: number;
  release_epoch: number;
  seed_id: number;
  seed_version: number;
  release_salt_digest: number[];
  codec_set_epoch: number;
  body_shape_set_epoch: number;
  backend_route_policy_epoch: number;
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
  body_shape_plans: WardenAccountEndpointBodyShapePlan[];
};

export type WardenSignedRouteManifest = {
  schema_version: number;
  manifest: WardenAccountRouteManifest;
  signature: {
    schema_version: number;
    algorithm: 'ed25519';
    key_id: number;
    signature_bytes: number[];
  };
};

export type WardenWireRequest = {
  path: string;
  headers: Record<string, string>;
  body?: BodyInit;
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

const bodyWrapperDiscriminants: Record<WardenBodyWrapperFamily, number> = {
  nested_object: 1,
  split_object: 2,
  tuple_array: 3
};

const dateBucketKindDiscriminants: Record<string, number> = {
  daily: 1,
  twelve_hour: 2,
  six_hour: 3,
  per_session: 4
};

const accountBodyShapeSchemaVersion = 1;
const accountVariantSchemaVersion = 1;
const manifestSignatureAlgorithm = 'ed25519';
const defaultWardenClientBuildId = 'developer-current';
const defaultWardenReleaseEpoch = 1;
const manifestClockSkewMs = 30_000;

export const wardenClientBuildHeader = 'x-fun-warden-client-build';
export const wardenClientBuildId =
  import.meta.env.VITE_FUN_WARDEN_CLIENT_BUILD_ID ?? defaultWardenClientBuildId;

const expectedWardenReleaseEpoch = parsePositiveIntegerEnv(
  import.meta.env.VITE_FUN_WARDEN_RELEASE_EPOCH,
  defaultWardenReleaseEpoch
);
const expectedWardenCodecSetEpoch = parsePositiveIntegerEnv(
  import.meta.env.VITE_FUN_WARDEN_CODEC_SET_EPOCH,
  1
);
const expectedWardenBodyShapeSetEpoch = parsePositiveIntegerEnv(
  import.meta.env.VITE_FUN_WARDEN_BODY_SHAPE_SET_EPOCH,
  1
);
const expectedWardenBackendRoutePolicyEpoch = parsePositiveIntegerEnv(
  import.meta.env.VITE_FUN_WARDEN_BACKEND_ROUTE_POLICY_EPOCH,
  1
);
const expectedReleaseSaltDigestHex = normalizeOptionalDigestHex(
  import.meta.env.VITE_FUN_WARDEN_RELEASE_SALT_DIGEST_HEX
);
const expectedPackageDigestHex = normalizeOptionalDigestHex(
  import.meta.env.VITE_FUN_WARDEN_PACKAGE_DIGEST_HEX
);
const expectedRuntimeDigestHex = normalizeOptionalDigestHex(
  import.meta.env.VITE_FUN_WARDEN_RUNTIME_DIGEST_HEX
);
const expectedRouteManifestPublicKeyHex = normalizeOptionalDigestHex(
  import.meta.env.VITE_FUN_WARDEN_ROUTE_MANIFEST_PUBLIC_KEY_HEX
);

type WardenRouteManifestErrorCode =
  | 'update_required'
  | 'warden_manifest_missing'
  | 'invalid_warden_manifest';

export class WardenRouteManifestError extends Error {
  readonly code: WardenRouteManifestErrorCode;

  constructor(code: WardenRouteManifestErrorCode, message: string) {
    super(message);
    this.name = 'WardenRouteManifestError';
    this.code = code;
  }
}

let wardenRouteManifest: WardenSignedRouteManifest | null = null;
let wardenRouteRequestCounter = 0;

export async function installWardenRouteManifest(manifest: WardenSignedRouteManifest): Promise<void> {
  await verifyWardenRouteManifest(manifest);
  wardenRouteManifest = manifest;
  wardenRouteRequestCounter = 0;
}

export function clearWardenWireRoutes(): void {
  wardenRouteManifest = null;
  wardenRouteRequestCounter = 0;
}

export function hasWardenWireRoutes(): boolean {
  return wardenRouteManifest !== null && isWardenRouteManifestCurrent(wardenRouteManifest);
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
  params: Record<string, string> = {},
  logicalBody?: unknown
): Promise<WardenWireRequest> {
  const signedManifest = requireWardenRouteManifest();
  const manifest = signedManifest.manifest;
  const endpoint = endpointByRoute[route];
  const plan = manifest.endpoint_plans.find((candidate) => candidate.logical_endpoint === endpoint);
  if (!plan) {
    throw new Error(`Warden wire route ${route} has no active endpoint plan.`);
  }

  const requestNonce = plan.per_request_path_rotation ? randomRouteNonce() : '';
  const requestCounter = nextRouteRequestCounter();
  return deriveWardenWireRequest(signedManifest, {
    logical_endpoint: endpoint,
    route_param_names: routeParams[route],
    route_params: params,
    request_nonce: requestNonce,
    request_counter: requestCounter,
    ...(logicalBody === undefined ? {} : { logical_body: logicalBody })
  });
}

function requireWardenRouteManifest(): WardenSignedRouteManifest {
  if (!wardenRouteManifest) {
    throw new WardenRouteManifestError(
      'warden_manifest_missing',
      'Warden route manifest is not current. Re-authenticate before protected Warden access.'
    );
  }
  if (!isWardenRouteManifestCurrent(wardenRouteManifest)) {
    clearWardenWireRoutes();
    throw new WardenRouteManifestError(
      'update_required',
      'Client update or re-authentication is required before protected Warden access.'
    );
  }
  return wardenRouteManifest;
}

async function verifyWardenRouteManifest(signedManifest: WardenSignedRouteManifest): Promise<void> {
  const manifest = signedManifest.manifest;
  if (manifest.schema_version !== accountVariantSchemaVersion) {
    throw new WardenRouteManifestError(
      'update_required',
      'Client update is required for this Warden route manifest schema.'
    );
  }
  if (manifest.release_epoch !== expectedWardenReleaseEpoch) {
    throw new WardenRouteManifestError(
      'update_required',
      'Client update is required for this Warden release.'
    );
  }
  if (
    manifest.codec_set_epoch !== expectedWardenCodecSetEpoch ||
    manifest.body_shape_set_epoch !== expectedWardenBodyShapeSetEpoch ||
    manifest.backend_route_policy_epoch !== expectedWardenBackendRoutePolicyEpoch
  ) {
    throw new WardenRouteManifestError(
      'update_required',
      'Client update is required for this Warden route policy.'
    );
  }
  if (manifest.min_client_build_id !== wardenClientBuildId) {
    throw new WardenRouteManifestError(
      'update_required',
      'Client update is required before protected Warden access.'
    );
  }
  if (!isWardenAccountRouteManifestCurrent(manifest)) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden route manifest is not current.'
    );
  }
  verifyDigestArray('account_policy_scope_digest', manifest.account_policy_scope_digest);
  verifyDigestArray('hardware_subject_digest', manifest.hardware_subject_digest);
  verifyDigestArray('release_salt_digest', manifest.release_salt_digest);
  verifyDigestArray('package_digest', manifest.package_digest);
  verifyDigestArray('runtime_binary_digest', manifest.runtime_binary_digest);
  verifyDigestArray('account_route_family_digest', manifest.account_route_family_digest);
  verifyExpectedDigest('release_salt_digest', manifest.release_salt_digest, expectedReleaseSaltDigestHex);
  verifyExpectedDigest('package_digest', manifest.package_digest, expectedPackageDigestHex);
  verifyExpectedDigest('runtime_binary_digest', manifest.runtime_binary_digest, expectedRuntimeDigestHex);
  await verifyWardenRouteManifestSignature(signedManifest);
  verifyWardenEndpointPlans(manifest);
}

function isWardenRouteManifestCurrent(signedManifest: WardenSignedRouteManifest): boolean {
  return isWardenAccountRouteManifestCurrent(signedManifest.manifest);
}

function isWardenAccountRouteManifestCurrent(manifest: WardenAccountRouteManifest): boolean {
  const now = Date.now();
  return (
    manifest.schema_version === accountVariantSchemaVersion &&
    manifest.release_epoch === expectedWardenReleaseEpoch &&
    manifest.codec_set_epoch === expectedWardenCodecSetEpoch &&
    manifest.body_shape_set_epoch === expectedWardenBodyShapeSetEpoch &&
    manifest.backend_route_policy_epoch === expectedWardenBackendRoutePolicyEpoch &&
    manifest.min_client_build_id === wardenClientBuildId &&
    dateBucketKindDiscriminants[manifest.date_bucket.bucket_kind] !== undefined &&
    manifest.not_before_epoch_ms <= now + manifestClockSkewMs &&
    manifest.expires_at_epoch_ms > now
  );
}

async function verifyWardenRouteManifestSignature(
  signedManifest: WardenSignedRouteManifest
): Promise<void> {
  const { manifest, signature } = signedManifest;
  if (
    signedManifest.schema_version !== manifest.schema_version ||
    signature.schema_version !== 1 ||
    signature.algorithm !== manifestSignatureAlgorithm ||
    !Number.isSafeInteger(signature.key_id) ||
    signature.key_id <= 0
  ) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden route manifest signature is not current.'
    );
  }
  verifyByteArray('signature_bytes', signature.signature_bytes, 64);
  if (signature.signature_bytes.every((value) => value === 0)) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden route manifest signature is empty.'
    );
  }
  if (!expectedRouteManifestPublicKeyHex) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden route manifest signing key is not pinned by this client build.'
    );
  }
  try {
    await verifySignedRouteManifest(
      expectedRouteManifestPublicKeyHex,
      signedManifest,
      expectedWardenReleaseEpoch
    );
  } catch {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden route manifest signature could not be verified.'
    );
  }
}

function verifyWardenEndpointPlans(manifest: WardenAccountRouteManifest): void {
  const endpoints = new Set<WardenBackendApiEndpoint>();
  const bodyPlans = new Map<WardenBackendApiEndpoint, WardenAccountBodyShapePlan>();
  manifest.body_shape_plans.forEach((entry) => {
    bodyPlans.set(entry.logical_endpoint, entry.body_shape_plan);
  });

  manifest.endpoint_plans.forEach((plan) => {
    if (endpoints.has(plan.logical_endpoint)) {
      throw new WardenRouteManifestError(
        'invalid_warden_manifest',
        'Warden route manifest contains duplicate endpoint plans.'
      );
    }
    endpoints.add(plan.logical_endpoint);
    if (!endpointDiscriminants[plan.logical_endpoint] || !codecDiscriminants[plan.codec]) {
      throw new WardenRouteManifestError(
        'invalid_warden_manifest',
        'Warden route manifest contains unsupported endpoint material.'
      );
    }
    verifyU16('route_shape_id', plan.route_shape_id);
    verifyU16('query_shape_id', plan.query_shape_id);
    verifyU16('cookie_shape_id', plan.cookie_shape_id);
    verifyU16('header_shape_id', plan.header_shape_id);
    verifyU16('body_shape_id', plan.body_shape_id);
    const bodyPlan = bodyPlans.get(plan.logical_endpoint);
    if (!bodyPlan || bodyPlan.body_shape_id !== plan.body_shape_id || bodyPlan.codec !== plan.codec) {
      throw new WardenRouteManifestError(
        'invalid_warden_manifest',
        'Warden route manifest body shape does not match endpoint plan.'
      );
    }
    verifyBodyShapePlan(bodyPlan);
  });
}

function verifyBodyShapePlan(plan: WardenAccountBodyShapePlan): void {
  if (plan.schema_version !== accountBodyShapeSchemaVersion || !codecDiscriminants[plan.codec]) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden body shape plan is not supported.'
    );
  }
  verifyU16('body_shape_id', plan.body_shape_id);
  verifyDigestArray('field_name_seed_digest', plan.field_name_seed_digest);
  verifyDigestArray('field_order_seed_digest', plan.field_order_seed_digest);
  verifyFragmentCount(plan.context_split_plan.fragment_count);
  verifyFragmentCount(plan.payload_split_plan.fragment_count);
  if (
    !bodyWrapperDiscriminants[plan.context_split_plan.wrapper_family] ||
    !bodyWrapperDiscriminants[plan.payload_split_plan.wrapper_family]
  ) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden body shape wrapper is not supported.'
    );
  }
  [plan.proof_slot_plan.nonce_slot, plan.proof_slot_plan.proof_slot, plan.proof_slot_plan.commitment_slot].forEach(
    (slot) => verifyProofSlot(slot)
  );
  verifyDigestArray('protobuf_descriptor_digest', plan.protobuf_descriptor.descriptor_digest);
  verifyDigestArray('protobuf_manifest_binding_digest', plan.protobuf_descriptor.manifest_binding_digest);
  verifyDigestArray('protobuf_signature_digest', plan.protobuf_descriptor.signature.signature_digest);
  if (!plan.protobuf_descriptor.expires_with_date_bucket || !plan.protobuf_descriptor.expires_with_release_epoch) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden protobuf descriptor is not bound to the manifest lifetime.'
    );
  }
}

function verifyDigestArray(label: string, value: number[]): void {
  if (value.length !== 32 || value.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      `Warden manifest ${label} is not a 32-byte digest.`
    );
  }
}

function verifyByteArray(label: string, value: number[], expectedLength: number): void {
  if (
    value.length !== expectedLength ||
    value.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)
  ) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      `Warden manifest ${label} is not valid byte material.`
    );
  }
}

function verifyExpectedDigest(label: string, value: number[], expectedHex: string | null): void {
  if (expectedHex && hexBytes(Uint8Array.from(value)) !== expectedHex) {
    throw new WardenRouteManifestError(
      'update_required',
      `Warden manifest ${label} is not bound to this client build.`
    );
  }
}

function verifyU16(label: string, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 65_535) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      `Warden manifest ${label} is out of range.`
    );
  }
}

function verifyFragmentCount(value: number): void {
  if (!Number.isInteger(value) || value < 1 || value > 8) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden body shape fragment count is out of range.'
    );
  }
}

function verifyProofSlot(value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 7) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden body proof slot is out of range.'
    );
  }
}

function nextRouteRequestCounter(): number {
  wardenRouteRequestCounter += 1;
  return wardenRouteRequestCounter;
}

function hexBytes(bytes: Uint8Array): string {
  let hex = '';
  bytes.forEach((value) => {
    hex += (value & 0xff).toString(16).padStart(2, '0');
  });
  return hex;
}

function parsePositiveIntegerEnv(value: string | undefined, fallback: number): number {
  if (!value) {
    return fallback;
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden release configuration is not valid for this client build.'
    );
  }
  return parsed;
}

function normalizeOptionalDigestHex(value: string | undefined): string | null {
  if (!value) {
    return null;
  }
  const normalized = value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden digest binding configuration is not valid for this client build.'
    );
  }
  return normalized;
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
