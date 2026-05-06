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
  body?: string;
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

type QueryBindingSlot = {
  label: string;
  prefix: string;
};

const queryBindingSlots: readonly QueryBindingSlot[] = [
  { label: 'route_nonce_digest_prefix', prefix: 'rn' },
  { label: 'body_shape_token', prefix: 'bs' },
  { label: 'codec_token', prefix: 'co' },
  { label: 'route_family_digest_prefix', prefix: 'rf' },
  { label: 'date_bucket_token', prefix: 'db' },
  { label: 'request_counter_proof', prefix: 'cp' }
];

const cookieBindingSlots: readonly QueryBindingSlot[] = [
  { label: 'route_family_binding', prefix: 'rf' },
  { label: 'body_shape_binding', prefix: 'bs' },
  { label: 'request_nonce_binding', prefix: 'rn' },
  { label: 'codec_binding', prefix: 'co' }
];

const headerBindingSlots: readonly QueryBindingSlot[] = [
  { label: 'route_epoch_token', prefix: 'ep' },
  { label: 'release_build_token', prefix: 'rb' },
  { label: 'body_digest_prefix', prefix: 'bd' },
  { label: 'replay_nonce_digest', prefix: 'rn' },
  { label: 'codec_family', prefix: 'cf' }
];

const cookieEnvelopeHeaderIndex = headerBindingSlots.length;
const accountBodyShapeSchemaVersion = 1;
const accountVariantSchemaVersion = 1;
const manifestSignatureAlgorithm = 'blake3_keyed_route_manifest_mac_v1';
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

const bodyFieldSlots = {
  envelope: { label: 'envelope', id: 0 },
  schemaVersion: { label: 'schema_version', id: 1 },
  routeEpoch: { label: 'route_epoch', id: 2 },
  endpoint: { label: 'endpoint', id: 3 },
  codec: { label: 'codec', id: 4 },
  context: { label: 'context', id: 5 },
  payload: { label: 'payload', id: 6 },
  nonce: { label: 'nonce', id: 7 },
  proof: { label: 'proof', id: 8 },
  bodyShapeDigest: { label: 'body_shape_digest', id: 9 },
  canonicalRequestDigest: { label: 'canonical_request_digest', id: 10 }
} as const;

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

let wardenRouteManifest: WardenAccountRouteManifest | null = null;
let wardenRouteRequestCounter = 0;

export function installWardenRouteManifest(manifest: WardenAccountRouteManifest): void {
  verifyWardenRouteManifest(manifest);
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
  const manifest = requireWardenRouteManifest();
  const endpoint = endpointByRoute[route];
  const plan = manifest.endpoint_plans.find((candidate) => candidate.logical_endpoint === endpoint);
  if (!plan) {
    throw new Error(`Warden wire route ${route} has no active endpoint plan.`);
  }

  const requestNonce = plan.per_request_path_rotation ? randomRouteNonce() : '';
  const requestCounter = nextRouteRequestCounter();
  const template = await deriveRouteTemplate(manifest.account_route_family_digest, plan, requestNonce, routeParams[route]);
  const bindings = await deriveRouteBindings(manifest, plan, requestNonce, requestCounter);
  const headers: Record<string, string> = {};
  if (plan.per_request_path_rotation) {
    headers[await deriveNonceHeaderName(manifest.account_route_family_digest, plan)] = requestNonce;
  }
  bindings.headers.forEach(([name, value]) => {
    headers[name] = value;
  });
  headers[bindings.cookieEnvelopeHeaderName] = cookieHeaderValue(bindings.cookies);

  const path = fillWirePath(`/${template}`, params);
  const request: WardenWireRequest = {
    path: appendQuery(path, bindings.query),
    headers
  };
  if (logicalBody !== undefined) {
    request.body = await encodeJsonBodyVariant(manifest, plan, logicalBody, requestCounter);
  }
  return request;
}

function requireWardenRouteManifest(): WardenAccountRouteManifest {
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

function verifyWardenRouteManifest(manifest: WardenAccountRouteManifest): void {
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
  if (!isWardenRouteManifestCurrent(manifest)) {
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
  verifyWardenRouteManifestSignature(manifest);
  verifyWardenEndpointPlans(manifest);
}

function isWardenRouteManifestCurrent(manifest: WardenAccountRouteManifest): boolean {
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

function verifyWardenRouteManifestSignature(manifest: WardenAccountRouteManifest): void {
  if (
    manifest.signature.schema_version !== manifest.schema_version ||
    manifest.signature.algorithm !== manifestSignatureAlgorithm ||
    manifest.signature.key_id !== `r${manifest.release_epoch}`
  ) {
    throw new WardenRouteManifestError(
      'update_required',
      'Warden route manifest signature is not current.'
    );
  }
  verifyDigestArray('signature_digest', manifest.signature.signature_digest);
  if (manifest.signature.signature_digest.every((value) => value === 0)) {
    throw new WardenRouteManifestError(
      'invalid_warden_manifest',
      'Warden route manifest signature is empty.'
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

function bodyShapePlanFor(
  manifest: WardenAccountRouteManifest,
  plan: WardenAccountEndpointPlan
): WardenAccountBodyShapePlan {
  const bodyPlan = manifest.body_shape_plans.find(
    (candidate) => candidate.logical_endpoint === plan.logical_endpoint
  )?.body_shape_plan;
  if (!bodyPlan) {
    throw new Error(`Warden wire endpoint ${plan.logical_endpoint} has no active body shape plan.`);
  }
  return bodyPlan;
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

async function deriveRouteBindings(
  manifest: WardenAccountRouteManifest,
  plan: WardenAccountEndpointPlan,
  requestNonce: string,
  requestCounter: number
): Promise<{
  query: [string, string][];
  cookies: [string, string][];
  headers: [string, string][];
  cookieEnvelopeHeaderName: string;
}> {
  const query = await Promise.all(
    queryBindingSlots.map(async (slot, index) => [
      await deriveQueryName(manifest.account_route_family_digest, plan, manifest.date_bucket, index),
      await queryBindingValue(manifest, plan, requestNonce, requestCounter, slot)
    ] as [string, string])
  );
  const cookies = await Promise.all(
    cookieBindingSlots.map(async (slot, index) => [
      await deriveCookieName(manifest.account_route_family_digest, plan, index),
      await prefixedValue(slot.prefix, bindingToken(manifest, plan, requestNonce, requestCounter, slot.label))
    ] as [string, string])
  );
  const headers = await Promise.all(
    headerBindingSlots.map(async (slot, index) => [
      await deriveHeaderName(manifest.account_route_family_digest, plan, index),
      await prefixedValue(slot.prefix, bindingToken(manifest, plan, requestNonce, requestCounter, slot.label))
    ] as [string, string])
  );

  return {
    query,
    cookies,
    headers,
    cookieEnvelopeHeaderName: await deriveHeaderName(
      manifest.account_route_family_digest,
      plan,
      cookieEnvelopeHeaderIndex
    )
  };
}

function nextRouteRequestCounter(): number {
  wardenRouteRequestCounter += 1;
  return wardenRouteRequestCounter;
}

async function deriveQueryName(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  dateBucket: WardenDateBucket,
  index: number
): Promise<string> {
  return deriveShapeName('fun.warden.http.query_name.v1', 'q_', familyDigest, plan, plan.query_shape_id, index, dateBucket);
}

async function deriveCookieName(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  index: number
): Promise<string> {
  return deriveShapeName('fun.warden.http.cookie_name.v1', 'fw_', familyDigest, plan, plan.cookie_shape_id, index);
}

async function deriveHeaderName(
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  index: number
): Promise<string> {
  return deriveShapeName('fun.warden.http.header_name.v1', 'x-', familyDigest, plan, plan.header_shape_id, index);
}

async function deriveShapeName(
  domain: string,
  prefix: string,
  familyDigest: number[],
  plan: WardenAccountEndpointPlan,
  shapeId: number,
  index: number,
  dateBucket?: WardenDateBucket
): Promise<string> {
  let canonical = '';
  canonical += textPart(domain);
  canonical += hexBytesPart(familyDigest);
  canonical += textPart(plan.logical_endpoint);
  canonical += textPart(String(endpointDiscriminants[plan.logical_endpoint]));
  canonical += textPart(String(shapeId));
  if (dateBucket) {
    canonical += textPart(String(dateBucket.utc_day));
    canonical += textPart(String(dateBucketKindDiscriminant(dateBucket.bucket_kind)));
  }
  canonical += textPart(String(index));
  return `${prefix}${pathToken(await sha256Ascii(canonical), 0)}`;
}

async function queryBindingValue(
  manifest: WardenAccountRouteManifest,
  plan: WardenAccountEndpointPlan,
  requestNonce: string,
  requestCounter: number,
  slot: QueryBindingSlot
): Promise<string> {
  if (slot.label === 'request_counter_proof') {
    const token = await bindingToken(manifest, plan, requestNonce, requestCounter, slot.label);
    return `${slot.prefix}_${requestCounter.toString(36)}_${token}`;
  }
  if (slot.label === 'route_family_digest_prefix') {
    return prefixedValue(slot.prefix, Promise.resolve(pathToken(Uint8Array.from(manifest.account_route_family_digest), 0)));
  }
  return prefixedValue(slot.prefix, bindingToken(manifest, plan, requestNonce, requestCounter, slot.label));
}

async function prefixedValue(prefix: string, tokenPromise: Promise<string>): Promise<string> {
  return `${prefix}_${await tokenPromise}`;
}

async function bindingToken(
  manifest: WardenAccountRouteManifest,
  plan: WardenAccountEndpointPlan,
  requestNonce: string,
  requestCounter: number,
  slotLabel: string
): Promise<string> {
  let canonical = '';
  canonical += textPart('fun.warden.http.binding_value.v1');
  canonical += textPart(slotLabel);
  canonical += hexBytesPart(manifest.account_route_family_digest);
  canonical += textPart(plan.logical_endpoint);
  canonical += textPart(String(endpointDiscriminants[plan.logical_endpoint]));
  canonical += textPart(String(plan.route_shape_id));
  canonical += textPart(String(plan.query_shape_id));
  canonical += textPart(String(plan.cookie_shape_id));
  canonical += textPart(String(plan.header_shape_id));
  canonical += textPart(String(plan.body_shape_id));
  canonical += textPart(plan.codec);
  canonical += textPart(String(codecDiscriminants[plan.codec]));
  canonical += textPart(String(manifest.date_bucket.utc_day));
  canonical += textPart(String(dateBucketKindDiscriminant(manifest.date_bucket.bucket_kind)));
  canonical += textPart(String(manifest.release_epoch));
  canonical += textPart(requestNonce);
  canonical += textPart(String(requestCounter));
  return pathToken(await sha256Ascii(canonical), 0);
}

function dateBucketKindDiscriminant(kind: string): number {
  const discriminant = dateBucketKindDiscriminants[kind];
  if (!discriminant) {
    throw new Error(`Unsupported Warden route date bucket kind: ${kind}`);
  }
  return discriminant;
}

function cookieHeaderValue(cookies: [string, string][]): string {
  return cookies.map(([name, value]) => `${name}=${value}`).join('; ');
}

function appendQuery(path: string, pairs: [string, string][]): string {
  if (pairs.length === 0) {
    return path;
  }
  const encoded = pairs
    .map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`)
    .join('&');
  return path.includes('?') ? `${path}&${encoded}` : `${path}?${encoded}`;
}

async function encodeJsonBodyVariant(
  manifest: WardenAccountRouteManifest,
  plan: WardenAccountEndpointPlan,
  logicalBody: unknown,
  requestCounter: number
): Promise<string> {
  const bodyPlan = bodyShapePlanFor(manifest, plan);
  if (bodyPlan.codec !== 'json') {
    throw new Error(`Unsupported Warden body codec: ${bodyPlan.codec}`);
  }
  const context = JSON.stringify({
    endpoint: plan.logical_endpoint,
    route_epoch: manifest.release_epoch
  });
  const payload = JSON.stringify(logicalBody) ?? 'null';
  const nonce = randomRouteNonce();
  const proof = `proof_${requestCounter.toString(36)}`;
  const bodyShapeDigest = await deriveBodyShapeDigest(bodyPlan);
  const canonicalDigest = await canonicalBodyDigest({
    schemaVersion: accountBodyShapeSchemaVersion,
    routeEpoch: manifest.release_epoch,
    endpoint: plan.logical_endpoint,
    codec: bodyPlan.codec,
    bodyShapeDigest,
    contextBytes: textBytes(context),
    payloadBytes: textBytes(payload),
    nonceBytes: textBytes(nonce),
    proofBytes: textBytes(proof)
  });

  const envelope: Record<string, unknown> = {};
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.schemaVersion)] = accountBodyShapeSchemaVersion;
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.routeEpoch)] = manifest.release_epoch;
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.endpoint)] = plan.logical_endpoint;
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.codec)] = bodyPlan.codec;
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.payload)] = await fragmentObject(
    bodyPlan,
    'payload',
    payload,
    bodyPlan.payload_split_plan.fragment_count,
    bodyPlan.payload_split_plan.wrapper_family
  );
  envelope[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.proof)] = proofSlotValue(
    bodyPlan,
    nonce,
    proof,
    canonicalDigest
  );

  const root: Record<string, unknown> = {};
  root[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.envelope)] = envelope;
  root[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.context)] = await fragmentObject(
    bodyPlan,
    'context',
    context,
    bodyPlan.context_split_plan.fragment_count,
    bodyPlan.context_split_plan.wrapper_family
  );
  root[await deriveBodyFieldName(bodyPlan, bodyFieldSlots.bodyShapeDigest)] = hexBytes(bodyShapeDigest);
  return JSON.stringify(root);
}

async function deriveBodyShapeDigest(plan: WardenAccountBodyShapePlan): Promise<Uint8Array> {
  let canonical = '';
  canonical += textPart('fun.warden.http.body_shape_digest.v1');
  canonical += textPart(String(plan.schema_version));
  canonical += textPart(String(plan.body_shape_id));
  canonical += textPart(plan.codec);
  canonical += textPart(String(codecDiscriminants[plan.codec]));
  canonical += hexBytesPart(plan.field_name_seed_digest);
  canonical += hexBytesPart(plan.field_order_seed_digest);
  canonical += textPart(String(plan.context_split_plan.fragment_count));
  canonical += textPart(String(bodyWrapperDiscriminants[plan.context_split_plan.wrapper_family]));
  canonical += textPart(String(plan.payload_split_plan.fragment_count));
  canonical += textPart(String(bodyWrapperDiscriminants[plan.payload_split_plan.wrapper_family]));
  canonical += textPart(String(plan.proof_slot_plan.nonce_slot));
  canonical += textPart(String(plan.proof_slot_plan.proof_slot));
  canonical += textPart(String(plan.proof_slot_plan.commitment_slot));
  canonical += hexBytesPart(plan.protobuf_descriptor.descriptor_digest);
  canonical += hexBytesPart(plan.protobuf_descriptor.manifest_binding_digest);
  canonical += hexBytesPart(plan.protobuf_descriptor.signature.signature_digest);
  return sha256Ascii(canonical);
}

async function deriveBodyFieldName(
  plan: WardenAccountBodyShapePlan,
  slot: { label: string; id: number }
): Promise<string> {
  let canonical = '';
  canonical += textPart('fun.warden.http.body_field_name.v1');
  canonical += hexBytesPart(plan.field_name_seed_digest);
  canonical += textPart(slot.label);
  canonical += textPart(String(slot.id));
  return `b_${pathToken(await sha256Ascii(canonical), 0)}`;
}

async function deriveBodyFragmentName(
  plan: WardenAccountBodyShapePlan,
  label: string,
  index: number
): Promise<string> {
  let canonical = '';
  canonical += textPart('fun.warden.http.body_field_name.v1');
  canonical += hexBytesPart(plan.field_name_seed_digest);
  canonical += textPart(label);
  canonical += textPart(String(index));
  return `f_${pathToken(await sha256Ascii(canonical), 0)}`;
}

async function fragmentObject(
  plan: WardenAccountBodyShapePlan,
  label: string,
  value: string,
  fragmentCount: number,
  wrapperFamily: WardenBodyWrapperFamily
): Promise<Record<string, unknown> | string[]> {
  const fragments = splitStringFragments(value, Math.max(1, fragmentCount));
  if (wrapperFamily === 'tuple_array') {
    return fragments;
  }
  const output: Record<string, unknown> = {};
  for (let index = 0; index < fragments.length; index += 1) {
    const fragmentName = await deriveBodyFragmentName(plan, label, index);
    if (wrapperFamily === 'split_object') {
      output[await deriveBodyFragmentSlotName(plan, label, index)] = {
        [fragmentName]: fragments[index]
      };
    } else {
      output[fragmentName] = fragments[index];
    }
  }
  return output;
}

async function deriveBodyFragmentSlotName(
  plan: WardenAccountBodyShapePlan,
  label: string,
  index: number
): Promise<string> {
  let canonical = '';
  canonical += textPart('fun.warden.http.body_field_name.v1');
  canonical += hexBytesPart(plan.field_order_seed_digest);
  canonical += textPart(label);
  canonical += textPart('slot');
  canonical += textPart(String(index));
  return `s_${pathToken(await sha256Ascii(canonical), 0)}`;
}

function proofSlotValue(
  plan: WardenAccountBodyShapePlan,
  nonce: string,
  proof: string,
  canonicalDigest: Uint8Array
): (string | null)[] {
  const slots: (string | null)[] = Array.from({ length: 8 }, () => null);
  slots[plan.proof_slot_plan.nonce_slot] = nonce;
  slots[plan.proof_slot_plan.proof_slot] = proof;
  slots[plan.proof_slot_plan.commitment_slot] = hexBytes(canonicalDigest);
  return slots;
}

function splitStringFragments(value: string, count: number): string[] {
  const chunkLength = Math.max(1, Math.ceil(value.length / count));
  const fragments: string[] = [];
  for (let index = 0; index < count; index += 1) {
    fragments.push(value.slice(index * chunkLength, Math.min(value.length, (index + 1) * chunkLength)));
  }
  return fragments;
}

async function canonicalBodyDigest(input: {
  schemaVersion: number;
  routeEpoch: number;
  endpoint: WardenBackendApiEndpoint;
  codec: WardenBodyCodec;
  bodyShapeDigest: Uint8Array;
  contextBytes: Uint8Array;
  payloadBytes: Uint8Array;
  nonceBytes: Uint8Array;
  proofBytes: Uint8Array;
}): Promise<Uint8Array> {
  const bytes: number[] = [];
  pushHashPart(bytes, textBytes('fun.warden.http.body_canonical_digest.v1'));
  pushU32(bytes, input.schemaVersion);
  pushU64(bytes, input.routeEpoch);
  pushHashPart(bytes, textBytes(input.endpoint));
  pushU16(bytes, endpointDiscriminants[input.endpoint]);
  pushHashPart(bytes, textBytes(input.codec));
  pushU16(bytes, codecDiscriminants[input.codec]);
  pushHashPart(bytes, input.bodyShapeDigest);
  pushHashPart(bytes, input.contextBytes);
  pushHashPart(bytes, input.payloadBytes);
  pushHashPart(bytes, input.nonceBytes);
  pushHashPart(bytes, input.proofBytes);
  return sha256Bytes(new Uint8Array(bytes));
}

function pushHashPart(output: number[], bytes: Uint8Array): void {
  pushU64(output, bytes.length);
  bytes.forEach((byte) => output.push(byte));
}

function pushU16(output: number[], value: number): void {
  output.push(value & 0xff, (value >>> 8) & 0xff);
}

function pushU32(output: number[], value: number): void {
  output.push(value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, (value >>> 24) & 0xff);
}

function pushU64(output: number[], value: number): void {
  let remaining = BigInt(value);
  for (let index = 0; index < 8; index += 1) {
    output.push(Number(remaining & 0xffn));
    remaining >>= 8n;
  }
}

function textBytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

async function sha256Bytes(value: Uint8Array): Promise<Uint8Array> {
  const digestInput = value.buffer.slice(
    value.byteOffset,
    value.byteOffset + value.byteLength
  ) as ArrayBuffer;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', digestInput);
  return new Uint8Array(digest);
}

function hexBytes(bytes: Uint8Array): string {
  let hex = '';
  bytes.forEach((value) => {
    hex += (value & 0xff).toString(16).padStart(2, '0');
  });
  return hex;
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
