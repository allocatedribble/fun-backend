import crypto from 'k6/crypto';

export const wireRoutes = {
  health: "/a7/r4",
  healthLive: "/a7/r4/l8",
  healthReady: "/a7/r4/t3",
  metrics: "/a7/m6",
  accountRegister: "/c3/n9",
  accountVerifyEmail: "/c3/v4/k8",
  accountLogin: "/c3/l2",
  authTicketIssue: "/h6/q7",
  authTicketVerify: "/h6/t5",
  authTicketRevoke: "/h6/x4",
  authLogout: "/h6/d1",
  profileMe: "/p8/s2",
  profileCapabilities: "/p8/c5",
  wardenWireRoutes: "/p8/w9",
  adminUserRoleGrant: "/u4/<subject_id>/r7",
  adminUserRoleRevoke: "/u4/<subject_id>/r7/<role_name>",
};

const endpointByRoute = {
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
  adminWardenArtifactDetail: 'admin_warden_artifact_detail',
};

const routeParams = {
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
  adminWardenArtifactDetail: ['artifact_id'],
};

const endpointDiscriminants = {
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
  admin_warden_artifact_detail: 110,
};

const codecDiscriminants = {
  json: 1,
  msgpack: 2,
  protobuf: 3,
};

let installedWardenRouteManifest = null;

export function installWardenRouteManifest(manifest) {
  installedWardenRouteManifest = manifest || null;
}

export function wirePath(route, params = {}, manifest = installedWardenRouteManifest) {
  if (wireRoutes[route]) {
    return fillWirePath(wireRoutes[route], params);
  }
  return wardenWirePath(route, params, manifest);
}

export function wardenWirePath(route, params = {}, manifest = installedWardenRouteManifest) {
  return wireRequest(route, params, manifest).path;
}

export function wireRequest(route, params = {}, manifest = installedWardenRouteManifest) {
  if (!manifest) {
    throw new Error(`Warden wire route ${route} has not been loaded for this account token.`);
  }
  const endpoint = endpointByRoute[route];
  const plan = manifest.endpoint_plans.find((candidate) => candidate.logical_endpoint === endpoint);
  if (!plan) {
    throw new Error(`Warden wire route ${route} has no active endpoint plan.`);
  }
  const requestNonce = plan.per_request_path_rotation ? routeNonce() : '';
  const template = deriveRouteTemplate(manifest.account_route_family_digest, plan, requestNonce, routeParams[route]);
  const headers = {};
  if (plan.per_request_path_rotation) {
    headers[deriveNonceHeaderName(manifest.account_route_family_digest, plan)] = requestNonce;
  }
  return { path: fillWirePath(`/${template}`, params), headers };
}

export function wirePathWithQuery(route, query, params = {}, manifest = installedWardenRouteManifest) {
  const encoded = Object.entries(query)
    .filter((entry) => entry[1] !== undefined && entry[1] !== null && entry[1] !== '')
    .map((entry) => `${encodeURIComponent(entry[0])}=${encodeURIComponent(entry[1])}`)
    .join('&');
  const pathValue = wirePath(route, params, manifest);
  return encoded ? `${pathValue}?${encoded}` : pathValue;
}

function deriveRouteTemplate(familyDigest, plan, requestNonce, params) {
  const seed = derivePathSeed(familyDigest, plan, requestNonce);
  const segments = routeShapeSegments(seed, plan.route_shape_id);
  params.forEach((param, index) => {
    const insertAt = 1 + (seed[(24 + index) % seed.length] % segments.length);
    segments.splice(insertAt, 0, `<${param}>`);
  });
  return segments.join('/');
}

function derivePathSeed(familyDigest, plan, requestNonce) {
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
  return hexToBytes(crypto.sha256(canonical, 'hex'));
}

function deriveNonceHeaderName(familyDigest, plan) {
  let canonical = '';
  canonical += textPart('fun.warden.http.route_nonce_header.v1');
  canonical += hexBytesPart(familyDigest);
  canonical += textPart(plan.logical_endpoint);
  canonical += textPart(String(endpointDiscriminants[plan.logical_endpoint]));
  canonical += textPart(String(plan.header_shape_id));
  canonical += textPart(String(plan.route_shape_id));
  return `x-fw-${pathToken(hexToBytes(crypto.sha256(canonical, 'hex')), 3)}`;
}

function routeShapeSegments(seed, routeShapeId) {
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

function pathToken(seed, offset) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let token = '';
  for (let index = 0; index < 9; index += 1) {
    token += alphabet[seed[(offset + index) % seed.length] & 31];
  }
  return token;
}

function textPart(value) {
  return `${value.length}:${value};`;
}

function hexBytesPart(bytes) {
  let hex = '';
  bytes.forEach((value) => {
    hex += (value & 0xff).toString(16).padStart(2, '0');
  });
  return `64:${hex};`;
}

function hexToBytes(hex) {
  const bytes = [];
  for (let index = 0; index < hex.length; index += 2) {
    bytes.push(parseInt(hex.slice(index, index + 2), 16));
  }
  return bytes;
}

function routeNonce() {
  return `nonce_${Date.now().toString(36)}_${__VU.toString(36)}_${__ITER.toString(36)}`;
}

function fillWirePath(template, params) {
  return template.replace(/<([a-z_]+)>/g, (_match, key) => {
    const value = params[key];
    if (!value) {
      throw new Error(`Missing wire API path parameter: ${key}`);
    }
    return encodeURIComponent(value);
  });
}
