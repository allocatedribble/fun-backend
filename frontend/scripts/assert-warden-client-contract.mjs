import { readFileSync } from 'node:fs';

const api = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8');
const app = readFileSync(new URL('../src/App.svelte', import.meta.url), 'utf8');
const wireApi = readFileSync(new URL('../src/wireApi.ts', import.meta.url), 'utf8');
const wardenDerive = readFileSync(new URL('../src/wardenDerive.ts', import.meta.url), 'utf8');

const requiredWireApiNeedles = [
  "export const wardenClientBuildHeader = 'x-fun-warden-client-build'",
  'export const wardenClientBuildId',
  'VITE_FUN_WARDEN_BACKEND_ROUTE_POLICY_EPOCH',
  'VITE_FUN_WARDEN_ROUTE_MANIFEST_PUBLIC_KEY_HEX',
  'release_salt_digest',
  'codec_set_epoch',
  'body_shape_set_epoch',
  'backend_route_policy_epoch',
  'function verifyWardenRouteManifest(',
  'function verifyWardenRouteManifestSignature(',
  'function isWardenRouteManifestCurrent(',
  "'update_required'"
];

const requiredWardenDeriveNeedles = [
  'verify_route_manifest',
  'derive_warden_wire_request',
  'encode_warden_body_variant',
  'Uint8Array',
  'body_content_type',
  'VITE_FUN_WARDEN_DERIVE_WASM_URL',
  'import(/* @vite-ignore */ wasmModuleUrl)'
];

const forbiddenWireApiNeedles = [
  "globalThis.crypto.subtle.digest('SHA-256'",
  'function derivePathSeed(',
  'function sha256Ascii(',
  'function canonicalBodyDigest(',
  'function bindingToken('
];

const requiredApiNeedles = [
  'class BackendApiError',
  'function verifyWardenResponseDigest(',
  'function verifyWardenResponseSignature(',
  'VITE_FUN_WARDEN_RESPONSE_PUBLIC_KEY_HEX',
  "'ed25519_sha256_body_v1'",
  'clearWardenWireRoutes();',
  '[wardenClientBuildHeader]: wardenClientBuildId',
  'wardenResponse: true'
];

const requiredAppNeedles = [
  'isUpdateRequiredError',
  'Client update is required before protected Warden access.'
];

assertNeedles('wireApi.ts', wireApi, requiredWireApiNeedles);
assertNeedles('wardenDerive.ts', wardenDerive, requiredWardenDeriveNeedles);
assertNeedles('api.ts', api, requiredApiNeedles);
assertNeedles('App.svelte', app, requiredAppNeedles);
assertAbsent('wireApi.ts', wireApi, forbiddenWireApiNeedles);

function assertNeedles(label, source, needles) {
  for (const needle of needles) {
    if (!source.includes(needle)) {
      throw new Error(`Warden client contract missing ${needle} in ${label}.`);
    }
  }
}

function assertAbsent(label, source, needles) {
  for (const needle of needles) {
    if (source.includes(needle)) {
      throw new Error(`Warden client contract retained handwritten derivation ${needle} in ${label}.`);
    }
  }
}
