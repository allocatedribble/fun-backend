import type { WardenSignedRouteManifest, WardenWireRequest } from './wireApi';

type WardenDeriveWasmModule = {
  default?: () => Promise<void> | void;
  verify_route_manifest: (
    publicKeyHex: string,
    signedManifestJson: string,
    expectedReleaseEpoch: number
  ) => void;
  derive_warden_wire_request: (
    signedManifestJson: string,
    requestJson: string
  ) => string;
  encode_warden_body_variant: (signedManifestJson: string, requestJson: string) => Uint8Array;
  decode_warden_update_required: (updateRequiredJson: string) => string;
  redacted_route_diagnostic: (signedManifestJson: string) => string;
};

export type WardenDeriveRequest = {
  logical_endpoint: string;
  route_param_names: readonly string[];
  route_params: Record<string, string>;
  request_nonce: string;
  request_counter: number;
  logical_body?: unknown;
};

type DerivedWireRequestWire = {
  path: string;
  headers: Record<string, string>;
  body_codec?: string;
  body_content_type?: string;
  canonical_request_digest: string;
};

type DerivedWireRequest = WardenWireRequest & {
  canonical_request_digest: string;
};

const defaultWasmModuleUrl = '/warden/client-derive-wasm/fun_warden_client_derive_wasm.js';
const wasmModuleUrl =
  import.meta.env.VITE_FUN_WARDEN_DERIVE_WASM_URL ?? defaultWasmModuleUrl;

let wasmModulePromise: Promise<WardenDeriveWasmModule> | null = null;

export async function verifySignedRouteManifest(
  publicKeyHex: string,
  signedManifest: WardenSignedRouteManifest,
  expectedReleaseEpoch: number
): Promise<void> {
  const wasm = await loadWardenDeriveWasm();
  wasm.verify_route_manifest(
    publicKeyHex,
    JSON.stringify(signedManifest),
    expectedReleaseEpoch
  );
}

export async function deriveWardenWireRequest(
  signedManifest: WardenSignedRouteManifest,
  request: WardenDeriveRequest
): Promise<DerivedWireRequest> {
  const wasm = await loadWardenDeriveWasm();
  const requestJson = JSON.stringify(request);
  const derived = JSON.parse(
    wasm.derive_warden_wire_request(JSON.stringify(signedManifest), requestJson)
  ) as DerivedWireRequestWire;
  const headers = { ...derived.headers };
  let body: BodyInit | undefined;
  if (request.logical_body !== undefined) {
    const encodedBody = wasm.encode_warden_body_variant(JSON.stringify(signedManifest), requestJson);
    const bodyBytes = new Uint8Array(encodedBody.byteLength);
    bodyBytes.set(encodedBody);
    body = new Blob([bodyBytes.buffer], {
      type: derived.body_content_type ?? 'application/octet-stream'
    });
    if (derived.body_content_type) {
      headers['content-type'] = derived.body_content_type;
    }
  }
  return {
    path: derived.path,
    headers,
    ...(body === undefined ? {} : { body }),
    canonical_request_digest: derived.canonical_request_digest
  };
}

export async function redactedRouteDiagnostic(
  signedManifest: WardenSignedRouteManifest
): Promise<string> {
  const wasm = await loadWardenDeriveWasm();
  return wasm.redacted_route_diagnostic(JSON.stringify(signedManifest));
}

async function loadWardenDeriveWasm(): Promise<WardenDeriveWasmModule> {
  wasmModulePromise ??= import(/* @vite-ignore */ wasmModuleUrl).then(
    async (module: WardenDeriveWasmModule) => {
      if (typeof module.default === 'function') {
        await module.default();
      }
      return module;
    }
  );
  return wasmModulePromise;
}
