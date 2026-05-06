import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import { wirePath, wireRequest } from './wire-api.js';

const BASE_URL = (__ENV.FUN_BACKEND_BASE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const DURATION = __ENV.FUN_BACKEND_ARTIFACT_DURATION || '30s';
const UPLOAD_RATE = parseInt(__ENV.FUN_BACKEND_ARTIFACT_RATE || '1', 10);
const OVER_LIMIT_BYTES = parseInt(__ENV.FUN_BACKEND_ARTIFACT_OVER_LIMIT_BYTES || `${16 * 1024 * 1024 + 1}`, 10);

const upload1MiB = new Trend('fun_backend_artifact_upload_1m_latency_ms', true);
const upload4MiB = new Trend('fun_backend_artifact_upload_4m_latency_ms', true);
const upload8MiB = new Trend('fun_backend_artifact_upload_8m_latency_ms', true);
const overLimitLatency = new Trend('fun_backend_artifact_upload_over_limit_latency_ms', true);
const uploadFailures = new Rate('fun_backend_artifact_upload_failure_rate');
const payloadBytes = new Counter('fun_backend_artifact_upload_payload_bytes_total');

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 399 }, 413, 429));

export const options = {
  scenarios: {
    upload_1m: {
      executor: 'constant-arrival-rate',
      exec: 'uploadOneMiB',
      rate: UPLOAD_RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: 2,
      maxVUs: 8
    },
    upload_4m: {
      executor: 'constant-arrival-rate',
      exec: 'uploadFourMiB',
      rate: UPLOAD_RATE,
      timeUnit: '1s',
      duration: DURATION,
      startTime: DURATION,
      preAllocatedVUs: 2,
      maxVUs: 8
    },
    upload_8m: {
      executor: 'constant-arrival-rate',
      exec: 'uploadEightMiB',
      rate: UPLOAD_RATE,
      timeUnit: '1s',
      duration: DURATION,
      startTime: doubleDuration(DURATION),
      preAllocatedVUs: 2,
      maxVUs: 8
    },
    over_limit: {
      executor: 'shared-iterations',
      exec: 'uploadOverLimit',
      vus: 1,
      iterations: 1,
      startTime: tripleDuration(DURATION)
    }
  },
  thresholds: {
    fun_backend_artifact_upload_1m_latency_ms: ['p(95)<2000'],
    fun_backend_artifact_upload_4m_latency_ms: ['p(95)<5000'],
    fun_backend_artifact_upload_8m_latency_ms: ['p(95)<9000'],
    fun_backend_artifact_upload_failure_rate: ['rate<0.10'],
    http_req_failed: ['rate<0.20']
  }
};

export function setup() {
  const auth = resolveTicketToken();
  return { ticketToken: auth.ticketToken, manifest: loadWardenManifest(auth.routeBearerToken) };
}

export function uploadOneMiB(data) {
  uploadSizedArtifact(data.ticketToken, data.manifest, 1 * 1024 * 1024, upload1MiB, 'artifact_1m');
}

export function uploadFourMiB(data) {
  uploadSizedArtifact(data.ticketToken, data.manifest, 4 * 1024 * 1024, upload4MiB, 'artifact_4m');
}

export function uploadEightMiB(data) {
  uploadSizedArtifact(data.ticketToken, data.manifest, 8 * 1024 * 1024, upload8MiB, 'artifact_8m');
}

export function uploadOverLimit(data) {
  const response = upload(data.ticketToken, data.manifest, OVER_LIMIT_BYTES, 'artifact_over_limit');
  overLimitLatency.add(response.timings.duration);
  check(response, {
    'over-limit artifact returned 413 or limiter': (res) => res.status === 413 || res.status === 429
  });
}

function uploadSizedArtifact(ticketToken, manifest, sizeBytes, trend, route) {
  const response = upload(ticketToken, manifest, sizeBytes, route);
  trend.add(response.timings.duration);
  payloadBytes.add(sizeBytes);
  uploadFailures.add(response.status !== 200 && response.status !== 429);
  check(response, {
    [`${route} uploaded or was rate limited`]: (res) => res.status === 200 || res.status === 429
  });
  sleep(0.05);
}

function upload(ticketToken, manifest, sizeBytes, route) {
  const request = wireRequest('adminWardenArtifactsCollection', {}, manifest);
  const payload = {
    artifact_type: 'raw_binary',
    bytes_base64: syntheticBase64(sizeBytes),
    original_filename_redacted: `${route}-${sizeBytes}.bin.redacted`,
    notes: 'load-test redacted artifact payload'
  };
  return http.post(`${BASE_URL}${request.path}`, JSON.stringify(payload), {
    headers: {
      authorization: `Bearer ${ticketToken}`,
      'content-type': 'application/json',
      'idempotency-key': `${route}-${__VU}-${__ITER}-${Date.now()}`,
      ...request.headers
    },
    tags: { route }
  });
}

function resolveTicketToken() {
  if (__ENV.FUN_BACKEND_ARTIFACT_TICKET_TOKEN) {
    return {
      ticketToken: __ENV.FUN_BACKEND_ARTIFACT_TICKET_TOKEN,
      routeBearerToken: __ENV.FUN_BACKEND_WARDEN_ROUTE_TOKEN || __ENV.FUN_BACKEND_ARTIFACT_TICKET_TOKEN
    };
  }
  const email = __ENV.FUN_BACKEND_ADMIN_EMAIL;
  const password = __ENV.FUN_BACKEND_ADMIN_PASSWORD;
  if (!email || !password) {
    fail('set FUN_BACKEND_ARTIFACT_TICKET_TOKEN or FUN_BACKEND_ADMIN_EMAIL/FUN_BACKEND_ADMIN_PASSWORD');
  }
  const login = postJson(wirePath('accountLogin'), {
    email,
    password,
    audience: 'fun_backend',
    requested_capabilities: []
  });
  if (login.status !== 200) {
    fail(`admin login failed: ${login.status}`);
  }
  const ticket = postJson(wirePath('authTicketIssue'), {
    session_token: login.json().session_token,
    audience: 'fun_backend',
    requested_capabilities: ['warden_artifact_upload']
  });
  if (ticket.status !== 200) {
    fail(`warden_artifact_upload ticket request failed: ${ticket.status}`);
  }
  return { ticketToken: ticket.json().ticket_token, routeBearerToken: login.json().session_token };
}

function loadWardenManifest(bearerToken) {
  const response = http.get(`${BASE_URL}${wirePath('wardenWireRoutes')}`, {
    headers: { authorization: `Bearer ${bearerToken}` },
    tags: { route: 'warden_route_manifest' }
  });
  if (response.status !== 200) {
    fail(`warden route manifest failed: ${response.status}`);
  }
  return response.json();
}

function postJson(path, body) {
  return http.post(`${BASE_URL}${path}`, JSON.stringify(body), {
    headers: { 'content-type': 'application/json' }
  });
}

function zeroBase64(byteLength) {
  const groups = Math.floor(byteLength / 3);
  const remainder = byteLength % 3;
  let encoded = 'A'.repeat(groups * 4);
  if (remainder === 1) {
    encoded += 'AA==';
  } else if (remainder === 2) {
    encoded += 'AAA=';
  }
  return encoded;
}

function syntheticBase64(byteLength) {
  const prefixBytes = Math.min(12, byteLength - (byteLength % 3));
  if (prefixBytes === 0) {
    return zeroBase64(byteLength);
  }
  return uniqueBase64Prefix(prefixBytes) + zeroBase64(byteLength - prefixBytes);
}

function uniqueBase64Prefix(byteLength) {
  let value = ((Date.now() & 0xffffffff) ^ ((__VU * 2654435761) >>> 0) ^ ((__ITER * 1013904223) >>> 0)) >>> 0;
  let encoded = '';
  for (let offset = 0; offset < byteLength; offset += 3) {
    value = ((value * 1664525 + 1013904223) >>> 0);
    encoded += encode24(value & 0xffffff);
  }
  return encoded;
}

function encode24(value) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  return alphabet[(value >>> 18) & 63]
    + alphabet[(value >>> 12) & 63]
    + alphabet[(value >>> 6) & 63]
    + alphabet[value & 63];
}

function doubleDuration(value) {
  return multiplyDuration(value, 2);
}

function tripleDuration(value) {
  return multiplyDuration(value, 3);
}

function multiplyDuration(value, multiplier) {
  const match = value.match(/^(\d+)(ms|s|m|h)$/);
  if (!match) {
    return value;
  }
  return `${Number(match[1]) * multiplier}${match[2]}`;
}
