import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter, Gauge, Rate, Trend } from 'k6/metrics';
import { wirePath } from './wire-api.js';

const BASE_URL = (__ENV.FUN_BACKEND_BASE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const PASSWORD = __ENV.FUN_BACKEND_LOAD_PASSWORD || 'correct horse battery staple';
const USER_COUNT = parseInt(__ENV.FUN_BACKEND_AUTH_USERS || '24', 10);
const AUTH_RATE = parseInt(__ENV.FUN_BACKEND_AUTH_RATE || '20', 10);
const DURATION = __ENV.FUN_BACKEND_AUTH_DURATION || '45s';
const TEST_PREFIX = __ENV.FUN_BACKEND_AUTH_PREFIX || `auth-smoke-${Date.now()}`;

const loginLatency = new Trend('fun_backend_auth_login_latency_ms', true);
const ticketLatency = new Trend('fun_backend_auth_ticket_latency_ms', true);
const registrationLatency = new Trend('fun_backend_auth_registration_latency_ms', true);
const readinessLatency = new Trend('fun_backend_health_ready_latency_ms', true);
const invalidLoginRate = new Rate('fun_backend_auth_invalid_login_rate');
const rateLimitedRate = new Rate('fun_backend_auth_rate_limited_rate');
const registrationRateLimited = new Counter('fun_backend_auth_registration_rate_limited_total');
const passwordQueueWaitMicros = new Gauge('fun_backend_auth_password_queue_wait_micros_total');
const passwordInFlight = new Gauge('fun_backend_auth_password_current_in_flight');
const dbAcquireLatencyMs = new Gauge('fun_backend_db_pool_last_acquire_latency_ms');
const dbActiveConnections = new Gauge('fun_backend_db_pool_active_connections');

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 399 }, 401, 429));

export const options = {
  scenarios: {
    auth_burst: {
      executor: 'constant-arrival-rate',
      exec: 'authBurst',
      rate: AUTH_RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: Math.max(8, Math.ceil(AUTH_RATE * 1.5)),
      maxVUs: Math.max(32, AUTH_RATE * 4)
    },
    readiness_probe: {
      executor: 'constant-arrival-rate',
      exec: 'readinessProbe',
      rate: 1,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: 1,
      maxVUs: 2
    },
    metrics_probe: {
      executor: 'constant-vus',
      exec: 'metricsProbe',
      vus: 1,
      duration: DURATION
    }
  },
  thresholds: {
    fun_backend_health_ready_latency_ms: ['p(95)<250'],
    fun_backend_auth_ticket_latency_ms: ['p(95)<150'],
    fun_backend_auth_login_latency_ms: ['p(95)<2000'],
    fun_backend_auth_rate_limited_rate: ['rate<0.50'],
    http_req_failed: ['rate<0.20']
  }
};

export function setup() {
  const users = [];
  for (let index = 0; index < USER_COUNT; index += 1) {
    users.push(createVerifiedUser(index));
  }
  return { users };
}

export function authBurst(data) {
  const draw = Math.random();
  if (draw < 0.70) {
    loginAction(data.users);
  } else if (draw < 0.90) {
    ticketAction(data.users);
  } else {
    registrationAction();
  }
}

export function readinessProbe() {
  const response = http.get(`${BASE_URL}${wirePath('healthReady')}`, {
    tags: { route: 'health_ready' }
  });
  readinessLatency.add(response.timings.duration);
  check(response, {
    'ready stayed available': (res) => res.status === 200
  });
}

export function metricsProbe() {
  const response = http.get(`${BASE_URL}/metrics`, { tags: { route: 'metrics' } });
  if (response.status === 200) {
    passwordQueueWaitMicros.add(metricValue(response.body, 'fun_backend_auth_password_queue_wait_micros_total'));
    passwordInFlight.add(metricValue(response.body, 'fun_backend_auth_password_current_in_flight'));
    dbAcquireLatencyMs.add(metricValue(response.body, 'fun_backend_db_pool_last_acquire_latency_ms'));
    dbActiveConnections.add(metricValue(response.body, 'fun_backend_db_pool_active_connections'));
  }
  sleep(5);
}

function createVerifiedUser(index) {
  const email = `${TEST_PREFIX}-${index}@load.fun.test`;
  const registration = postJson(wirePath('accountRegister'), {
    email,
    password: PASSWORD,
    display_name: `Load User ${index}`,
    audience: 'fun_backend',
    requested_capabilities: []
  });
  if (registration.status !== 200) {
    fail(`registration setup failed for ${index}: ${registration.status}`);
  }
  const payload = registration.json();
  if (!payload.dev_only_verification_token) {
    fail('auth-smoke setup requires FUN_BACKEND_DEV_RETURN_VERIFICATION_TOKEN=1 on a loopback dev server');
  }
  const verification = postJson(wirePath('accountVerifyEmail'), {
    token: payload.dev_only_verification_token
  });
  if (verification.status !== 200) {
    fail(`verification setup failed for ${index}: ${verification.status}`);
  }
  return { email, password: PASSWORD };
}

function loginAction(users) {
  const user = users[randomIndex(users.length)];
  const invalid = Math.random() < 0.15;
  const response = postJson(wirePath('accountLogin'), {
    email: user.email,
    password: invalid ? `${user.password}-invalid` : user.password,
    audience: 'fun_backend',
    requested_capabilities: []
  }, { route: invalid ? 'login_invalid' : 'login' });
  loginLatency.add(response.timings.duration);
  invalidLoginRate.add(invalid);
  rateLimitedRate.add(response.status === 429);
  check(response, {
    'login returned expected status': (res) => invalid ? res.status === 401 || res.status === 429 : res.status === 200 || res.status === 429
  });
}

function ticketAction(users) {
  const user = users[randomIndex(users.length)];
  const login = postJson(wirePath('accountLogin'), {
    email: user.email,
    password: user.password,
    audience: 'fun_backend',
    requested_capabilities: []
  }, { route: 'ticket_login' });
  if (login.status !== 200) {
    rateLimitedRate.add(login.status === 429);
    return;
  }
  const sessionToken = login.json().session_token;
  const response = postJson(wirePath('authTicketIssue'), {
    session_token: sessionToken,
    audience: 'fun_backend',
    requested_capabilities: []
  }, { route: 'ticket' });
  ticketLatency.add(response.timings.duration);
  rateLimitedRate.add(response.status === 429);
  check(response, {
    'ticket returned expected status': (res) => res.status === 200 || res.status === 429
  });
}

function registrationAction() {
  const unique = `${TEST_PREFIX}-burst-${__VU}-${__ITER}-${Date.now()}`;
  const response = postJson(wirePath('accountRegister'), {
    email: `${unique}@load.fun.test`,
    password: PASSWORD,
    display_name: 'Burst Registration',
    audience: 'fun_backend',
    requested_capabilities: []
  }, { route: 'register' });
  registrationLatency.add(response.timings.duration);
  rateLimitedRate.add(response.status === 429);
  if (response.status === 429) {
    registrationRateLimited.add(1);
  }
  check(response, {
    'registration returned expected status': (res) => res.status === 200 || res.status === 429
  });
}

function postJson(path, body, tags = {}) {
  return http.post(`${BASE_URL}${path}`, JSON.stringify(body), {
    headers: { 'content-type': 'application/json' },
    tags
  });
}

function randomIndex(length) {
  return Math.floor(Math.random() * length);
}

function metricValue(body, name) {
  const pattern = new RegExp(`^${name}(?:\\{[^}]*\\})?\\s+([0-9.eE+-]+)$`, 'm');
  const match = body.match(pattern);
  return match ? Number(match[1]) : 0;
}
