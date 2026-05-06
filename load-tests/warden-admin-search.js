import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter, Gauge, Trend } from 'k6/metrics';
import { wirePath, wireRequest, wireRequestWithQuery } from './wire-api.js';

const BASE_URL = (__ENV.FUN_BACKEND_BASE_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
const DURATION = __ENV.FUN_BACKEND_WARDEN_SEARCH_DURATION || '45s';
const SEARCH_RATE = parseInt(__ENV.FUN_BACKEND_WARDEN_SEARCH_RATE || '8', 10);

const listLatency = new Trend('fun_backend_warden_admin_list_latency_ms', true);
const detailLatency = new Trend('fun_backend_warden_admin_detail_latency_ms', true);
const searchResultCount = new Gauge('fun_backend_warden_admin_result_count');
const emptyListTotal = new Counter('fun_backend_warden_admin_empty_list_total');
const displaySearchTotal = new Counter('fun_backend_warden_admin_display_search_total');
const exactEmailSearchTotal = new Counter('fun_backend_warden_admin_exact_email_search_total');
const statusFilterTotal = new Counter('fun_backend_warden_admin_status_filter_total');

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 399 }, 429));

export const options = {
  scenarios: {
    admin_search: {
      executor: 'constant-arrival-rate',
      exec: 'adminSearch',
      rate: SEARCH_RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: Math.max(4, SEARCH_RATE),
      maxVUs: Math.max(16, SEARCH_RATE * 4)
    }
  },
  thresholds: {
    fun_backend_warden_admin_list_latency_ms: ['p(95)<250'],
    fun_backend_warden_admin_detail_latency_ms: ['p(95)<250'],
    http_req_failed: ['rate<0.05']
  }
};

export function setup() {
  const auth = resolveTicketToken();
  const manifest = loadWardenManifest(auth.routeBearerToken);
  const seed = initialList(auth.ticketToken, manifest);
  return { ticketToken: auth.ticketToken, manifest, seed };
}

export function adminSearch(data) {
  const draw = Math.random();
  if (draw < 0.20) {
    emptyList(data.ticketToken, data.manifest);
  } else if (draw < 0.45) {
    displayNameSearch(data.ticketToken, data.manifest);
  } else if (draw < 0.65) {
    exactEmailSearch(data.ticketToken, data.manifest);
  } else if (draw < 0.85) {
    statusFilter(data.ticketToken, data.manifest);
  } else {
    detailLookup(data.ticketToken, data.manifest, data.seed.subjectId);
  }
  sleep(0.05);
}

function resolveTicketToken() {
  if (__ENV.FUN_BACKEND_WARDEN_TICKET_TOKEN) {
    return {
      ticketToken: __ENV.FUN_BACKEND_WARDEN_TICKET_TOKEN,
      routeBearerToken: __ENV.FUN_BACKEND_WARDEN_ROUTE_TOKEN || __ENV.FUN_BACKEND_WARDEN_TICKET_TOKEN
    };
  }
  const email = __ENV.FUN_BACKEND_ADMIN_EMAIL;
  const password = __ENV.FUN_BACKEND_ADMIN_PASSWORD;
  if (!email || !password) {
    fail('set FUN_BACKEND_WARDEN_TICKET_TOKEN or FUN_BACKEND_ADMIN_EMAIL/FUN_BACKEND_ADMIN_PASSWORD');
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
    requested_capabilities: ['warden_read']
  });
  if (ticket.status !== 200) {
    fail(`warden_read ticket request failed: ${ticket.status}`);
  }
  return { ticketToken: ticket.json().ticket_token, routeBearerToken: login.json().session_token };
}

function loadWardenManifest(bearerToken) {
  const response = getJson(bearerToken, wirePath('wardenWireRoutes'), { route: 'warden_route_manifest' });
  if (response.status !== 200) {
    fail(`warden route manifest failed: ${response.status}`);
  }
  return response.json();
}

function initialList(ticketToken, manifest) {
  const response = getJson(ticketToken, wireRequestWithQuery('adminWardenUsersList', { limit: '25' }, {}, manifest), { route: 'admin_list_seed' });
  if (response.status !== 200) {
    fail(`initial admin list failed: ${response.status}`);
  }
  const users = response.json().users || [];
  return {
    subjectId: users.length > 0 ? users[0].subject_id : __ENV.FUN_BACKEND_WARDEN_SUBJECT_ID || null
  };
}

function emptyList(ticketToken, manifest) {
  const response = getJson(ticketToken, wireRequestWithQuery('adminWardenUsersList', { limit: '25' }, {}, manifest), { route: 'admin_list_empty' });
  recordList(response);
  emptyListTotal.add(1);
}

function displayNameSearch(ticketToken, manifest) {
  const term = __ENV.FUN_BACKEND_WARDEN_DISPLAY_QUERY || 'Perf Operator 9';
  const response = getJson(ticketToken, wireRequestWithQuery('adminWardenUsersList', { limit: '25', q: term }, {}, manifest), {
    route: 'admin_list_display_search'
  });
  recordList(response);
  displaySearchTotal.add(1);
}

function exactEmailSearch(ticketToken, manifest) {
  const email = __ENV.FUN_BACKEND_WARDEN_EMAIL_QUERY || 'perf-operator-500@load.fun.test';
  const response = getJson(ticketToken, wireRequestWithQuery('adminWardenUsersList', { limit: '25', q: email }, {}, manifest), {
    route: 'admin_list_exact_email'
  });
  recordList(response);
  exactEmailSearchTotal.add(1);
}

function statusFilter(ticketToken, manifest) {
  const status = __ENV.FUN_BACKEND_WARDEN_STATUS_QUERY || 'active';
  const response = getJson(ticketToken, wireRequestWithQuery('adminWardenUsersList', { limit: '25', status }, {}, manifest), {
    route: 'admin_list_status'
  });
  recordList(response);
  statusFilterTotal.add(1);
}

function detailLookup(ticketToken, manifest, subjectId) {
  if (!subjectId) {
    emptyList(ticketToken, manifest);
    return;
  }
  const response = getJson(ticketToken, wireRequest('adminWardenUserDetail', { subject_id: subjectId }, manifest), { route: 'admin_detail' });
  detailLatency.add(response.timings.duration);
  check(response, {
    'detail returned OK': (res) => res.status === 200
  });
}

function recordList(response) {
  listLatency.add(response.timings.duration);
  if (response.status === 200) {
    searchResultCount.add((response.json().users || []).length);
  }
  check(response, {
    'list returned OK': (res) => res.status === 200
  });
}

function getJson(ticketToken, request, tags = {}) {
  const resolved = typeof request === 'string' ? { path: request, headers: {} } : request;
  return http.get(`${BASE_URL}${resolved.path}`, {
    headers: { authorization: `Bearer ${ticketToken}`, ...resolved.headers },
    tags
  });
}

function postJson(path, body) {
  return http.post(`${BASE_URL}${path}`, JSON.stringify(body), {
    headers: { 'content-type': 'application/json' }
  });
}
