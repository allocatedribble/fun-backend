import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter, Gauge, Trend } from 'k6/metrics';
import { wirePath, wirePathWithQuery } from './wire-api.js';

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
  const ticketToken = resolveTicketToken();
  const seed = initialList(ticketToken);
  return { ticketToken, seed };
}

export function adminSearch(data) {
  const draw = Math.random();
  if (draw < 0.20) {
    emptyList(data.ticketToken);
  } else if (draw < 0.45) {
    displayNameSearch(data.ticketToken);
  } else if (draw < 0.65) {
    exactEmailSearch(data.ticketToken);
  } else if (draw < 0.85) {
    statusFilter(data.ticketToken);
  } else {
    detailLookup(data.ticketToken, data.seed.subjectId);
  }
  sleep(0.05);
}

function resolveTicketToken() {
  if (__ENV.FUN_BACKEND_WARDEN_TICKET_TOKEN) {
    return __ENV.FUN_BACKEND_WARDEN_TICKET_TOKEN;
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
  return ticket.json().ticket_token;
}

function initialList(ticketToken) {
  const response = getJson(ticketToken, wirePathWithQuery('adminWardenUsersList', { limit: '25' }), { route: 'admin_list_seed' });
  if (response.status !== 200) {
    fail(`initial admin list failed: ${response.status}`);
  }
  const users = response.json().users || [];
  return {
    subjectId: users.length > 0 ? users[0].subject_id : __ENV.FUN_BACKEND_WARDEN_SUBJECT_ID || null
  };
}

function emptyList(ticketToken) {
  const response = getJson(ticketToken, wirePathWithQuery('adminWardenUsersList', { limit: '25' }), { route: 'admin_list_empty' });
  recordList(response);
  emptyListTotal.add(1);
}

function displayNameSearch(ticketToken) {
  const term = __ENV.FUN_BACKEND_WARDEN_DISPLAY_QUERY || 'Perf Operator 9';
  const response = getJson(ticketToken, wirePathWithQuery('adminWardenUsersList', { limit: '25', q: term }), {
    route: 'admin_list_display_search'
  });
  recordList(response);
  displaySearchTotal.add(1);
}

function exactEmailSearch(ticketToken) {
  const email = __ENV.FUN_BACKEND_WARDEN_EMAIL_QUERY || 'perf-operator-500@load.fun.test';
  const response = getJson(ticketToken, wirePathWithQuery('adminWardenUsersList', { limit: '25', q: email }), {
    route: 'admin_list_exact_email'
  });
  recordList(response);
  exactEmailSearchTotal.add(1);
}

function statusFilter(ticketToken) {
  const status = __ENV.FUN_BACKEND_WARDEN_STATUS_QUERY || 'active';
  const response = getJson(ticketToken, wirePathWithQuery('adminWardenUsersList', { limit: '25', status }), {
    route: 'admin_list_status'
  });
  recordList(response);
  statusFilterTotal.add(1);
}

function detailLookup(ticketToken, subjectId) {
  if (!subjectId) {
    emptyList(ticketToken);
    return;
  }
  const response = getJson(ticketToken, wirePath('adminWardenUserDetail', { subject_id: subjectId }), { route: 'admin_detail' });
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

function getJson(ticketToken, path, tags = {}) {
  return http.get(`${BASE_URL}${path}`, {
    headers: { authorization: `Bearer ${ticketToken}` },
    tags
  });
}

function postJson(path, body) {
  return http.post(`${BASE_URL}${path}`, JSON.stringify(body), {
    headers: { 'content-type': 'application/json' }
  });
}
