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

let installedWardenWireRoutes = {};

export function installWardenWireRoutes(routes) {
  installedWardenWireRoutes = routes || {};
}

export function wirePath(route, params = {}, wardenRoutes = installedWardenWireRoutes) {
  if (wireRoutes[route]) {
    return fillWirePath(wireRoutes[route], params);
  }
  return wardenWirePath(route, params, wardenRoutes);
}

export function wardenWirePath(route, params = {}, wardenRoutes = installedWardenWireRoutes) {
  const template = wardenRoutes[route];
  if (!template) {
    throw new Error(`Warden wire route ${route} has not been loaded for this account token.`);
  }
  return fillWirePath(template, params);
}

export function wirePathWithQuery(route, query, params = {}, wardenRoutes = installedWardenWireRoutes) {
  const encoded = Object.entries(query)
    .filter((entry) => entry[1] !== undefined && entry[1] !== null && entry[1] !== '')
    .map((entry) => `${encodeURIComponent(entry[0])}=${encodeURIComponent(entry[1])}`)
    .join('&');
  const pathValue = wirePath(route, params, wardenRoutes);
  return encoded ? `${pathValue}?${encoded}` : pathValue;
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
