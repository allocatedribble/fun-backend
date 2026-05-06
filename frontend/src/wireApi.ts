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

const wireRoutes: Record<WireRoute, string> = {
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

type WardenWireRouteMap = Record<WardenWireRoute, string>;

let wardenWireRoutes: Partial<WardenWireRouteMap> = {};

export function installWardenWireRoutes(routes: WardenWireRouteMap): void {
  wardenWireRoutes = routes;
}

export function clearWardenWireRoutes(): void {
  wardenWireRoutes = {};
}

export function hasWardenWireRoutes(): boolean {
  return Object.keys(wardenWireRoutes).length > 0;
}

export function wirePath(route: WireRoute, params: Record<string, string> = {}): string {
  return fillWirePath(wireRoutes[route], params);
}

export function wardenWirePath(
  route: WardenWireRoute,
  params: Record<string, string> = {}
): string {
  const template = wardenWireRoutes[route];
  if (!template) {
    throw new Error('Warden wire API routes have not been loaded.');
  }
  return fillWirePath(template, params);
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
