import type {
  AuthAudience,
  AuthCapability,
  CapabilityDiscoveryResponse
} from './auth';

export type BackendTicketPurpose =
  | 'warden_list'
  | 'warden_investigate'
  | 'warden_artifact_upload'
  | 'warden_block'
  | 'admin_users_write';

const backendPurposeCapabilities: Record<BackendTicketPurpose, AuthCapability[]> = {
  warden_list: ['warden_read'],
  warden_investigate: ['warden_investigate'],
  warden_artifact_upload: ['warden_artifact_upload'],
  warden_block: ['warden_block'],
  admin_users_write: ['admin_users_write']
};

export function capabilitiesForAudience(
  discovery: CapabilityDiscoveryResponse | null,
  audience: AuthAudience
): AuthCapability[] {
  return (
    discovery?.effective_capabilities_by_audience[audience]?.map(
      (entry) => entry.capability
    ) ?? []
  );
}

export function hasDiscoveredCapability(
  discovery: CapabilityDiscoveryResponse | null,
  capability: AuthCapability,
  audience: AuthAudience = 'fun_backend'
): boolean {
  return capabilitiesForAudience(discovery, audience).includes(capability);
}

export function hasDiscoveredRole(
  discovery: CapabilityDiscoveryResponse | null,
  role: string
): boolean {
  return discovery?.roles.some((entry) => entry.role === role) ?? false;
}

export function ticketCapabilitiesForPurpose(
  purpose: BackendTicketPurpose
): AuthCapability[] {
  return [...backendPurposeCapabilities[purpose]];
}

export function assertDiscoveredCapabilities(
  discovery: CapabilityDiscoveryResponse | null,
  capabilities: AuthCapability[]
): void {
  const effective = new Set(capabilitiesForAudience(discovery, 'fun_backend'));
  const denied = capabilities.find((capability) => !effective.has(capability));
  if (denied) {
    throw new Error('Backend capability is not available for this account.');
  }
}

export function ticketCacheKey(capabilities: AuthCapability[]): string {
  return [...capabilities].sort().join(',');
}
