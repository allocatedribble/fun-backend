<script lang="ts">
  import {
    getCapabilityDiscovery,
    isUpdateRequiredError,
    loadWardenWireRoutes,
    requestBackendTicket
  } from './api';
  import {
    assertDiscoveredCapabilities,
    hasDiscoveredCapability,
    hasDiscoveredRole,
    ticketCacheKey,
    ticketCapabilitiesForPurpose,
    type BackendTicketPurpose
  } from './capabilities';
  import { clearWardenWireRoutes, wirePath } from './wireApi';
  import {
    editorCapabilities,
    type AccountProfileSummary,
    type AuthResponse,
    type AuthCapability,
    type BackendAuthTicket,
    type CapabilityDiscoveryResponse,
    type RegistrationResponse,
    type VerificationResponse
  } from './auth';
  import AdminWarden from './routes/AdminWarden.svelte';

  let email = 'operator@fun.local';
  let password = '';
  let displayName = 'Fun Operator';
  let verificationToken = '';
  let mode: 'login' | 'register' | 'verify' = 'login';
  let busy = false;
  let error = '';
  let notice = '';
  let sessionToken: string | null = null;
  let profile: AccountProfileSummary | null = null;
  let ticket: BackendAuthTicket | null = null;
  let backendTicket: BackendAuthTicket | null = null;
  let backendTicketCache: Record<string, BackendAuthTicket> = {};
  let capabilityDiscovery: CapabilityDiscoveryResponse | null = null;
  let backendTicketNotice = '';
  let wardenWireRoutesLoaded = false;

  $: ticketExpiry = ticket ? new Date(ticket.expires_unix_ms).toLocaleTimeString() : '';
  $: backendTicketExpiry = backendTicket
    ? new Date(backendTicket.expires_unix_ms).toLocaleTimeString()
    : '';
  $: showAdminWarden =
    hasDiscoveredRole(capabilityDiscovery, 'developer') &&
    hasDiscoveredCapability(capabilityDiscovery, 'warden_read') &&
    backendTicket !== null &&
    wardenWireRoutesLoaded;

  async function submit(): Promise<void> {
    if (mode === 'verify') {
      await verifyEmail();
      return;
    }
    busy = true;
    error = '';
    notice = '';
    try {
      const route = mode === 'register' ? 'accountRegister' : 'accountLogin';
      const response = await fetch(wirePath(route), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email,
          password,
          display_name: mode === 'register' ? displayName : undefined,
          audience: 'fun_editor',
          requested_capabilities: editorCapabilities
        })
      });
      const payload = (await response.json()) as (AuthResponse | RegistrationResponse) & {
        message?: string;
      };
      if (!response.ok) {
        throw new Error(payload.message ?? 'Account request failed.');
      }
      if (mode === 'register') {
        const registration = payload as RegistrationResponse;
        profile = null;
        sessionToken = null;
        ticket = null;
        backendTicket = null;
        backendTicketCache = {};
        capabilityDiscovery = null;
        wardenWireRoutesLoaded = false;
        clearWardenWireRoutes();
        if (registration.dev_only_verification_token) {
          verificationToken = registration.dev_only_verification_token;
        }
        notice = registration.message;
        if (registration.verification_required) {
          mode = 'verify';
        }
        return;
      }

      const auth = payload as AuthResponse;
      profile = auth.profile;
      sessionToken = auth.session_token ?? null;
      ticket = auth.ticket ?? null;
      backendTicket = null;
      backendTicketCache = {};
      capabilityDiscovery = null;
      wardenWireRoutesLoaded = false;
      clearWardenWireRoutes();
      if (auth.dev_only_verification_token) {
        verificationToken = auth.dev_only_verification_token;
      }
      notice = auth.verification_required
        ? 'Email verification is required before login.'
        : 'Backend account session is active.';
      if (auth.verification_required) {
        mode = 'verify';
      } else if (sessionToken) {
        await refreshBackendTicket(false);
      }
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      password = '';
      busy = false;
    }
  }

  async function verifyEmail(): Promise<void> {
    busy = true;
    error = '';
    notice = '';
    try {
      const response = await fetch(wirePath('accountVerifyEmail'), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: verificationToken })
      });
      const payload = (await response.json()) as VerificationResponse & { message?: string };
      if (!response.ok) {
        throw new Error(payload.message ?? 'Verification failed.');
      }
      profile = payload.profile;
      notice = 'Email verified. Login can now issue scoped tickets.';
      mode = 'login';
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }

  async function refreshTicket(): Promise<void> {
    if (!sessionToken) return;
    busy = true;
    error = '';
    notice = '';
    try {
      const response = await fetch(wirePath('authTicketIssue'), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          session_token: sessionToken,
          audience: 'fun_editor',
          requested_capabilities: editorCapabilities
        })
      });
      const payload = (await response.json()) as BackendAuthTicket & { message?: string };
      if (!response.ok) {
        throw new Error(payload.message ?? 'Ticket refresh failed.');
      }
      ticket = payload;
      profile = payload.profile;
      notice = 'Scoped ticket refreshed.';
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }

  async function logout(): Promise<void> {
    if (!sessionToken) return;
    busy = true;
    error = '';
    try {
      await fetch(wirePath('authLogout'), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ session_token: sessionToken })
      });
    } finally {
      sessionToken = null;
      ticket = null;
      backendTicket = null;
      backendTicketCache = {};
      capabilityDiscovery = null;
      wardenWireRoutesLoaded = false;
      clearWardenWireRoutes();
      notice = 'Session cleared from memory.';
      busy = false;
    }
  }

  async function refreshBackendTicket(showErrors = true): Promise<void> {
    if (!sessionToken) return;
    busy = true;
    if (showErrors) {
      error = '';
    }
    backendTicketNotice = '';
    try {
      capabilityDiscovery = await getCapabilityDiscovery(sessionToken);
      if (
        !hasDiscoveredRole(capabilityDiscovery, 'developer') ||
        !hasDiscoveredCapability(capabilityDiscovery, 'warden_read')
      ) {
        backendTicket = null;
        backendTicketCache = {};
        wardenWireRoutesLoaded = false;
        clearWardenWireRoutes();
        if (showErrors) {
          error = 'Backend Warden access currently requires the developer role.';
        }
        return;
      }
      await loadWardenWireRoutes(sessionToken);
      wardenWireRoutesLoaded = true;
      backendTicket = await requestScopedBackendTicket('warden_list');
      backendTicketNotice = 'Backend Warden ticket active.';
    } catch (caught) {
      backendTicket = null;
      wardenWireRoutesLoaded = false;
      clearWardenWireRoutes();
      backendTicketNotice = '';
      if (showErrors) {
        error = isUpdateRequiredError(caught)
          ? 'Client update is required before protected Warden access.'
          : caught instanceof Error ? caught.message : String(caught);
      }
    } finally {
      busy = false;
    }
  }

  async function requestScopedBackendTicket(
    purpose: BackendTicketPurpose
  ): Promise<BackendAuthTicket> {
    if (!sessionToken) {
      throw new Error('Backend session is not active.');
    }
    const capabilities = ticketCapabilitiesForPurpose(purpose);
    assertDiscoveredCapabilities(capabilityDiscovery, capabilities);
    return requestBackendTicketForCapabilities(sessionToken, capabilities);
  }

  async function requestBackendTicketForCapabilities(
    token: string,
    capabilities: AuthCapability[]
  ): Promise<BackendAuthTicket> {
    const key = ticketCacheKey(capabilities);
    const cached = backendTicketCache[key];
    if (cached && cached.expires_unix_ms > Date.now() + 30_000) {
      return cached;
    }
    const issued = await requestBackendTicket(token, capabilities);
    backendTicketCache = { ...backendTicketCache, [key]: issued };
    return issued;
  }
</script>

<main class="account-page">
  <section class="account-shell">
    <div class="account-copy">
      <span>Fun Backend</span>
      <h1>Account access</h1>
      <p>Local PostgreSQL-backed account registration, verification, session login, and scoped editor tickets.</p>
    </div>

    <form class="account-card" on:submit|preventDefault={submit}>
      <div class="mode-row" aria-label="Account mode">
        <button class:active={mode === 'login'} type="button" on:click={() => (mode = 'login')}>Login</button>
        <button class:active={mode === 'register'} type="button" on:click={() => (mode = 'register')}>Register</button>
        <button class:active={mode === 'verify'} type="button" on:click={() => (mode = 'verify')}>Verify</button>
      </div>

      {#if mode === 'register'}
        <label>
          <span>Display name</span>
          <input bind:value={displayName} autocomplete="name" maxlength="64" />
        </label>
      {/if}

      {#if mode !== 'verify'}
        <label>
          <span>Email</span>
          <input bind:value={email} type="email" autocomplete="username" />
        </label>

        <label>
          <span>Password</span>
          <input
            bind:value={password}
            type="password"
            autocomplete={mode === 'register' ? 'new-password' : 'current-password'}
          />
        </label>
      {:else}
        <label>
          <span>Verification token</span>
          <input bind:value={verificationToken} autocomplete="one-time-code" />
        </label>
      {/if}

      <button class="submit" type="submit" disabled={busy}>{busy ? 'Working' : mode === 'verify' ? 'Verify email' : 'Continue'}</button>

      {#if error}
        <p class="error">{error}</p>
      {/if}

      {#if notice}
        <p class="notice">{notice}</p>
      {/if}

      {#if profile}
        <section class="profile-card">
          <img src={profile.avatar_url} alt="" />
          <div>
            <strong>{profile.display_name}</strong>
            <span>{profile.handle}</span>
            {#if profile.email_redacted}
              <small>{profile.email_redacted}</small>
            {/if}
          </div>
        </section>
      {/if}

      {#if ticket}
        <section class="ticket-card">
          <div>
            <span>{ticket.audience}</span>
            <strong>Expires {ticketExpiry}</strong>
          </div>
          <ul>
            {#each ticket.capabilities as capability}
              <li>{capability}</li>
            {/each}
          </ul>
        </section>
      {/if}

      <div class="session-actions">
        <button type="button" on:click={refreshTicket} disabled={!sessionToken || busy}>Refresh ticket</button>
        <button type="button" on:click={() => refreshBackendTicket(true)} disabled={!sessionToken || busy}>Backend ticket</button>
        <button type="button" on:click={logout} disabled={!sessionToken || busy}>Logout</button>
      </div>

      {#if backendTicket}
        <section class="ticket-card">
          <div>
            <span>{backendTicket.audience}</span>
            <strong>Expires {backendTicketExpiry}</strong>
          </div>
          <ul>
            {#each backendTicket.capabilities as capability}
              <li>{capability}</li>
            {/each}
          </ul>
        </section>
      {/if}

      {#if backendTicketNotice}
        <p class="notice">{backendTicketNotice}</p>
      {/if}
    </form>
  </section>

  {#if showAdminWarden}
    <AdminWarden
      capabilities={capabilityDiscovery}
      ticket={backendTicket}
      getTicket={requestScopedBackendTicket}
    />
  {/if}
</main>
