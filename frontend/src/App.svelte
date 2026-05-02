<script lang="ts">
  type AuthCapability =
    | 'read_entities'
    | 'read_components'
    | 'read_resources'
    | 'read_diagnostics'
    | 'control_runtime'
    | 'mutate_entities'
    | 'apply_scene_patch'
    | 'execute_server_code'
    | 'execute_client_code'
    | 'persist_iteration';

  type AccountProfileSummary = {
    subject: string;
    display_name: string;
    handle: string;
    avatar_url: string;
    authorized: boolean;
    email_redacted?: string;
    email_verified?: boolean;
  };

  type BackendAuthTicket = {
    ticket_id: string;
    audience: string;
    backend_base_url: string;
    subject: string;
    profile: AccountProfileSummary;
    capabilities: AuthCapability[];
    expires_unix_ms: number;
  };

  type AuthResponse = {
    profile: AccountProfileSummary;
    session_token?: string;
    ticket?: BackendAuthTicket;
    expires_unix_ms?: number;
    verification_required: boolean;
    dev_only_verification_token?: string;
  };

  type VerificationResponse = {
    verified: boolean;
    profile: AccountProfileSummary;
  };

  const editorCapabilities: AuthCapability[] = [
    'read_entities',
    'read_components',
    'read_resources',
    'read_diagnostics',
    'control_runtime',
    'mutate_entities',
    'apply_scene_patch'
  ];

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

  $: ticketExpiry = ticket ? new Date(ticket.expires_unix_ms).toLocaleTimeString() : '';

  async function submit(): Promise<void> {
    if (mode === 'verify') {
      await verifyEmail();
      return;
    }
    busy = true;
    error = '';
    notice = '';
    try {
      const response = await fetch(`/api/account/${mode}`, {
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
      const payload = (await response.json()) as AuthResponse & { message?: string };
      if (!response.ok) {
        throw new Error(payload.message ?? 'Account request failed.');
      }
      profile = payload.profile;
      sessionToken = payload.session_token ?? null;
      ticket = payload.ticket ?? null;
      if (payload.dev_only_verification_token) {
        verificationToken = payload.dev_only_verification_token;
      }
      notice = payload.verification_required
        ? 'Email verification is required before login.'
        : 'Backend account session is active.';
      if (payload.verification_required) {
        mode = 'verify';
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
      const response = await fetch('/api/account/verify-email', {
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
      const response = await fetch('/api/auth/ticket', {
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
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ session_token: sessionToken })
      });
    } finally {
      sessionToken = null;
      ticket = null;
      notice = 'Session cleared from memory.';
      busy = false;
    }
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
        <button type="button" on:click={logout} disabled={!sessionToken || busy}>Logout</button>
      </div>
    </form>
  </section>
</main>
