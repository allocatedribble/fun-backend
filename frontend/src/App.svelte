<script lang="ts">
  type Profile = {
    id: string;
    email: string;
    display_name: string;
    handle: string;
    avatar_url: string;
  };

  type AuthResponse = {
    profile: Profile;
    session_token: string;
    ticket: {
      ticket_id: string;
      audience: string;
      expires_unix_ms: number;
    };
  };

  let email = 'operator@fun.local';
  let password = '';
  let displayName = 'Fun Operator';
  let mode: 'login' | 'register' = 'login';
  let busy = false;
  let error = '';
  let auth: AuthResponse | null = null;

  async function submit(): Promise<void> {
    busy = true;
    error = '';
    try {
      const response = await fetch(`/api/account/${mode}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email,
          password,
          display_name: mode === 'register' ? displayName : undefined
        })
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.message ?? 'Account request failed.');
      }
      auth = payload;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }
</script>

<main class="account-page">
  <section class="account-shell">
    <div class="account-copy">
      <span>Fun Backend</span>
      <h1>Account ticket access</h1>
      <p>Sign in or register a local account to create a short-lived ticket for launcher and editor services.</p>
    </div>

    <form class="account-card" on:submit|preventDefault={submit}>
      <div class="mode-row">
        <button class:active={mode === 'login'} type="button" on:click={() => (mode = 'login')}>Login</button>
        <button class:active={mode === 'register'} type="button" on:click={() => (mode = 'register')}>Register</button>
      </div>

      {#if mode === 'register'}
        <label>
          <span>Display name</span>
          <input bind:value={displayName} autocomplete="name" />
        </label>
      {/if}

      <label>
        <span>Email</span>
        <input bind:value={email} type="email" autocomplete="username" />
      </label>

      <label>
        <span>Password</span>
        <input bind:value={password} type="password" autocomplete="current-password" />
      </label>

      <button class="submit" type="submit" disabled={busy}>{busy ? 'Working' : 'Request ticket'}</button>

      {#if error}
        <p class="error">{error}</p>
      {/if}

      {#if auth}
        <section class="profile-card">
          <img src={auth.profile.avatar_url} alt="" />
          <div>
            <strong>{auth.profile.display_name}</strong>
            <span>{auth.profile.handle}</span>
            <small>{auth.ticket.ticket_id}</small>
          </div>
        </section>
      {/if}
    </form>
  </section>
</main>
