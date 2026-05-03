<script lang="ts">
  import { onMount } from 'svelte';
  import { listWardenUsers, type WardenUserListItem } from '../api';
  import type { BackendAuthTicket } from '../auth';

  export let ticket: BackendAuthTicket;
  export let onSelect: (subjectId: string) => void = () => {};

  let q = '';
  let status = '';
  let deviceStatus = '';
  let rows: WardenUserListItem[] = [];
  let busy = false;
  let error = '';

  onMount(() => {
    void search();
  });

  async function search(): Promise<void> {
    busy = true;
    error = '';
    const query: Record<string, string> = { limit: '25' };
    if (q.trim()) query.q = q.trim();
    if (status) query.status = status;
    if (deviceStatus) query.device_status = deviceStatus;
    try {
      rows = (await listWardenUsers(ticket, query)).users;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }
</script>

<section class="warden-panel">
  <header class="panel-heading">
    <h2>Users</h2>
    <button type="button" on:click={search} disabled={busy}>{busy ? 'Searching' : 'Search'}</button>
  </header>

  <form class="filter-grid" on:submit|preventDefault={search}>
    <label>
      <span>Search</span>
      <input bind:value={q} placeholder="handle, name, subject" />
    </label>
    <label>
      <span>Status</span>
      <select bind:value={status}>
        <option value="">Any</option>
        <option value="active">Active</option>
        <option value="warden_blocked">Warden blocked</option>
        <option value="disabled">Disabled</option>
      </select>
    </label>
    <label>
      <span>Device</span>
      <select bind:value={deviceStatus}>
        <option value="">Any</option>
        <option value="active">Active</option>
        <option value="watch">Watch</option>
        <option value="quarantined">Quarantined</option>
        <option value="blocked">Blocked</option>
      </select>
    </label>
  </form>

  {#if error}
    <p class="error">{error}</p>
  {/if}

  <div class="user-list">
    {#each rows as user}
      <button type="button" class="search-row" on:click={() => onSelect(user.subject_id)}>
        <span>
          <strong>{user.display_name}</strong>
          <small>{user.handle}</small>
        </span>
        <span>{user.status}</span>
        <span>{user.open_flag_count} flags</span>
        <span>{user.linked_device_count} devices</span>
      </button>
    {:else}
      <p class="empty">No users</p>
    {/each}
  </div>
</section>
