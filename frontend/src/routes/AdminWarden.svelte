<script lang="ts">
  import WardenArtifactUpload from '../components/WardenArtifactUpload.svelte';
  import WardenDevicePanel from '../components/WardenDevicePanel.svelte';
  import WardenUserDetail from '../components/WardenUserDetail.svelte';
  import WardenUserSearch from '../components/WardenUserSearch.svelte';
  import { hasCapability, hasWardenAdminAccess, type BackendAuthTicket } from '../auth';

  export let ticket: BackendAuthTicket | null = null;

  let selectedUserSubject = '';
  let selectedDeviceSubject = '';
  let tab: 'users' | 'artifacts' = 'users';

  $: canShow = hasWardenAdminAccess(ticket);
  $: canUploadArtifacts = hasCapability(ticket, 'warden_artifact_upload');

  function selectUser(subjectId: string): void {
    selectedUserSubject = subjectId;
    tab = 'users';
  }

  function selectDevice(deviceSubjectId: string): void {
    selectedDeviceSubject = deviceSubjectId;
    tab = 'users';
  }
</script>

{#if canShow && ticket}
  <section class="admin-warden">
    <header class="admin-heading">
      <div>
        <span>Admin Warden</span>
        <h1>Warden operations</h1>
      </div>
      <div class="admin-tabs">
        <button class:active={tab === 'users'} type="button" on:click={() => (tab = 'users')}>Users</button>
        {#if canUploadArtifacts}
          <button class:active={tab === 'artifacts'} type="button" on:click={() => (tab = 'artifacts')}>Artifacts</button>
        {/if}
      </div>
    </header>

    {#if tab === 'users'}
      <div class="warden-grid">
        <WardenUserSearch {ticket} onSelect={selectUser} />
        <WardenUserDetail
          {ticket}
          subjectId={selectedUserSubject}
          onDeviceSelect={selectDevice}
        />
        <WardenDevicePanel
          {ticket}
          deviceSubjectId={selectedDeviceSubject}
          onAccountSelect={selectUser}
        />
      </div>
    {:else if canUploadArtifacts}
      <WardenArtifactUpload {ticket} />
    {/if}
  </section>
{/if}
