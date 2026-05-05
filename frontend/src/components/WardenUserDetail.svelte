<script lang="ts">
  import { getWardenUser, blockWardenAccount, type WardenUserDetail } from '../api';
  import { hasDiscoveredCapability, type BackendTicketPurpose } from '../capabilities';
  import type { BackendAuthTicket, CapabilityDiscoveryResponse } from '../auth';
  import WardenBlockDialog from './WardenBlockDialog.svelte';
  import WardenFlagsTable from './WardenFlagsTable.svelte';

  type WardenBlockDialogPayload = {
    reasonClass: string;
    clearAccountFlags: boolean;
    notes: string;
  };

  export let ticket: BackendAuthTicket;
  export let capabilities: CapabilityDiscoveryResponse | null = null;
  export let getTicket: (purpose: BackendTicketPurpose) => Promise<BackendAuthTicket>;
  export let subjectId = '';
  export let onDeviceSelect: (deviceSubjectId: string) => void = () => {};

  let detail: WardenUserDetail | null = null;
  let loadedSubjectId = '';
  let busy = false;
  let actionBusy = false;
  let error = '';
  let notice = '';
  let blockDialogOpen = false;

  $: canInvestigate = hasDiscoveredCapability(capabilities, 'warden_investigate');
  $: canBlockAccount = hasDiscoveredCapability(capabilities, 'admin_users_write');
  $: if (subjectId && subjectId !== loadedSubjectId && !busy) {
    void load();
  }

  async function load(): Promise<void> {
    if (!subjectId) return;
    busy = true;
    error = '';
    try {
      detail = await getWardenUser(ticket, subjectId);
      loadedSubjectId = subjectId;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }

  async function confirmBlock(payload: WardenBlockDialogPayload): Promise<void> {
    if (!detail) return;
    actionBusy = true;
    error = '';
    try {
      const actionTicket = await getTicket('admin_users_write');
      const result = await blockWardenAccount(actionTicket, detail.subject_id, payload.reasonClass);
      notice = `${result.sessions_revoked} sessions and ${result.tickets_revoked} tickets revoked.`;
      blockDialogOpen = false;
      await load();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      actionBusy = false;
    }
  }
</script>

<section class="warden-panel detail-panel">
  <header class="panel-heading">
    <h2>User Detail</h2>
    <button type="button" on:click={load} disabled={!subjectId || busy}>{busy ? 'Loading' : 'Refresh'}</button>
  </header>

  {#if error}
    <p class="error">{error}</p>
  {/if}
  {#if notice}
    <p class="notice">{notice}</p>
  {/if}

  {#if detail}
    <div class="identity-grid">
      <div>
        <span>Display</span>
        <strong>{detail.display_name}</strong>
      </div>
      <div>
        <span>Handle</span>
        <strong>{detail.handle}</strong>
      </div>
      <div>
        <span>Status</span>
        <strong>{detail.status}</strong>
      </div>
      <div>
        <span>Subject</span>
        <strong>{detail.subject_id}</strong>
      </div>
    </div>

    <div class="action-bar">
      {#if canBlockAccount}
        <button class="danger" type="button" on:click={() => (blockDialogOpen = true)}>
          Block account
        </button>
      {/if}
    </div>

    <section class="subsection">
      <h3>Linked Devices</h3>
      <div class="device-list">
        {#each detail.linked_devices as device}
          <button type="button" class="device-row" on:click={() => onDeviceSelect(device.id)}>
            <span>
              <strong>{device.id}</strong>
              <small>{device.digest_prefix}</small>
            </span>
            <span>{device.status}</span>
            <span>{device.confidence_score}</span>
            <span>{device.last_decision ?? 'none'}</span>
          </button>
        {:else}
          <p class="empty">No linked devices</p>
        {/each}
      </div>
    </section>

    <WardenFlagsTable
      {getTicket}
      flags={detail.flags}
      {canInvestigate}
      onChanged={load}
    />

    <section class="subsection">
      <h3>Recent Decisions</h3>
      <div class="decision-list">
        {#each detail.recent_attestations as attestation}
          <div class="decision-row">
            <span>{attestation.decision}</span>
            <strong>{attestation.reason_class}</strong>
            <small>{new Date(attestation.created_at).toLocaleString()}</small>
          </div>
        {:else}
          <p class="empty">No attestations</p>
        {/each}
      </div>
    </section>

    <section class="subsection">
      <h3>Audit</h3>
      <div class="decision-list">
        {#each detail.audit_trail as event}
          <div class="decision-row">
            <span>{event.action}</span>
            <strong>{event.request_id ?? 'no request'}</strong>
            <small>{new Date(event.created_at).toLocaleString()}</small>
          </div>
        {:else}
          <p class="empty">No audit events</p>
        {/each}
      </div>
    </section>

    <WardenBlockDialog
      open={blockDialogOpen}
      title="Block account"
      confirmation="block_account"
      actionLabel="Block"
      busy={actionBusy}
      affectedCount={1}
      onCancel={() => (blockDialogOpen = false)}
      onConfirm={confirmBlock}
    />
  {:else}
    <p class="empty">No user selected</p>
  {/if}
</section>
