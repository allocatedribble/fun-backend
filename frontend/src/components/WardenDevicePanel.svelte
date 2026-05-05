<script lang="ts">
  import {
    blockWardenDevice,
    getWardenDevice,
    requestWardenDeviceUnblock,
    unblockWardenDevice,
    type WardenDeviceDetail
  } from '../api';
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
  export let deviceSubjectId = '';
  export let onAccountSelect: (subjectId: string) => void = () => {};

  let detail: WardenDeviceDetail | null = null;
  let loadedDeviceSubjectId = '';
  let busy = false;
  let actionBusy = false;
  let error = '';
  let notice = '';
  let dialog: 'block' | 'unblock' | 'request_unblock' | null = null;

  $: canInvestigate = hasDiscoveredCapability(capabilities, 'warden_investigate');
  $: canBlock = hasDiscoveredCapability(capabilities, 'warden_block');
  $: canAdminUnblock = hasDiscoveredCapability(capabilities, 'admin_users_write');
  $: if (deviceSubjectId && deviceSubjectId !== loadedDeviceSubjectId && !busy) {
    void load();
  }

  async function load(): Promise<void> {
    if (!deviceSubjectId) return;
    busy = true;
    error = '';
    try {
      detail = await getWardenDevice(ticket, deviceSubjectId);
      loadedDeviceSubjectId = deviceSubjectId;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }

  async function confirmDialog(payload: WardenBlockDialogPayload): Promise<void> {
    if (!detail || !dialog) return;
    actionBusy = true;
    error = '';
    try {
      if (dialog === 'block') {
        const actionTicket = await getTicket('warden_block');
        const result = await blockWardenDevice(actionTicket, detail.id, payload.reasonClass);
        notice = `${result.linked_account_count} linked accounts, ${result.sessions_revoked} sessions, ${result.tickets_revoked} tickets.`;
      } else if (dialog === 'unblock') {
        const actionTicket = await getTicket('admin_users_write');
        const result = await unblockWardenDevice(
          actionTicket,
          detail.id,
          payload.reasonClass,
          payload.clearAccountFlags
        );
        notice = `${result.linked_account_count} linked accounts, ${result.account_statuses_restored} account statuses restored.`;
      } else {
        const actionTicket = await getTicket('warden_investigate');
        await requestWardenDeviceUnblock(
          actionTicket,
          detail.id,
          payload.reasonClass,
          payload.notes
        );
        notice = 'Unblock request recorded.';
      }
      dialog = null;
      await load();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      actionBusy = false;
    }
  }

  function dialogTitle(): string {
    if (dialog === 'block') return 'Block device subject';
    if (dialog === 'unblock') return 'Unblock device subject';
    return 'Request unblock';
  }

  function dialogConfirmation(): string {
    if (dialog === 'block') return 'block_device_subject';
    if (dialog === 'unblock') return 'unblock_device_subject';
    return 'request_unblock';
  }
</script>

<section class="warden-panel detail-panel">
  <header class="panel-heading">
    <h2>Device Detail</h2>
    <button type="button" on:click={load} disabled={!deviceSubjectId || busy}>
      {busy ? 'Loading' : 'Refresh'}
    </button>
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
        <span>Subject</span>
        <strong>{detail.id}</strong>
      </div>
      <div>
        <span>Digest</span>
        <strong>{detail.digest_prefix}</strong>
      </div>
      <div>
        <span>Status</span>
        <strong>{detail.status}</strong>
      </div>
      <div>
        <span>Confidence</span>
        <strong>{detail.confidence_score}</strong>
      </div>
    </div>

    <div class="signal-counts">
      <span><strong>{detail.strong_signal_count}</strong> strong</span>
      <span><strong>{detail.medium_signal_count}</strong> medium</span>
      <span><strong>{detail.weak_signal_count}</strong> weak</span>
    </div>

    <div class="action-bar">
      {#if canBlock && detail.status !== 'blocked'}
        <button class="danger" type="button" on:click={() => (dialog = 'block')}>Block</button>
      {/if}
      {#if canAdminUnblock && detail.status === 'blocked'}
        <button type="button" on:click={() => (dialog = 'unblock')}>Unblock</button>
      {:else if canInvestigate && detail.status === 'blocked'}
        <button type="button" on:click={() => (dialog = 'request_unblock')}>Request unblock</button>
      {/if}
    </div>

    <section class="subsection">
      <h3>Linked Accounts</h3>
      <div class="device-list">
        {#each detail.linked_accounts as account}
          <button type="button" class="device-row" on:click={() => onAccountSelect(account.subject_id)}>
            <span>
              <strong>{account.display_name}</strong>
              <small>{account.handle}</small>
            </span>
            <span>{account.account_status}</span>
            <span>{account.seen_count} seen</span>
            <span>{account.last_decision ?? 'none'}</span>
          </button>
        {:else}
          <p class="empty">No linked accounts</p>
        {/each}
      </div>
    </section>

    <section class="subsection">
      <h3>Signals</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th>Stability</th>
              <th>Confidence</th>
              <th>Digest</th>
              <th>Seen</th>
            </tr>
          </thead>
          <tbody>
            {#each detail.signals as signal}
              <tr>
                <td>{signal.kind}</td>
                <td>{signal.stability}</td>
                <td>{signal.confidence}</td>
                <td>{signal.digest_prefix}</td>
                <td>{signal.seen_count}</td>
              </tr>
            {:else}
              <tr><td colspan="5" class="empty">No signals</td></tr>
            {/each}
          </tbody>
        </table>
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
        {#each detail.recent_decisions as decision}
          <div class="decision-row">
            <span>{decision.decision}</span>
            <strong>{decision.reason_class}</strong>
            <small>{new Date(decision.created_at).toLocaleString()}</small>
          </div>
        {:else}
          <p class="empty">No recent decisions</p>
        {/each}
      </div>
    </section>

    <WardenBlockDialog
      open={dialog !== null}
      title={dialogTitle()}
      confirmation={dialogConfirmation()}
      actionLabel={dialog === 'block' ? 'Block' : dialog === 'unblock' ? 'Unblock' : 'Request'}
      busy={actionBusy}
      affectedCount={detail.linked_accounts.length}
      showClearFlags={dialog === 'unblock'}
      showNotes={dialog === 'request_unblock'}
      onCancel={() => (dialog = null)}
      onConfirm={confirmDialog}
    />
  {:else}
    <p class="empty">No device selected</p>
  {/if}
</section>
