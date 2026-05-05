<script lang="ts">
  import { resolveWardenFlag, type WardenFlag } from '../api';
  import type { BackendAuthTicket } from '../auth';
  import type { BackendTicketPurpose } from '../capabilities';

  export let getTicket: (purpose: BackendTicketPurpose) => Promise<BackendAuthTicket>;
  export let flags: WardenFlag[] = [];
  export let canInvestigate = false;
  export let onChanged: () => void = () => {};

  let busyFlagId = '';
  let error = '';

  async function resolveFlag(flagId: string, status: 'confirmed' | 'cleared' | 'expired'): Promise<void> {
    busyFlagId = flagId;
    error = '';
    try {
      const ticket = await getTicket('warden_investigate');
      await resolveWardenFlag(ticket, flagId, status);
      onChanged();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busyFlagId = '';
    }
  }
</script>

<section class="warden-panel">
  <header class="panel-heading">
    <h2>Flags</h2>
    <span>{flags.length}</span>
  </header>

  {#if error}
    <p class="error">{error}</p>
  {/if}

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Status</th>
          <th>Reason</th>
          <th>Created</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        {#each flags as flag}
          <tr>
            <td><span class={`badge severity-${flag.severity}`}>{flag.severity}</span></td>
            <td>{flag.status}</td>
            <td>
              <strong>{flag.reason_class}</strong>
              <small>{flag.summary}</small>
            </td>
            <td>{new Date(flag.created_at).toLocaleString()}</td>
            <td>
              {#if canInvestigate && flag.status === 'open'}
                <div class="row-actions">
                  <button type="button" on:click={() => resolveFlag(flag.id, 'confirmed')} disabled={busyFlagId === flag.id}>
                    Confirm
                  </button>
                  <button type="button" on:click={() => resolveFlag(flag.id, 'cleared')} disabled={busyFlagId === flag.id}>
                    Clear
                  </button>
                </div>
              {:else}
                <span class="muted">None</span>
              {/if}
            </td>
          </tr>
        {:else}
          <tr>
            <td colspan="5" class="empty">No flags</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>
