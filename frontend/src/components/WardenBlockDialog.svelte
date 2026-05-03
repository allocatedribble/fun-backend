<script lang="ts">
  type WardenBlockDialogPayload = {
    reasonClass: string;
    clearAccountFlags: boolean;
    notes: string;
  };

  export let open = false;
  export let title = '';
  export let confirmation = '';
  export let actionLabel = 'Confirm';
  export let affectedCount: number | null = null;
  export let busy = false;
  export let showClearFlags = false;
  export let showNotes = false;
  export let onCancel: () => void = () => {};
  export let onConfirm: (payload: WardenBlockDialogPayload) => void = () => {};

  let reasonClass = 'developer_admin_manual_action';
  let confirmationText = '';
  let clearAccountFlags = true;
  let notes = '';

  $: canConfirm = reasonClass.trim().length > 0 && confirmationText === confirmation && !busy;

  function confirm(): void {
    if (!canConfirm) return;
    onConfirm({
      reasonClass: reasonClass.trim(),
      clearAccountFlags,
      notes: notes.trim()
    });
  }
</script>

{#if open}
  <div class="dialog-backdrop" role="presentation">
    <div class="dialog-panel" role="dialog" aria-modal="true" aria-label={title}>
      <header>
        <h2>{title}</h2>
        {#if affectedCount !== null}
          <span>{affectedCount} linked accounts</span>
        {/if}
      </header>

      <label>
        <span>Reason</span>
        <input bind:value={reasonClass} maxlength="96" />
      </label>

      {#if showNotes}
        <label>
          <span>Notes</span>
          <textarea bind:value={notes} maxlength="512"></textarea>
        </label>
      {/if}

      {#if showClearFlags}
        <label class="check-row">
          <input bind:checked={clearAccountFlags} type="checkbox" />
          <span>Clear open policy-blocking flags</span>
        </label>
      {/if}

      <label>
        <span>Confirmation</span>
        <input bind:value={confirmationText} autocomplete="off" />
      </label>

      <footer>
        <button type="button" on:click={onCancel} disabled={busy}>Cancel</button>
        <button class="danger" type="button" on:click={confirm} disabled={!canConfirm}>
          {busy ? 'Working' : actionLabel}
        </button>
      </footer>
    </div>
  </div>
{/if}
