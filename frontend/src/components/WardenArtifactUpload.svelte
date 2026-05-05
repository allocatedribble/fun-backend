<script lang="ts">
  import {
    listWardenArtifacts,
    uploadWardenArtifact,
    type WardenArtifactListItem
  } from '../api';
  import type { BackendAuthTicket } from '../auth';
  import type { BackendTicketPurpose } from '../capabilities';
  import { onMount } from 'svelte';

  const MAX_ARTIFACT_BYTES = 16_777_216;

  export let getTicket: (purpose: BackendTicketPurpose) => Promise<BackendAuthTicket>;

  let artifactType = 'pe';
  let notes = '';
  let selectedFile: File | null = null;
  let artifacts: WardenArtifactListItem[] = [];
  let progress = 0;
  let busy = false;
  let error = '';
  let notice = '';

  onMount(() => {
    void refresh();
  });

  async function refresh(): Promise<void> {
    try {
      const ticket = await getTicket('warden_artifact_upload');
      artifacts = (await listWardenArtifacts(ticket)).artifacts;
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    }
  }

  function selectFiles(files: FileList | null): void {
    const file = files?.item(0) ?? null;
    selectedFile = file;
    progress = 0;
    error = '';
    if (file && file.size > MAX_ARTIFACT_BYTES) {
      error = 'Artifact exceeds 16 MiB.';
      selectedFile = null;
    }
  }

  async function upload(): Promise<void> {
    if (!selectedFile) return;
    busy = true;
    error = '';
    notice = '';
    try {
      const ticket = await getTicket('warden_artifact_upload');
      const bytesBase64 = await readFileBase64(selectedFile);
      const result = await uploadWardenArtifact(ticket, {
        artifact_type: artifactType,
        bytes_base64: bytesBase64,
        original_filename_redacted: redactFilename(selectedFile.name),
        notes
      });
      notice = `${result.byte_len} bytes stored, BLAKE3 ${result.blake3_prefix}.`;
      selectedFile = null;
      notes = '';
      await refresh();
    } catch (caught) {
      error = caught instanceof Error ? caught.message : String(caught);
    } finally {
      busy = false;
    }
  }

  function readFileBase64(file: File): Promise<string> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onprogress = (event) => {
        if (event.lengthComputable) {
          progress = Math.round((event.loaded / event.total) * 100);
        }
      };
      reader.onerror = () => reject(new Error('Artifact read failed.'));
      reader.onload = () => {
        const value = String(reader.result ?? '');
        resolve(value.includes(',') ? value.split(',')[1] : value);
      };
      reader.readAsDataURL(file);
    });
  }

  function redactFilename(name: string): string {
    const sanitized = name.replace(/[\\/]/g, '_').slice(0, 96);
    return sanitized || 'artifact.bin.redacted';
  }

  function drop(event: DragEvent): void {
    event.preventDefault();
    selectFiles(event.dataTransfer?.files ?? null);
  }

  function fileInputChanged(event: Event): void {
    selectFiles((event.currentTarget as HTMLInputElement).files);
  }
</script>

<section class="warden-panel">
  <header class="panel-heading">
    <h2>Artifacts</h2>
    <button type="button" on:click={refresh}>Refresh</button>
  </header>

  <div class="upload-zone" role="region" aria-label="Artifact upload" on:dragover|preventDefault on:drop={drop}>
    <label>
      <span>Artifact</span>
      <input type="file" on:change={fileInputChanged} />
    </label>
    <label>
      <span>Type</span>
      <select bind:value={artifactType}>
        <option value="pe">PE</option>
        <option value="elf">ELF</option>
        <option value="mach_o">Mach-O</option>
        <option value="raw_binary">Raw</option>
        <option value="unknown">Unknown</option>
      </select>
    </label>
    <label>
      <span>Notes</span>
      <textarea bind:value={notes} maxlength="512"></textarea>
    </label>
    <div class="upload-meta">
      <span>16 MiB max</span>
      {#if selectedFile}
        <strong>{selectedFile.name} · {selectedFile.size} bytes</strong>
      {/if}
      {#if busy}
        <progress max="100" value={progress}></progress>
      {/if}
    </div>
    <button type="button" on:click={upload} disabled={!selectedFile || busy}>
      {busy ? 'Uploading' : 'Upload'}
    </button>
  </div>

  {#if error}
    <p class="error">{error}</p>
  {/if}
  {#if notice}
    <p class="notice">{notice}</p>
  {/if}

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Name</th>
          <th>Bytes</th>
          <th>BLAKE3</th>
          <th>SHA-256</th>
        </tr>
      </thead>
      <tbody>
        {#each artifacts as artifact}
          <tr>
            <td>{artifact.status}</td>
            <td>{artifact.original_filename_redacted}</td>
            <td>{artifact.byte_len}</td>
            <td>{artifact.blake3_prefix}</td>
            <td>{artifact.sha256_prefix}</td>
          </tr>
        {:else}
          <tr>
            <td colspan="5" class="empty">No artifacts</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</section>
