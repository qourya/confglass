<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { maxBytes, messages, type Job, type Opened, type Reply } from './codec';
  import CodecWorker from './codec.worker.ts?worker&inline';
  import Folder from './Folder.svelte';
  import Icon from './Icon.svelte';

  let worker: Worker;
  let picker = $state<HTMLInputElement>();
  let passwordField: HTMLInputElement | undefined = $state();
  let dark = $state(false);
  let ready = $state(false);
  let busy = $state(false);
  let dragging = $state(false);
  let mode = $state<'open' | 'create'>('open');
  let file = $state<File>();
  let opened = $state<Opened>();
  let appLocked = $state(false);
  let secret = $state('');
  let protect = $state(false);
  let source = $state('');
  let error = $state('');
  let status = $state('');

  function fail(code: string) {
    busy = false;
    status = '';
    error = Object.hasOwn(messages, code) ? messages[code] : messages.Failure;
    if (code === 'Worker') ready = false;
  }

  function download(data: Uint8Array<ArrayBuffer>, filename: string) {
    const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  onMount(() => {
    dark = matchMedia('(prefers-color-scheme: dark)').matches;
    try {
      worker = new CodecWorker();
      worker.onerror = () => fail('Worker');
      worker.onmessageerror = () => fail('Worker');
      worker.onmessage = async ({ data }: MessageEvent<Reply>) => {
        busy = false;
        if ('ready' in data) {
          ready = true;
        } else if ('error' in data) {
          if (data.error === 'AppKey' && mode === 'open') {
            appLocked = true;
          } else if (data.error === 'Password' && mode === 'open') {
            protect = true;
            await tick();
            passwordField?.focus();
          } else {
            fail(data.error);
          }
        } else if ('opened' in data) {
          opened = data.opened;
          protect = false;
        } else {
          download(data.encoded, protect ? 'confglass-protected.npvs' : 'confglass-open.npvs');
          status = 'File created. Check your downloads.';
        }
      };
    } catch { fail('Worker'); }
    return () => worker?.terminate();
  });

  function clear(next: typeof mode) {
    if (busy) return;
    mode = next;
    file = undefined;
    appLocked = false;
    opened = undefined;
    source = secret = status = '';
    if (ready) error = '';
    dragging = protect = false;
  }

  function convert() {
    if (!opened) return;
    const { format, text } = opened;
    clear('create');
    source = text;
    protect = format !== 'NPVO1';
  }

  function choose(files: FileList | null) {
    if (!files?.length || !ready || busy || mode !== 'open') return;
    clear('open');
    if (files.length !== 1) return fail('Count');
    if (files[0].size > maxBytes) return fail('Size');
    file = files[0];
    void run();
  }

  async function run() {
    if (!ready || busy) return;
    if (protect && !secret) return fail('Password');
    busy = true;
    status = error = '';
    try {
      const encoder = new TextEncoder();
      const input = mode === 'open' && file ? new Uint8Array(await file.arrayBuffer()) : encoder.encode(source);
      if (input.length > maxBytes) return fail('Size');
      const password = encoder.encode(protect ? secret : '');
      secret = '';
      const job: Job = { action: mode, input, secret: password, protect: mode === 'create' && protect };
      worker.postMessage(job, [input.buffer, password.buffer]);
    } catch { fail('Read'); }
  }

  function example() {
    error = status = '';
    source = JSON.stringify({configs: [{name: 'Example profile', v2rayProfile: {
      configType: 5, server: 'example.invalid', serverPort: '443',
      password: '00000000-0000-4000-8000-000000000000', method: 'none'
    }}]}, null, 2);
  }
</script>

<svelte:window ondragover={(e) => e.preventDefault()} ondrop={(e) => e.preventDefault()} />
<div class={["app", { dark }]}>
  <header>
    <div class="bar">
      <div class="brand"><img src="./glass.svg" alt="" width="35" height="35"/>Confglass</div>
      <div class="tools">
        <a href="https://github.com/qourya/confglass" rel="noreferrer" aria-label="Confglass on GitHub">
          <Icon name="github" size={19}/><span>GitHub</span>
        </a>
        <span class="divider"></span>
        <button class="icon-button" aria-label={dark ? 'Use light theme' : 'Use dark theme'} onclick={() => dark = !dark}>
          <Icon name={dark ? 'sun' : 'moon'} size={20}/>
        </button>
      </div>
    </div>
  </header>
  <main>
    <div class="title">
      <h1>NPV opener</h1>
      {#if ready}
        <span class="ready" title="Works offline while this page stays open"><i></i>Offline ready</span>
      {/if}
    </div>
    <p class="intro">Open and create configuration files for NPV Tunnel.</p>
    <section class="card" aria-label="NPV file tools">
      <nav aria-label="File operation">
        <button aria-pressed={mode === 'open'} disabled={busy} onclick={() => { if (mode !== 'open') clear('open'); }}>
          <Icon name="open" size={20}/>Open file
        </button>
        <button aria-pressed={mode === 'create'} disabled={busy} onclick={() => { if (mode !== 'create') clear('create'); }}>
          <Icon name="new" size={19}/>Create file
        </button>
      </nav>
      <div class="work" aria-busy={busy}>
        {#if mode === 'open'}
          <input type="file" hidden accept=".npvt,.npvs,.npvo" bind:this={picker}
            onchange={() => { choose(picker?.files ?? null); if (picker) picker.value = ''; }}/>
          {#if !file}
            <button class={["drop", { dragging }]} disabled={!ready || busy}
              onclick={() => picker?.click()}
              ondragover={(e) => { e.preventDefault(); dragging = true; }}
              ondragleave={() => dragging = false}
              ondrop={(e) => { e.preventDefault(); dragging = false; choose(e.dataTransfer?.files ?? null); }}>
              <Folder/>
              <strong>{dragging ? 'Release to open' : 'Drop your file here'}</strong>
              <span class="file-types">.npvs <span>·</span> .npvt detection only <span>·</span> 1 MiB max</span>
              <span class="primary"><Icon name="up"/>{ready || error ? 'Choose file' : 'Starting…'}</span>
            </button>
          {:else}
            <div class="file-row">
              <span class="tile"><Icon name="file" size={22}/></span>
              <div><strong dir="auto">{file.name}</strong>
                <small>{Math.max(1,Math.ceil(file.size/1024))} KiB{opened ? ' · ' + opened.format : ''}</small>
              </div>
              <button class="icon-button" disabled={busy} aria-label="Clear file" onclick={() => clear('open')}><Icon name="close"/></button>
            </div>
            {#if opened}
              <div class="label-row">
                <label for="result">{opened.count} {opened.count === 1 ? 'configuration' : 'configurations'}</label>
                <span class="subtle">JSON</span>
              </div>
              <textarea id="result" readonly spellcheck="false" autocomplete="off" value={opened.text}></textarea>
              {#if opened.format !== 'NPVO1'}
                <p class="notice">Password accepted. Creator signature unverified.
                  {#if opened.format === 'NPVS v5'}Field references are reconstructed. Check numeric values before use. The optional trailer is unverified.{/if}
                </p>
              {/if}
              {#if opened.references}
                <details>
                  <summary><Icon name="info" size={16}/>Original field references<Icon name="chevron" size={16}/></summary>
                  <textarea readonly spellcheck="false" autocomplete="off" aria-label="Original field references" value={opened.references}></textarea>
                </details>
              {/if}
              <div class="actions">
                <button class="quiet" onclick={convert}><Icon name="edit" size={16}/>Edit &amp; export</button>
                <button class="primary" onclick={() => opened && download(new TextEncoder().encode(opened.text), 'confglass.json')}>
                  <Icon name="down"/>Download JSON
                </button>
              </div>
            {:else if appLocked}
              <div class="locked" role="status">
                <strong><Icon name="lock" size={17}/>Application key required</strong>
                <p>This NPVS file uses NPV Tunnel’s application key. It has no creator password option, so Confglass can’t open this copy.</p>
                <p>Open it in NPV Tunnel, or ask the creator for a new export protected by a password you can use.</p>
              </div>
            {/if}
            {#if !opened && !protect && !busy}
              <button class="quiet" onclick={() => { clear('open'); picker?.click(); }}>Choose another file</button>
            {/if}
          {/if}
        {:else}
          <div class="label-row">
            <label for="json">Configuration JSON</label>
            {#if !source}
              <button class="text-button" disabled={busy} onclick={example}>Use example</button>
            {:else}
              <button class="text-button" disabled={busy} onclick={() => clear('create')}>Clear all</button>
            {/if}
          </div>
          <textarea id="json" autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="off"
            placeholder={'Paste JSON with a “configs” array'} bind:value={source} disabled={busy}
            oninput={() => error = status = ''} maxlength={maxBytes}></textarea>
          <label class="toggle">
            <input type="checkbox" disabled={busy} bind:checked={protect} onchange={() => secret = error = status = ''}/>
            Protect with a password
          </label>
          <p class="notice">{protect
            ? 'NPVS v1 · Encrypted and unsigned. Keep the original until you confirm import.'
            : 'Open NPVO1 · Anyone with the file can read its contents.'}</p>
        {/if}
        {#if protect}
          <label for="secret">{mode === 'open' ? 'Creator password' : 'New password'}</label>
          <input type="password" id="secret" bind:this={passwordField} bind:value={secret}
            autocomplete="off" spellcheck="false" autocapitalize="off" disabled={busy} placeholder="Enter password"
            oninput={() => error = status = ''} onkeydown={(e) => { if (e.key === 'Enter') void run(); }}/>
        {/if}
        {#if error}<p class="alert" role="alert"><Icon name="info"/>{error}</p>{/if}
        {#if mode === 'create' || (protect && file)}
          <div class="actions">
            <button class="primary" disabled={!ready || busy || (mode === 'create' && !source.trim()) || (protect && !secret)} onclick={run}>
              <Icon name={mode === 'open' ? 'lock' : 'down'}/>
              {busy ? 'Processing…' : mode === 'open' ? 'Open with password' : 'Download .npvs'}
            </button>
          </div>
        {/if}
        {#if status}<p class="success" role="status"><Icon name="check"/>{status}</p>{/if}
      </div>
      <div class="privacy">
        <Icon name="shield" size={19}/>
        <strong>Browser only</strong>
        <span class="divider"></span>
        <span>Files and passwords stay on this device.</span>
      </div>
    </section>
    <details>
      <summary><Icon name="info" size={17}/>File compatibility<Icon name="chevron" size={17}/></summary>
      <dl>
        <dt>Open exports</dt><dd>Read and create unencrypted NPVO1 files, including those named .npvs.</dd>
        <dt>Password exports</dt><dd>Read NPVS v0, v1 and v5 with the creator password. NPV Tunnel accepted the open and password-protected v1 demos. New v1 exports are unsigned. Compatibility may vary by app version.</dd>
        <dt>Locked formats</dt><dd>Legacy NPVT and exports requiring an application or recipient key are recognized only. Ask the creator for an open or password-protected NPVS file.</dd>
      </dl>
    </details>
  </main>
</div>
