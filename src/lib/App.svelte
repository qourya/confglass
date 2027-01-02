<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { maxBytes, messages, type Job, type Opened, type Reply } from './codec';
  import CodecWorker from './codec.worker.ts?worker&inline';
  import Folder from './Folder.svelte';
  import Icon from './Icon.svelte';

  let worker: Worker;
  let picker = $state<HTMLInputElement>();
  let credentialField: HTMLInputElement | undefined = $state();
  let dark = $state(false);
  let ready = $state(false);
  let busy = $state(false);
  let dragging = $state(false);
  let mode = $state<'open' | 'create'>('open');
  let file = $state<File>();
  let opened = $state<Opened>();
  let appLocked = $state(false);
  let secret = $state('');
  let access = $state<Job['access']>('open');
  let protect = $derived(access !== 'open');
  let recipient = $derived(access === 'recipient');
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
          } else if ((data.error === 'Password' || data.error === 'RecipientKey') && mode === 'open') {
            access = data.error === 'Password' ? 'password' : 'recipient';
            await tick();
            credentialField?.focus();
          } else {
            if (mode === 'open' && ['Issuer','Policy','RecipientAuth'].includes(data.error)) access = 'open';
            fail(data.error);
          }
        } else if ('opened' in data) {
          opened = data.opened;
          access = 'open';
        } else {
          download(data.encoded, recipient ? 'confglass-recipient.npvs' : protect ? 'confglass-protected.npvs' : 'confglass-open.npvs');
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
    dragging = false;
    access = 'open';
  }

  function convert() {
    if (!opened) return;
    const { format, text, recipient: forRecipient } = opened;
    clear('create');
    source = text;
    access = ['NPVO1','Profile JSON'].includes(format) ? 'open' : forRecipient ? 'recipient' : 'password';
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
    if (protect && !secret) return;
    busy = true;
    status = error = '';
    try {
      const encoder = new TextEncoder();
      const input = mode === 'open' && file ? new Uint8Array(await file.arrayBuffer()) : encoder.encode(source);
      if (input.length > maxBytes) return fail('Size');
      const credential = encoder.encode(protect ? secret : '');
      secret = '';
      const job: Job = { action: mode, input, secret: credential, access };
      worker.postMessage(job, [input.buffer, credential.buffer]);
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
          <input type="file" hidden accept=".npvt,.npvs,.npvo,.json" bind:this={picker}
            onchange={() => { choose(picker?.files ?? null); if (picker) picker.value = ''; }}/>
          {#if !file}
            <button class={["drop", { dragging }]} disabled={!ready || busy}
              onclick={() => picker?.click()}
              ondragover={(e) => { e.preventDefault(); dragging = true; }}
              ondragleave={() => dragging = false}
              ondrop={(e) => { e.preventDefault(); dragging = false; choose(e.dataTransfer?.files ?? null); }}>
              <Folder/>
              <strong>{dragging ? 'Release to open' : 'Drop your file here'}</strong>
              <span class="file-types">.npvs <span>·</span> .npvt <span>·</span> .json <span>·</span> 1 MiB max</span>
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
              {#if opened.recipient && opened.format === 'NPVS v1'}
                <p class="notice">Recipient key accepted. Signature verified with the embedded key. Creator identity unconfirmed.</p>
              {:else if !['NPVO1','Profile JSON'].includes(opened.format)}
                <p class="notice">{opened.recipient ? 'Recipient key' : 'Password'} accepted. Creator signature unverified.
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
                <p>“Anyone with the app” uses NPV Tunnel’s application key. This file has no creator password option, so Confglass can’t open this copy.</p>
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
          <div class="access" role="radiogroup" aria-label="File protection">
            {#each [['open','Open'], ['password','Protect with a password'], ['recipient','Recipient key']] as option}
              <label class="toggle">
                <input type="radio" name="access" value={option[0]} disabled={busy} bind:group={access}
                  onchange={() => secret = error = status = ''}/>
                {option[1]}
              </label>
            {/each}
          </div>
          <p class="notice">{recipient
            ? 'Experimental NPVS v1 · Signed with a new key for this file. NPV Tunnel import is unconfirmed. Verify the recipient’s public key before use.'
            : protect
            ? 'NPVS v1 · Encrypted and unsigned. Keep the original until you confirm import.'
            : 'Open NPVO1 · Anyone with the file can read its contents.'}</p>
        {/if}
        {#if protect}
          <label for="secret">{recipient
            ? mode === 'open' ? 'Recipient private key' : 'Recipient public key'
            : mode === 'open' ? 'Creator password' : 'New password'}</label>
          <input type={recipient && mode === 'create' ? 'text' : 'password'} id="secret" bind:this={credentialField} bind:value={secret}
            autocomplete="off" spellcheck="false" autocapitalize="off" disabled={busy}
            aria-describedby={recipient ? 'key-help' : undefined}
            placeholder={recipient ? 'P-256 key in Base64 or Base64url' : 'Enter password'}
            oninput={() => error = status = ''} onkeydown={(e) => { if (e.key === 'Enter') void run(); }}/>
          {#if recipient}
            <p class="notice" id="key-help">{mode === 'open'
              ? 'Use your 32-byte P-256 private key in Base64 or Base64url, or unencrypted PKCS#8 (PEM or Base64 DER). Keep it private.'
              : 'Use a compressed or uncompressed SEC1 public key. Never enter a private key here.'}</p>
          {/if}
        {/if}
        {#if error}<p class="alert" role="alert"><Icon name="info"/>{error}</p>{/if}
        {#if mode === 'create' || (protect && file)}
          <div class="actions">
            <button class="primary" disabled={!ready || busy || (mode === 'create' && !source.trim()) || (protect && !secret)} onclick={run}>
              <Icon name={mode === 'open' ? 'lock' : 'down'}/>
              {busy ? 'Processing…' : mode === 'create' ? 'Download .npvs' : recipient ? 'Open with key' : 'Open with password'}
            </button>
          </div>
        {/if}
        {#if status}<p class="success" role="status"><Icon name="check"/>{status}</p>{/if}
      </div>
      <div class="privacy">
        <Icon name="shield" size={19}/>
        <strong>Browser only</strong>
        <span class="divider"></span>
        <span>Files, passwords and keys stay on this device.</span>
      </div>
    </section>
    <details>
      <summary><Icon name="info" size={17}/>File compatibility<Icon name="chevron" size={17}/></summary>
      <dl>
        <dt>Open exports</dt><dd>Read and create NPVO1 files. Open decoded legacy profiles as JSON, including files named .npvt.</dd>
        <dt>Password exports</dt><dd>Read NPVS v0, v1 and v5 with the creator password. NPV Tunnel accepted the open and password-protected v1 demos. New v1 exports are unsigned. Compatibility may vary by app version.</dd>
        <dt>Recipient exports</dt><dd>Open signed NPVS v1 and compact v5 with your matching P-256 private key. Create experimental v1 files for one recipient. Restricted profiles and issuer links require a new export.</dd>
        <dt>Locked formats</dt><dd>Encrypted NPVT1 and NPVTSUB1, “Anyone with the app” and v0 recipient files are recognized only. Ask the creator for an open or password-protected NPVS file.</dd>
      </dl>
    </details>
  </main>
</div>
