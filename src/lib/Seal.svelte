<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from './Icon.svelte';
  import { copyText, download } from './local';
  import { messages, type Reply } from './codec';
  import CodecWorker from './codec.worker.ts?worker&inline';

  const errors: Record<string,string> = {
    GlassFormat: 'Only text or files encrypted with Confglass can be opened here.',
    GlassVersion: 'This Confglass format version is unsupported.',
    GlassInvalid: 'The encrypted data is incomplete, modified or invalid. Check the original copy.',
    GlassSize: 'Use up to 1 MiB of text or a file up to 16 MiB before encryption.',
  };
  let worker: Worker;
  let ready = $state(false);
  let busy = $state(false);
  let encrypt = $state(true);
  let text = $state(true);
  let input = $state('');
  let output = $state('');
  let file = $state<File>();
  let picker = $state<HTMLInputElement>();
  let error = $state('');
  let status = $state('');
  let mounted = false;

  function reset() {
    if (busy) return;
    input = output = status = '';
    file = undefined;
    if (picker) picker.value = '';
    if (ready) error = '';
  }
  function fail(code:string) {
    busy = false;
    error = errors[code] ?? messages[code] ?? messages.Failure;
    if (code === 'Worker') ready = false;
  }
  onMount(() => {
    mounted = true;
    try {
      worker = new CodecWorker();
      worker.onerror = worker.onmessageerror = () => fail('Worker');
      worker.onmessage = ({data}:MessageEvent<Reply>) => {
        busy = false;
        if ('ready' in data) ready = true;
        else if ('error' in data) fail(data.error);
        else if ('encoded' in data) {
          try {
            if (text) output = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data.encoded);
            else {
              const name = file?.name ?? 'file';
              const restored = name.endsWith('.cglass') ? name.slice(0,-7) : 'restored.bin';
              download(data.encoded, encrypt ? name+'.cglass' : restored || 'restored.bin');
              status = 'File ready. Check your downloads.';
            }
          } finally { data.encoded.fill(0); }
        }
      };
    } catch { fail('Worker'); }
    return () => { mounted = false; worker?.terminate(); };
  });

  async function run() {
    if (busy || !ready) return;
    busy = true;
    output = status = error = '';
    try {
      if (file && file.size > 16*1024*1024 + (encrypt ? 0 : 69)) return fail('GlassSize');
      const bytes = text ? new TextEncoder().encode(input) : new Uint8Array(await file!.arrayBuffer());
      if (!mounted) return;
      worker.postMessage({action:'glass',input:bytes,encrypt,text},[bytes.buffer]);
    } catch { fail('Read'); }
  }
  function select(files: FileList | null) {
    if (!files?.length || busy) return;
    const selected = files[0];
    const count = files.length;
    reset();
    if (count !== 1) return fail('Count');
    file = selected;
  }
</script>

<main>
  <div class="title">
    <h1>Encryption</h1>
    {#if ready}<span class="ready"><i></i>Offline ready</span>{/if}
  </div>
  <p class="intro">Share text or files with anyone who has Confglass. No password needed.</p>
  <section class="card" aria-label="Confglass encryption">
    <nav aria-label="Operation">
      <button aria-pressed={encrypt} disabled={busy} onclick={() => {if (!encrypt) {reset(); encrypt=true;}}}>
        <Icon name="lock" size={18}/>Encrypt
      </button>
      <button aria-pressed={!encrypt} disabled={busy} onclick={() => {if (encrypt) {reset(); encrypt=false;}}}>
        <Icon name="open" size={18}/>Decrypt
      </button>
    </nav>
    <div class="work" aria-busy={busy}>
      <div class="label-row">
        <div class="kind">
          <button aria-pressed={text} disabled={busy} onclick={() => {if (!text) {reset(); text=true;}}}>Text</button>
          <button aria-pressed={!text} disabled={busy} onclick={() => {if (text) {reset(); text=false;}}}>File</button>
        </div>
        {#if input || file}<button class="text-button" disabled={busy} onclick={reset}>Clear all</button>{/if}
      </div>
      {#if text}
        <textarea aria-label={encrypt ? 'Text to encrypt' : 'Encrypted text'} spellcheck="false"
          placeholder={encrypt ? 'Write or paste text here' : 'Paste a Confglass token starting with cg1.'}
          bind:value={input} disabled={busy} autocomplete="off" maxlength={2097152}
          oninput={() => output = error = status = ''}></textarea>
      {:else}
        <input type="file" hidden bind:this={picker} onchange={() => select(picker?.files ?? null)}/>
        <button class="drop" disabled={busy} onclick={() => picker?.click()} ondragover={(e) => e.preventDefault()}
          ondrop={(e) => {e.preventDefault(); select(e.dataTransfer?.files ?? null);}}>
          <Icon name="file" size={30}/>
          <strong dir="auto">{file?.name ?? (encrypt ? 'Choose a file' : 'Choose a .cglass file')}</strong>
          <span>{file ? 'Choose another file' : 'Drop one file here · 16 MiB max'}</span>
        </button>
      {/if}
      <p class="notice"><strong>Shared key.</strong> Anyone with a copy can read and create these messages. Keep secrets out. Only open files from people you trust.</p>
      {#if error}<p class="alert" role="alert"><Icon name="info"/>{error}</p>{/if}
      <div class="actions">
        <button class="primary" disabled={!ready || busy || (text ? !input : !file)} onclick={run}>
          <Icon name={text ? 'lock' : 'down'}/>
          {busy ? 'Processing…' : (encrypt ? 'Encrypt' : 'Decrypt') + (text ? ' text' : ' & download')}
        </button>
      </div>
      {#if output}
        <div class="label-row result">
          <label for="glass-result">{encrypt ? 'Encrypted text' : 'Decrypted text'}</label>
          <button class="text-button" onclick={async () => {status = await copyText(output);}}>Copy result</button>
        </div>
        <textarea readonly id="glass-result" value={output} autocomplete="off" spellcheck="false"></textarea>
      {/if}
      {#if status}<p class="success" role="status">{status}</p>{/if}
    </div>
    <div class="privacy"><Icon name="shield"/><strong>Browser only</strong><span class="divider"></span>
      <span>Text and files stay on this device. Copying uses your clipboard.</span>
    </div>
  </section>
  <details>
    <summary><Icon name="info" size={17}/>How it works<Icon name="chevron" size={17}/></summary>
    <p class="notice">Confglass v1 uses AES-256-GCM with fresh randomness for each message. All copies share the same public key material. The tool checks the format and detects damage, but it cannot prove who sent a message. NPV files belong in the NPV opener.</p>
  </details>
</main>
<style>
  .kind { display:flex; background:var(--bg); border:1px solid var(--line); padding:3px; border-radius:10px; }
  .kind button { padding:6px 20px; font-size:14px; font-weight:550; border-radius:7px; color:var(--muted); }
  .kind [aria-pressed=true] { background:var(--panel); color:var(--accent); box-shadow:0 1px 4px #14343120; }
  textarea { height:166px; font-size:15px; }
  .drop { margin-top:16px; gap:8px; color:var(--accent); }
  .drop strong { max-width:100%; overflow-wrap:anywhere; }
  .drop span { font-size:14px; color:var(--muted); }
  .result { margin-top:24px; }
</style>
