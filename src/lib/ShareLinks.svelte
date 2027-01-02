<script lang="ts">
  import type { Links } from './codec';
  import Icon from './Icon.svelte';
  import { copyText, download } from './local';

  let { result }: {result: Links} = $props();
  let available = $derived(result.items.filter(row => row.uri).length);
  let status = $state('');
  let manual = $state('');
  let show = $state(12);

  async function copy(value:string) {
    status = await copyText(value);
    manual = status.startsWith('Copied') ? '' : value;
  }
  function save(base64:boolean) {
    const data = base64 ? result.encoded : result.plain;
    download(new TextEncoder().encode(data), base64 ? 'confglass-base64.txt' : 'confglass-links.txt');
    status = 'Subscription downloaded.';
  }
</script>

<section aria-label="Share links" class="share">
  <div class="label-row">
    <strong>Share links</strong>
    <span>{available} of {result.items.length} ready</span>
  </div>
  {#if result.omitted.length}
    <p class="alert" role="alert">File settings omitted from links — {result.omitted.join(', ')}.</p>
  {/if}
  {#if available}
    <p class="notice">Links and subscriptions expose credentials, including WireGuard private keys. Base64 is readable. Copying uses your system clipboard, which may sync across devices.</p>
    {#if available < result.items.length}
      <p class="notice"><strong>Only {available} compatible {available===1 ? 'profile is' : 'profiles are'} included.</strong> See skipped fields below.</p>
    {/if}
    <div class="actions">
      <button class="quiet" onclick={() => save(false)}><Icon name="down" size={16}/>Plain text</button>
      <button class="quiet" onclick={() => save(true)}><Icon name="down" size={16}/>Base64</button>
      <button class="primary" onclick={() => copy(result.plain)}>Copy all links</button>
    </div>
  {/if}
  {#if status}<p role="status" class="notice">{status}</p>{/if}
  {#if manual}
    <textarea readonly aria-label="Select links to copy" spellcheck="false" autocomplete="off"
      onfocus={(e)=>e.currentTarget.select()} value={manual}></textarea>
  {/if}
  {#each result.items.slice(0,show) as row}
    <div class="profile">
      <div class="label-row">
        <div class="identity">
          <span class={{missing:!row.uri}}>{row.scheme.toUpperCase() || 'Unknown'}</span>
          <strong dir="auto">{row.name || 'Profile '+row.index}</strong>
        </div>
        {#if row.uri}
          <button class="text-button" aria-label={'Copy link '+row.index} onclick={() => copy(row.uri!)}>Copy</button>
        {:else}
          <span>Skipped</span>
        {/if}
      </div>
      {#if row.errors.length}<p class="issue">{row.errors.join(' · ')}</p>{/if}
      {#if row.notes.length}<p class="notice">{row.notes.join(' · ')}</p>{/if}
      {#if row.uri}
        <details>
          <summary>Show link<Icon name="chevron" size={14}/></summary>
          <textarea aria-label={'Share link '+row.index} spellcheck="false" readonly autocomplete="off" value={row.uri}></textarea>
        </details>
      {/if}
    </div>
  {/each}
  {#if result.items.length > show}
    <button class="text-button" onclick={() => show+=24}>Show more profiles</button>
  {/if}
</section>
<style>
  .share { margin-top:22px; padding-top:19px; border-top:1px solid var(--line); }
  .profile { border-top:1px solid var(--line); margin-top:16px; padding-top:14px; font-size:14px; }
  .label-row { gap:14px; }
  .identity { display:flex; align-items:center; gap:10px; min-width:0; }
  .identity strong { white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .identity span { background:var(--wash); color:var(--accent); padding:3px 8px; border-radius:6px; font-size:12px; font-weight:620; }
  span,summary { color:var(--muted); font-size:14px; }
  .identity span.missing { background:var(--bg); color:var(--muted); }
  .issue { color:var(--error); margin-top:8px; }
  p { overflow-wrap:anywhere; }
  details { margin:3px 0 0; }
  summary { padding:3px 0; }
  textarea { height:90px; min-height:70px; }
</style>
