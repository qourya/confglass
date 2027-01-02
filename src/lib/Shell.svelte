<script lang="ts">
  import Icon from './Icon.svelte';
  import App from './App.svelte';
  import Seal from './Seal.svelte';

  const direct = /\/seal\/(?:index\.html)?$/.test(location.pathname);
  function selected() {
    return location.hash === '#seal' || (!location.hash && direct);
  }
  let sealing = $state(selected());
  let dark = $state(matchMedia('(prefers-color-scheme: dark)').matches);
  function switchTool() {
    sealing = selected();
    window.scrollTo(0,0);
  }
</script>

<svelte:head><title>{sealing ? 'File & text encryption' : 'NPV opener'} · Confglass</title></svelte:head>
<svelte:window onhashchange={switchTool} ondragover={(e) => e.preventDefault()} ondrop={(e) => e.preventDefault()} />
<div class={["app", { dark }]}>
  <header>
    <div class="bar">
      <div class="brand"><img src="./glass.svg" alt="" width="35" height="35"/>Confglass</div>
      <div class="tools">
        {#if location.protocol === 'https:' || location.protocol === 'http:'}
          <a class="offline" href={direct ? '../Confglass.html' : './Confglass.html'} download="Confglass.html"
            aria-label="Download both tools for offline use" title="Download a single offline HTML file">
            <Icon name="down" size={19}/><span>Save offline</span>
          </a>
        {/if}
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
  <div class="tool-switch">
    <a aria-current={!sealing ? 'page' : undefined} href="#npv"><Icon name="open" size={17}/>NPV opener</a>
    <a aria-current={sealing ? 'page' : undefined} href="#seal"><Icon name="lock" size={16}/>Encryption</a>
  </div>
  {#if sealing}<Seal/>{:else}<App/>{/if}
</div>
