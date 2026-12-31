<script lang="ts">
  const dev = import.meta.env.DEV;
</script>

<svelte:head>
  <title>NPV opener · Confglass</title>
  <meta name="description" content="Open and create supported NPV Tunnel configurations locally in your browser." />
  <link rel="icon" href="./glass.svg" type="image/svg+xml" />
  {#if !dev}
    <link rel="stylesheet" href="./opener/opener.css" />
  {/if}
  <script type="module" src={dev ? '/src/opener.ts' : './opener/opener.js'}></script>
</svelte:head>
<div id="opener">
  <noscript>Confglass needs JavaScript and WebAssembly to process files in your browser.</noscript>
</div>
