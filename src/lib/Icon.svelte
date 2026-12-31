<script lang="ts">
  const paths = {
    moon: 'M20.8 13.2a9 9 0 0 1-10-10A9 9 0 1 0 20.8 13.2Z',
    sun: 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0',
    open: 'M3 18V6a2 2 0 0 1 2-2h4l3 3h7a2 2 0 0 1 2 2v2M5 20h13a2 2 0 0 0 2-1.5l2-6a1 1 0 0 0-1-1.5H8a2 2 0 0 0-2 1.5l-2.5 6A1.5 1.5 0 0 0 5 20Z',
    new: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6m-8 4v6m3-3H9',
    up: 'M12 16V3m-5 5 5-5 5 5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4',
    down: 'M12 3v12m-5-5 5 5 5-5M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4',
    lock: 'M6 10h12a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Zm1 0V7a5 5 0 0 1 10 0v3m-5 5v2',
    shield: 'M12 2a24 24 0 0 0 9 4v5c0 5-4 9-9 11-5-2-9-6-9-11V6a24 24 0 0 0 9-4ZM8.5 12l2.4 2.5 4.8-5',
    info: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0Zm-10-1v5m0-9v.3',
    chevron: 'm6 9 6 6 6-6',
    close: 'm6 6 12 12M6 18 18 6',
    check: 'm4 12 5 5L20 6',
    file: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M8 13h8m-8 4h6',
    github: 'M9 22v-3c-4 .9-4-2-6-2m12 5v-3.5c0-1-.3-1.5-.8-2 3.1-.35 6.3-1.5 6.3-7a5.5 5.5 0 0 0-1.4-3.8c.1-.4.6-2.1-.2-4-1.5 0-3 .9-4 1.6a13 13 0 0 0-6 0c-1.2-.8-2.7-1.6-4-1.6-.8 1.9-.3 3.6-.2 4A5.5 5.5 0 0 0 3.5 9.5c0 5.5 3.2 6.65 6.3 7-.5.5-.8 1.1-.8 2V22',
    edit: 'm16 4 4 4M4 16 17 3a2.8 2.8 0 0 1 4 4L8 20l-5 1z'
  };
  let { name, size = 18 }: { name: keyof typeof paths; size?: number } = $props();
</script>
<svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d={paths[name]} />
</svg>
