// An independent client entry avoids the Kit router's network checks on focus.
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

export default defineConfig({
  plugins: [svelte({ configFile: false })],
  publicDir: false,
  base: './',
  worker: { format: 'iife' },
  build: {
    outDir: 'static/opener',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    cssCodeSplit: false,
    rolldownOptions: {
      input: 'src/opener.ts',
      output: {
        entryFileNames: 'opener.js',
        assetFileNames: (asset) => asset.names.some(n => n.endsWith('.css')) ? 'opener.css' : '[name]-[hash][extname]'
      }
    }
  }
});
