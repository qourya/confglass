import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import { defineConfig } from 'vite';

export default defineConfig(({ command }) => ({
  plugins: [
    sveltekit({
      adapter: adapter(),
      version: { pollInterval: 0 },
      serviceWorker: { register: false },
      csp: command === 'serve' ? {} : {
        mode: 'hash',
        directives: {
          'default-src': ['none'], 'connect-src': ['none'], 'base-uri': ['none'],
          'form-action': ['none'], 'object-src': ['none'], 'worker-src': ['blob:'],
          'script-src': ['self', 'wasm-unsafe-eval'], 'style-src': ['self'], 'font-src': ['self'], 'img-src': ['self']
        }
      }
    })
  ]
}));
