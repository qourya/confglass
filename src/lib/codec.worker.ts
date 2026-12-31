import { decode, encode, initSync } from './wasm/npv.js';
import wasmData from './wasm/npv_bg.wasm?url&inline';
import type { Job, Reply } from './codec';

function reply(message: Reply, transfer: Transferable[] = []) {
  self.postMessage(message, { transfer });
}

// The whole module travels in this worker asset. No fetch, even during initialization.
try {
  const binary = atob(wasmData.slice(wasmData.indexOf(',') + 1));
  initSync({ module: Uint8Array.from(binary, (ch) => ch.charCodeAt(0)) });
  reply({ ready: true });
} catch {
  reply({ error: 'Worker' });
}

self.onmessage = ({ data }: MessageEvent<Job>) => {
  const { input, secret, action, protect } = data;
  const entropy = new Uint8Array(protect ? 72 : 0);
  try {
    if (action === 'open') {
      reply({ opened: JSON.parse(decode(input, secret)) });
    } else {
      if (protect) crypto.getRandomValues(entropy);
      const encoded = new Uint8Array(encode(input, protect, secret, entropy));
      reply({ encoded }, [encoded.buffer]);
    }
  } catch (error) {
    reply({ error: typeof error === 'string' ? error : 'Failure' });
  } finally {
    input.fill(0);
    secret.fill(0);
    entropy.fill(0);
  }
};
