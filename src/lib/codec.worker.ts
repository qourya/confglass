import { share_links, glass_transform, decode, decode_recipient, encode, encode_recipient, initSync } from './wasm/npv.js';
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

type GlassJob = { action: 'glass'; input: Uint8Array; encrypt: boolean; text: boolean };
self.onmessage = ({ data }: MessageEvent<Job | GlassJob>) => {
  if (data.action === 'glass') {
    const random = new Uint8Array(data.encrypt ? 44 : 0);
    try {
      if (data.encrypt) crypto.getRandomValues(random);
      const encoded = new Uint8Array(glass_transform(data.input, data.encrypt, data.text, random));
      reply({encoded}, [encoded.buffer]);
    } catch (e) {
      reply({error: typeof e === 'string' ? e : 'Failure'});
    } finally {
      random.fill(0);
      data.input.fill(0);
    }
    return;
  }
  const { input, secret, action, access } = data;
  const recipient = access === 'recipient';
  const entropy = new Uint8Array(action === 'open' ? 0 : recipient ? 136 : access === 'password' ? 72 : 0);
  try {
    if (action === 'share') {
      reply({links: JSON.parse(share_links(input))});
    } else if (action === 'open') {
      const read = recipient ? decode_recipient : decode;
      reply({ opened: JSON.parse(read(input, secret)) });
    } else {
      if (entropy.length) crypto.getRandomValues(entropy);
      const encoded = new Uint8Array(recipient
        ? encode_recipient(input, secret, entropy, new Date().toISOString())
        : encode(input, access === 'password', secret, entropy));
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
