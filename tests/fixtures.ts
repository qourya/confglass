// Independent Node crypto producer, synthetic inputs only. See docs/REFERENCES.md.
import { createCipheriv, hkdfSync, pbkdf2Sync, randomBytes } from 'node:crypto';

const join = (...args: Uint8Array[]) => Buffer.concat(args);
function u32(v: number) { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; }
function u16(v: number) { const b = Buffer.alloc(2); b.writeUInt16BE(v); return b; }
function block(b: Buffer) { return join(u32(b.length), b); }
function json(value: unknown) { return Buffer.from(JSON.stringify(value)); }
function seal(key: Buffer, nonce: Buffer, text: Buffer, aad: Buffer) {
  const aead = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  aead.setAAD(aad, { plaintextLength: text.length });
  return join(aead.update(text), aead.final(), aead.getAuthTag());
}

export const sample = { configs: [{ name: 'Offline test', server: 'demo.invalid', port: 443 }] };
export function fixture(version: 0 | 1 | 5, password: string, duplicate = false) {
  const salt = randomBytes(16), dek = randomBytes(32), iv = randomBytes(12), nonce = randomBytes(12);
  const iters = 1000;
  const kek = pbkdf2Sync(password, salt, iters, 32, 'sha256');
  const wrapped = join(iv, seal(kek, iv, dek, salt));
  function envelope(header: Buffer, body: Buffer) {
    return join(Buffer.from('NPVS'), Buffer.of(version), block(header), nonce, block(body), Buffer.alloc(64));
  }
  if (version !== 5) {
    const header = json({ v: version, passphrase: { kdf: 'pbkdf2-hmac-sha256', iters,
      salt: salt.toString('base64'), wrap: wrapped.toString('base64url') } });
    return envelope(header, seal(dek, nonce, json(sample), header));
  }
  const prefix = join(Buffer.of(1), randomBytes(49), Buffer.of(1), u16(0), u32(iters), salt, wrapped);
  const metaKey = Buffer.from(hkdfSync('sha256', dek, nonce, 'NPVS-v5/metadata', 32));
  const header = join(prefix, block(seal(metaKey, nonce, json({ policy: {} }), prefix)));
  const id = randomBytes(32);
  function field(seq: number, text: Buffer) {
    const info = join(Buffer.from('NPV-fields-v1/field/'), u16(seq));
    const key = Buffer.from(hkdfSync('sha256', dek, id, info, 32));
    const aad = join(Buffer.from('NPV-fields-v1/record/'), id, u16(seq), u32(text.length));
    const ciphertext = seal(key, Buffer.alloc(12), text, aad);
    return join(u16(seq), u16(0), u16(ciphertext.length), ciphertext);
  }
  const table = json({ configs: [{ name: 10, host: 20, configType: 5, port: 443 }] });
  const label = field(10, Buffer.from('  demo  '));
  return envelope(header, join(Buffer.from('NPF\x01'), id, u16(3), label,
    duplicate ? label : field(20, json('npvs1:ZGVtby5pbnZhbGlk')), field(65535, table)));
}
