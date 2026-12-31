import { createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { decode, encode, initSync } from '../src/lib/wasm/npv.js';
import { fixture, sample } from './fixtures';

initSync({ module: readFileSync('src/lib/wasm/npv_bg.wasm') });
const pass = Buffer.from('  synthetic  🔐  ');
const bytes = Buffer.from(JSON.stringify(sample));

test.each([0, 1, 5] as const)('independent v%i password import, truncation and authentication', (v) => {
  const file = fixture(v, pass.toString());
  const opened = JSON.parse(decode(file, pass));
  expect(opened.format).toBe('NPVS v' + v);
  if (v === 5) expect(JSON.parse(opened.references).configs[0].host).toBe(20);
  expect(JSON.parse(opened.text)).toEqual(v === 5 ?
    { configs: [{ name: '  demo  ', host: 'demo.invalid', configType: 5, port: 443 }] } : sample);
  expect(() => decode(file, [])).toThrow('Password');
  expect(() => decode(file, Buffer.from('other'))).toThrow('Authentication');
  for (let i=0; i<file.length; i++) expect(() => decode(file.subarray(0,i), [])).toThrow();
  for (const index of [file.length - 65, 9 + file.readUInt32BE(5), ...(v === 5 ? [9 + file.readUInt32BE(5) - 1] : [])]) {
    const bad = Buffer.from(file);
    bad[index] ^= 1;
    expect(() => decode(bad, pass)).toThrow('Authentication');
  }
});

test('rejects repeated record IDs and missing app keys', () => {
  expect(() => decode(fixture(5, pass.toString(), true), pass)).toThrow('Damaged');
  const locked = fixture(5, pass.toString());
  locked[9 + 50] = 2;
  expect(() => decode(locked, pass)).toThrow('AppKey');
});

test('password export round trips and independently opens in Node', () => {
  const file = Buffer.from(encode(bytes,true,pass,randomBytes(72)));
  expect(JSON.parse(JSON.parse(decode(file,pass)).text)).toEqual(sample);
  expect(file.subarray(0,5).toString()).toBe('NPVS\x01');
  expect(file.subarray(-64)).toEqual(Buffer.alloc(64));
  expect(file.includes(bytes)).toBe(false);
  function unseal(key: Buffer, packet: Buffer, aad: Buffer) {
    const aead = createDecipheriv('chacha20-poly1305', key, packet.subarray(0,12), {authTagLength:16});
    aead.setAuthTag(packet.subarray(-16));
    aead.setAAD(aad, {plaintextLength:packet.length-28});
    return Buffer.concat([aead.update(packet.subarray(12,-16)),aead.final()]);
  }
  const offset = 9 + file.readUInt32BE(5);
  const header = file.subarray(9,offset);
  const params = JSON.parse(header.toString()).passphrase;
  const salt = Buffer.from(params.salt,'base64url');
  expect(params.iters).toBe(600000);
  const key = unseal(pbkdf2Sync(pass,salt,params.iters,32,'sha256'),Buffer.from(params.wrap,'base64url'),salt);
  const body = Buffer.concat([file.subarray(offset,offset+12),file.subarray(offset+16,-64)]);
  expect(JSON.parse(unseal(key,body,header).toString())).toEqual(sample);
});
