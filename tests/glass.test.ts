import {createDecipheriv, hkdfSync, randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {expect, test} from 'vitest';
import {initSync, glass_transform as transform} from '../src/lib/wasm/npv.js';

initSync({module:readFileSync('src/lib/wasm/npv_bg.wasm')});
test('binary envelope opens independently and cannot be substituted for text', () => {
  const input = randomBytes(257);
  const frame = Buffer.from(transform(input,true,false,randomBytes(44)));
  const key = Buffer.from(hkdfSync('sha256','Confglass public sharing format',frame.subarray(9,41),'Confglass/v1/AES-256-GCM',32));
  const cipher = createDecipheriv('aes-256-gcm',key,frame.subarray(41,53));
  cipher.setAAD(frame.subarray(0,53));
  cipher.setAuthTag(frame.subarray(-16));
  expect(Buffer.concat([cipher.update(frame.subarray(53,-16)),cipher.final()])).toEqual(input);
  expect(() => transform(Buffer.from('cg1.'+frame.toString('base64url')),false,true,[])).toThrow('GlassInvalid');
  const token = Buffer.from(transform(Buffer.from('\uFEFFسلام'),true,true,randomBytes(44)));
  expect(() => transform(Buffer.from(token.toString().slice(4),'base64url'),false,false,[])).toThrow('GlassInvalid');
  expect(Buffer.from(transform(token,false,true,[])).toString()).toBe('\uFEFFسلام');
});
test('exact size boundaries for text and files', () => {
  for(const text of [true,false]) {
    const limit = (text?1:16)*1024*1024;
    const input = Buffer.alloc(limit,65);
    const frame = transform(input,true,text,randomBytes(44));
    expect(input.equals(transform(frame,false,text,[]))).toBe(true);
    expect(() => transform(Buffer.alloc(limit+1),true,text,randomBytes(44))).toThrow('GlassSize');
  }
});
