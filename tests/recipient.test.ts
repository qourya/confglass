import { createDecipheriv, createHash, createPublicKey, ECDH, hkdfSync, randomBytes, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { decode, decode_recipient, encode_recipient, initSync } from '../src/lib/wasm/npv.js';
import { fixture, recipientFixture, sample } from './fixtures';

initSync({module: readFileSync('src/lib/wasm/npv_bg.wasm')});
const input = Buffer.from(JSON.stringify(sample));
const now = new Date().toISOString();
const parse = (file: Buffer, key: string) => JSON.parse(decode_recipient(file, Buffer.from(key)));
const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest();
const unb64 = (str: string) => Buffer.from(str,'base64url');

test('both recipients can open using a scalar or PKCS#8, with a single optional Base64 layer', () => {
  const {file, keys} = recipientFixture();
  expect(() => decode(file, [])).toThrow('RecipientKey');
  for (const {secret,pkcs8} of keys) {
    for (const key of [secret,pkcs8]) {
      const result = parse(file,key);
      expect(JSON.parse(result.text)).toEqual(sample);
      expect(result.recipient).toBe(true);
    }
    for (const enc of ['base64','base64url'] as const) {
      const wrapped = Buffer.from(file.toString(enc).replace(/.{2}/g,'$&\r\n'));
      expect(JSON.parse(parse(wrapped, secret).text)).toEqual(sample);
      expect(() => parse(Buffer.from(wrapped.toString(enc)), secret)).toThrow();
    }
  }
  expect(() => parse(file, recipientFixture().keys[0].secret)).toThrow('KeyMismatch');
  for (const invalid of ['', 'bad', Buffer.alloc(32).toString('base64'), keys[0].publicKey, 'a'.repeat(4097)]) {
    expect(() => parse(file,invalid)).toThrow('PrivateKey');
  }
  for (const i of [9+file.readUInt32BE(5), file.length-65, file.length-1]) {
    const broken = Buffer.from(file);
    broken[i] ^= 1;
    expect(() => parse(broken, keys[0].secret)).toThrow('Signature');
    expect(() => decode(broken, [])).toThrow('Signature');
  }
  for (let i=0; i<file.length; i++) expect(() => decode(file.subarray(0,i), [])).toThrow();
});

test.each([
  [{badFingerprint:true}, 'Signature'], [{duplicate:true}, 'Damaged'],
  [{badWrap:true}, 'RecipientAuth'], [{badTag:true}, 'RecipientAuth'],
  [{issuer:true}, 'Issuer'], [{mixed:true}, 'MixedMode'],
  [{restrictions:{expiresAt:'2030-01-01'}}, 'Policy'], [{restrictions:{expiresAt:undefined}}, 'Policy'],
  [{restrictions:{onlyMobileNetwork:true}}, 'Policy'], [{restrictions:{attestationLevel:'STRICT'}}, 'Policy'],
  [{restrictions:{futureRestriction:true}}, 'Policy']
] as const)('rejects signed incompatible or corrupt payload %j', (options, code) => {
  const {file,keys} = recipientFixture(options);
  expect(() => parse(file,keys[0].secret)).toThrow(code);
  if (code === 'MixedMode') expect(() => decode(file,[])).toThrow(code);
});

test('fresh recipient export independently verifies and opens using Node cryptography', () => {
  const {keys:[recipient]} = recipientFixture();
  const write = () => Buffer.from(encode_recipient(input,Buffer.from(recipient.publicKey),randomBytes(136),now));
  const file = write();
  expect(file.equals(write())).toBe(false);
  expect(JSON.parse(parse(file,recipient.secret).text)).toEqual(sample);
  expect(file.includes(input)).toBe(false);
  expect(file.subarray(0,5).toString()).toBe('NPVS\x01');
  const end = 9+file.readUInt32BE(5);
  const header = file.subarray(9,end);
  const doc = JSON.parse(header.toString());
  expect(doc.issuedAt).toBe(now);
  const creator = unb64(doc.creator.pk);
  expect(hash(creator)).toEqual(unb64(doc.creator.fp));
  const point = ECDH.convertKey(creator,'prime256v1') as Buffer;
  const key = createPublicKey({format:'jwk',key:{kty:'EC',crv:'P-256',
    x:point.subarray(1,33).toString('base64url'),y:point.subarray(33).toString('base64url')}});
  expect(verify('sha256',file.subarray(0,-64),{key,dsaEncoding:'ieee-p1363'},file.subarray(-64))).toBe(true);
  const wrap = unb64(doc.recipients[0].wrap);
  const fp = hash(unb64(recipient.publicKey));
  expect(unb64(doc.recipients[0].fp)).toEqual(fp);
  const info = Buffer.concat([Buffer.from('NPVS-v1-wrap'),unb64(doc.configId)]);
  const shared = recipient.ecdh.computeSecret(wrap.subarray(0,33));
  const kek = Buffer.from(hkdfSync('sha256',shared,fp,info,32));
  const box = createDecipheriv('aes-256-gcm',kek,wrap.subarray(33,45));
  box.setAAD(fp);
  box.setAuthTag(wrap.subarray(-16));
  const dek = Buffer.concat([box.update(wrap.subarray(45,-16)),box.final()]);
  const body = file.subarray(end+16,-64);
  expect(body.length).toBe(file.readUInt32BE(end+12));
  const cipher = createDecipheriv('chacha20-poly1305',dek,file.subarray(end,end+12),{authTagLength:16});
  cipher.setAAD(header,{plaintextLength:body.length-16});
  cipher.setAuthTag(body.subarray(-16));
  expect(JSON.parse(Buffer.concat([cipher.update(body.subarray(0,-16)),cipher.final()]).toString())).toEqual(sample);
  expect(() => encode_recipient(input,Buffer.from(recipient.secret),randomBytes(136),now)).toThrow('PublicKey');
  expect(() => encode_recipient(input,Buffer.from(recipient.publicKey),randomBytes(72),now)).toThrow('Entropy');
  expect(() => encode_recipient(input,Buffer.from(recipient.publicKey),randomBytes(136),'')).toThrow('Damaged');
});

test('v0/v1 omitted password defaults and Base64 transport are accepted', () => {
  for (const v of [0,1] as const) {
    const pass = randomBytes(12).toString('hex');
    const file = fixture(v,pass,false,true);
    const result = JSON.parse(decode(Buffer.from(file.toString('base64')),Buffer.from(pass)));
    expect(JSON.parse(result.text)).toEqual(sample);
    const bad = Buffer.from(file);
    bad[4] = v === 0 ? 1 : 0;
    expect(() => decode(bad,[])).toThrow('Version');
  }
});

test('compact v5 uses only the explicit matching key and authenticates metadata and every field', () => {
  const {keys,file} = recipientFixture({compact:true});
  expect(() => decode(file,Buffer.from(keys[0].secret))).toThrow('RecipientKey');
  for (const key of keys) {
    const opened = parse(file,key.pem);
    expect(opened.recipient).toBe(true);
    expect(opened.format).toBe('NPVS v5');
    expect(JSON.parse(opened.references).configs[0].host).toBe(20);
    expect(JSON.parse(opened.text).configs[0].host).toBe('demo.invalid');
  }
  expect(() => parse(file,recipientFixture().keys[0].secret)).toThrow('KeyMismatch');
  const end = 9+file.readUInt32BE(5);
  for (const i of [9+1, 9+17, end-1, end, end+16+38+6, file.length-65]) {
    const bad = Buffer.from(file);
    bad[i] ^= 1;
    expect(() => parse(bad,keys[0].secret)).toThrow('RecipientAuth');
  }
  const mixed = Buffer.from(file);
  mixed[9+50] = 1;
  expect(() => decode(mixed,[])).toThrow('MixedMode');
  mixed[9+50] = 2;
  expect(() => parse(mixed,keys[0].secret)).toThrow('AppKey');
  const duplicate = recipientFixture({compact:true,duplicate:true});
  expect(() => decode(duplicate.file,[])).toThrow('Damaged');
  const restricted = recipientFixture({compact:true,restrictions:{onlyMobileNetwork:true}});
  expect(() => parse(restricted.file,restricted.keys[0].secret)).toThrow('Policy');
  const missing = recipientFixture({compact:true,missingPolicy:true});
  expect(() => parse(missing.file,missing.keys[0].secret)).toThrow('Policy');
  const issuer = recipientFixture({compact:true,issuer:true});
  expect(() => parse(issuer.file,issuer.keys[0].secret)).toThrow('Issuer');
  const pass = fixture(5,keys[0].secret);
  expect(() => parse(pass,keys[0].secret)).toThrow('Damaged');
  for (let i=0; i<file.length; i++) expect(() => decode(file.subarray(0,i), [])).toThrow();
});

test('v5 numeric collisions survive authenticated password and recipient imports', () => {
  const secret = randomBytes(10).toString('hex');
  const encrypted = fixture(5,secret,false,false,true);
  const {file,keys} = recipientFixture({compact:true,collision:true});
  for (const opened of [JSON.parse(decode(encrypted,Buffer.from(secret))),parse(file,keys[0].secret)]) {
    const original = JSON.parse(opened.references);
    expect(original.configs[0].v2rayProfile.server).toBe(20);
    const expected = structuredClone(original);
    expected.configs[0].name = '  demo  ';
    expected.configs[0].v2rayProfile.flow = '  demo  ';
    expected.configs[0].v2rayProfile.server = expected.configs[1].host = 'demo.invalid';
    expect(JSON.parse(opened.text)).toEqual(expected);
  }
});
