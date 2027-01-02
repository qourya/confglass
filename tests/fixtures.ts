// Independent Node crypto producer, synthetic inputs only. See docs/REFERENCES.md.
import { createCipheriv, hkdfSync, pbkdf2Sync, randomBytes, createECDH, createHash, ECDH, generateKeyPairSync, sign } from 'node:crypto';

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
export function fixture(version: 0 | 1 | 5, password: string, duplicate = false, defaults = false, collision = false) {
  const salt = randomBytes(16), dek = randomBytes(32), iv = randomBytes(12), nonce = randomBytes(12);
  const iters = defaults ? 600000 : 1000;
  const kek = pbkdf2Sync(password, salt, iters, 32, 'sha256');
  const wrapped = join(iv, seal(kek, iv, dek, salt));
  function envelope(header: Buffer, body: Buffer) {
    return join(Buffer.from('NPVS'), Buffer.of(version), block(header), nonce, block(body), Buffer.alloc(64));
  }
  if (version !== 5) {
    const header = json({ v: version, passphrase: { ...(defaults ? {} : {kdf: 'pbkdf2-hmac-sha256', iters}),
      salt: salt.toString('base64'), wrap: wrapped.toString('base64url') } });
    return envelope(header, seal(dek, nonce, json(sample), header));
  }
  const prefix = join(Buffer.of(1), randomBytes(49), Buffer.of(1), u16(0), u32(iters), salt, wrapped);
  return compact(prefix, dek, nonce, {}, duplicate, false, collision);
}

function compact(prefix: Buffer, dek: Buffer, nonce: Buffer, policy: unknown, duplicate = false, issuer = false, collision = false) {
  const metaKey = Buffer.from(hkdfSync('sha256', dek, nonce, 'NPVS-v5/metadata', 32));
  const header = join(prefix, block(seal(metaKey, nonce, json({policy}), prefix)));
  const id = randomBytes(32);
  function field(seq: number, text: Buffer) {
    const info = join(Buffer.from('NPV-fields-v1/field/'), u16(seq));
    const key = Buffer.from(hkdfSync('sha256', dek, id, info, 32));
    const aad = join(Buffer.from('NPV-fields-v1/record/'), id, u16(seq), u32(text.length));
    const ciphertext = seal(key, Buffer.alloc(12), text, aad);
    return join(u16(seq), u16(0), u16(ciphertext.length), ciphertext);
  }
  const table = json(issuer ? {kind:'v2-issuer'} : collision ? {configs:[
    {name:10,v2rayProfile:{configType:10,server:20,serverPort:20,port:20,alterId:10,subscriptionId:10,flow:10},other:{host:20}},
    {host:20,port:10,configType:20,unknown:[10,20]}
  ]} : { configs: [{ name: 10, host: 20, configType: 5, port: 443 }] });
  const label = field(10, Buffer.from('  demo  '));
  const body = join(Buffer.from('NPF\x01'), id, u16(3), label,
    duplicate ? label : field(20, json('npvs1:ZGVtby5pbnZhbGlk')), field(65535, table));
  return join(Buffer.from('NPVS'),Buffer.of(5),block(header),nonce,block(body),Buffer.alloc(64));
}

const b64 = (bytes: Buffer) => bytes.toString('base64url');
const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest();
export function recipientFixture(options: {
  compact?: boolean; collision?: boolean; missingPolicy?: boolean; duplicate?: boolean; badWrap?: boolean; badTag?: boolean; badFingerprint?: boolean;
  issuer?: boolean; restrictions?: Record<string, unknown>; mixed?: boolean;
} = {}) {
  const {privateKey, publicKey} = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
  const pub = publicKey.export({format:'jwk'});
  const point = join(Buffer.of(4), Buffer.from(pub.x!, 'base64url'), Buffer.from(pub.y!, 'base64url'));
  const pk = ECDH.convertKey(point, 'prime256v1', undefined, undefined, 'compressed') as Buffer;
  const id = randomBytes(16), dek = randomBytes(32), nonce = randomBytes(12);
  const keys = [0,1].map(() => {
    const pair = generateKeyPairSync('ec', {namedCurve:'prime256v1'}).privateKey;
    const secret = pair.export({format:'jwk'}).d!;
    const ecdh = createECDH('prime256v1');
    ecdh.setPrivateKey(Buffer.from(secret, 'base64url'));
    const pubKey = ecdh.getPublicKey(undefined,'compressed');
    const fp = hash(pubKey);
    const ephemeral = createECDH('prime256v1');
    const ephPub = ephemeral.generateKeys(undefined,'compressed');
    const info = join(Buffer.from('NPVS-v1-wrap'), id);
    const key = Buffer.from(hkdfSync('sha256',ephemeral.computeSecret(pubKey),fp,info,32));
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm',key,iv);
    cipher.setAAD(fp);
    const wrap = join(ephPub, iv, cipher.update(dek), cipher.final(), cipher.getAuthTag());
    if (options.badWrap) wrap[wrap.length-1] ^= 1;
    return {entry:{fp:b64(fp), wrap:b64(wrap)}, secret, publicKey:b64(pubKey), ecdh,
      pem:pair.export({type:'pkcs8',format:'pem'}).toString(),
      pkcs8:pair.export({type:'pkcs8',format:'der'}).toString('base64')};
  });
  const policy = {attestationLevel:'NONE', customServerMessage:'', displayMessage:'', expiresAt:null,
    onlyMobileNetwork:false, ...options.restrictions};
  const recipients = options.duplicate ? [keys[0].entry, keys[0].entry] : keys.map(k=>k.entry);
  if (options.compact) {
    const wraps = recipients.map(r => join(Buffer.from(r.fp,'base64url'),Buffer.from(r.wrap,'base64url')));
    const prefix = join(Buffer.of(1), id, pk, Buffer.of(0), u16(wraps.length), ...wraps);
    return {file:compact(prefix, dek, nonce, options.missingPolicy ? undefined : policy, false, options.issuer, options.collision), keys};
  }
  const header = json({
    configId:b64(id), creator:{fp:b64(options.badFingerprint ? randomBytes(32) : hash(pk)), pk:b64(pk)},
    issuedAt:new Date().toISOString(),
    policy, recipients,
    v:1, ...(options.mixed ? {passphrase:{}} : {})
  });
  const data = options.issuer ? {kind:'v2-issuer',issuerUrl:'https://demo.invalid/'} : sample;
  const body = seal(dek, nonce, json(data), header);
  if (options.badTag) body[body.length-1] ^= 1;
  const frame = join(Buffer.from('NPVS'), Buffer.of(1), block(header), nonce, block(body));
  const signature = sign('sha256',frame,{key:privateKey,dsaEncoding:'ieee-p1363'});
  return {file:join(frame,signature), keys};
}
