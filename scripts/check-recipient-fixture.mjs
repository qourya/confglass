// Optional offline conformance check. Only accept the pinned, public test vector.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { strict as assert } from 'node:assert';
import { initSync, decode, decode_recipient } from '../src/lib/wasm/npv.js';

const bytes = readFileSync(process.argv[2]);
assert.equal(createHash('sha256').update(bytes).digest('hex'),
  'dc9da98fba6b4b9c9f08f04592b858ddc5d2bd71bc3f1ce0ed1742f270b670a6',
  'Expected the unmodified public cross-language fixture. See docs/REFERENCES.md.');
const fixture = JSON.parse(bytes.toString());
const file = Buffer.from(fixture.envelopeB64, 'base64url');
initSync({module: readFileSync('src/lib/wasm/npv_bg.wasm')});
assert.throws(() => decode(file, []), e => e === 'RecipientKey');
assert.throws(() => decode_recipient(file, Buffer.from(fixture.recipientPrivKeyDB64)), e => e === 'Issuer');
console.log('Verified the signed v1 vector and recognized its authenticated issuer pointer.');
