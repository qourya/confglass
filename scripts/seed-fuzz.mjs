import { mkdirSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { fixture, sample } from '../tests/fixtures.ts';

const dir = 'fuzz/corpus/formats/';
mkdirSync(dir, { recursive: true });
for (const v of [0, 1, 5]) writeFileSync(dir + 'v' + v, fixture(v, randomUUID()));
writeFileSync(dir + 'plain', JSON.stringify(sample));
writeFileSync(dir + 'open', 'NPVO1\n' + JSON.stringify(sample));
