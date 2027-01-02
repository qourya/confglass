// Generate disposable test data in a user-selected scratch directory. Never log links.
import {initSync,share_links} from '../src/lib/wasm/npv.js';
import {exportCases} from '../tests/share-fixtures.ts';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {strict as assert} from 'node:assert';
const dir=process.argv[2];
assert(dir,'Supply a new directory outside the repository');
initSync({module:readFileSync('src/lib/wasm/npv_bg.wasm')});
const configs=exportCases();
const report=JSON.parse(share_links(Buffer.from(JSON.stringify({configs}))));
for(const row of report.items) assert(row.uri,'No URI for '+row.index+' '+row.errors.join(', '));
for(const [name,content] of [['uris.txt',report.plain],['subscription.txt',report.encoded],['expected.json',JSON.stringify(configs)]]) {
  writeFileSync(join(dir,name),content,{flag:'wx',mode:0o600});
}
console.log('Created '+configs.length+' disposable profiles.');
