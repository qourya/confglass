// Assemble a downloadable, self-contained copy from the same static production build.
import { mkdirSync, readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';

const read = (file) => readFileSync(file, 'utf8');
const uri = (type, file) => 'data:' + type + ';base64,' + readFileSync(file).toString('base64');
const hash = (s) => "'sha256-" + createHash('sha256').update(s).digest('base64') + "'";
const cargo = (...args) => execFileSync('cargo', args, { encoding: 'utf8', maxBuffer: 8 * 1024 ** 2 });
const target = 'wasm32-unknown-unknown';
const { packages } = JSON.parse(cargo('metadata', '--locked', '--format-version=1', '--filter-platform', target));
const tree = new Set(cargo('tree', '--locked', '--target', target, '--prefix', 'none', '-e', 'normal',
  '--no-dedupe').trim().split('\n'));
const licenses = new Map();
function notice(label, path) {
  const text = read(path).trim();
  licenses.set(text, [...(licenses.get(text) ?? []), label]);
}
notice('NPV Tunnel NPVT Converter', 'static/npv-reference-license.txt');
notice('Geist', 'static/geist-license.txt');
notice('Svelte', 'node_modules/svelte/LICENSE.md');
for (const p of packages) {
  const name = p.name + ' v' + p.version;
  if (!tree.has(name)) continue;
  const dir = dirname(p.manifest_path);
  notice(name, join(dir, p.name === 'subtle' ? 'LICENSE' : 'LICENSE-MIT'));
  if (p.name === 'unicode-ident') notice(name, join(dir, 'LICENSE-UNICODE'));
}
const notices = [...licenses].map(([text, names]) => names.join(', ') + '\n\n' + text).join('\n\n');
writeFileSync('build/THIRD-PARTY.txt', notices + '\n');

const icon = uri('image/svg+xml', 'build/glass.svg');
const font = readdirSync('build/opener').find((file) => file.endsWith('.woff2'));
const css = read('build/opener/opener.css').replace('./' + font, uri('font/woff2', 'build/opener/' + font));
const js = read('build/opener/opener.js').replaceAll('./glass.svg', icon);
if (/<\/script/i.test(js) || /<\/style/i.test(css) || notices.includes('-->')) throw Error('Cannot safely inline build');
const policy = [
  "default-src 'none'", "connect-src 'none'", "base-uri 'none'", "form-action 'none'",
  'worker-src blob:', 'img-src data:', 'font-src data:', 'style-src ' + hash(css),
  'script-src ' + hash(js) + " 'wasm-unsafe-eval'"
].join('; ');
const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="x-dns-prefetch-control" content="off">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<title>NPV opener · Confglass</title>
<link rel="icon" href="${icon}">
<style>${css}</style>
</head>
<body>
<div id="opener"><noscript>Enable JavaScript to run the offline opener.</noscript></div>
<script type="module">${js}</script>
<!-- Third-party notices
${notices}
-->
</body>
</html>
`;
writeFileSync('build/Confglass.html', html);
mkdirSync('build/seal', {recursive:true});
writeFileSync('build/seal/index.html', html);
