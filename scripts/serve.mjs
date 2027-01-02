// Loopback-only production build server for local testing.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';

const mime = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.txt': 'text/plain' };
createServer(async (request, response) => {
  // The Pages branch serves the self-contained document at the project root.
  const path = request.url === '/confglass/' ? '/Confglass.html'
    : request.url === '/seal/' || request.url === '/confglass/seal/' ? '/seal/index.html'
    : request.url === '/confglass/Confglass.html' ? '/Confglass.html'
    : request.url === '/' ? '/index.html' : request.url;
  if (!/^\/[\w./-]+$/.test(path) || path.includes('..') || !mime[extname(path)]) {
    response.writeHead(404).end();
    return;
  }
  try {
    const bytes = await readFile('build' + path);
    response.setHeader('Content-Type', mime[extname(path)]);
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
    response.end(bytes);
  } catch { response.writeHead(404).end(); }
}).listen(4173, '127.0.0.1');
