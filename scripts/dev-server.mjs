#!/usr/bin/env node
// Servidor local para desenvolvimento: serve web/ e as rotas /api/* da função.
// Uso: node scripts/dev-server.mjs [porta]   (FAROL_FAKE=1 usa respostas simuladas, sem internet)
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';
import { handle } from '../web/api/_core.js';

const root = join(fileURLToPath(new URL('..', import.meta.url)), 'web');
const port = Number(process.argv[2] || 8080);
const fake = process.env.FAROL_FAKE ? (await import('../tests/fixtures/fake-fetch.mjs')).fakeFetch() : null;
const delay = Number(process.env.FAROL_FAKE_DELAY || 0);
const fetchFn = fake ? (u, i) => new Promise((r) => setTimeout(r, delay)).then(() => fake(u, i)) : fetch;
const env = process.env.FAROL_FAKE ? { VT_API_KEY: 'x', GSB_API_KEY: 'x', URLHAUS_AUTH_KEY: 'x', URLSCAN_API_KEY: 'x' } : process.env;
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.json': 'application/json', '.bin': 'application/octet-stream', '.pfb': 'application/octet-stream', '.txt': 'text/plain' };

createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  if (url.pathname.startsWith('/api/')) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const request = new Request(url, { method: req.method, headers: req.headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : Buffer.concat(chunks) });
    const route = url.pathname.slice(5).replace(/\/$/, '');
    const r = await handle(request, env, route, fetchFn);
    res.writeHead(r.status, Object.fromEntries(r.headers));
    res.end(Buffer.from(await r.arrayBuffer()));
    return;
  }
  let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '');
  if (path.endsWith('/')) path += 'index.html';
  const file = join(root, path);
  if (!file.startsWith(root) || /[\\/]api[\\/]/.test(file)) { res.writeHead(404); res.end(); return; }
  try {
    await stat(file);
    res.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream' });
    res.end(await readFile(file));
  } catch (e) {
    res.writeHead(404); res.end('não encontrado');
  }
}).listen(port, () => console.log(`Farol em http://localhost:${port}` + (process.env.FAROL_FAKE ? ' (consultas simuladas)' : '')));
