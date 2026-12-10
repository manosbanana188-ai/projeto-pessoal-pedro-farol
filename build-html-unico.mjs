// Gera dist/html/*.html: cada página num arquivo só (CSS, fontes e JS embutidos).
// Limites desta versão: sem leitura de QR em PDF e sem país por IP (precisam de arquivos à parte).
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const web = join(root, 'web');
const out = join(root, 'dist', 'html');
mkdirSync(out, { recursive: true });

const b64 = (p) => readFileSync(join(web, p)).toString('base64');
const hash = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

let css = readFileSync(join(web, 'css', 'farol.css'), 'utf8')
  .replace(/url\(\.\.\/(fonts\/[^)]+\.woff2)\)/g, (_, p) => `url(data:font/woff2;base64,${b64(p)})`);
const icon = `data:image/svg+xml;base64,${b64('img/icon.svg')}`;

for (const page of ['index', 'analisar', 'como-funciona']) {
  let html = readFileSync(join(web, page + '.html'), 'utf8');
  const srcs = [...html.matchAll(/<script src="([^"]+)"><\/script>/g)].map((m) => m[1]);
  const js = srcs.map((s) => readFileSync(join(web, s), 'utf8')).join('\n').replace(/<\/script/gi, '<\\/script');
  const csp = [
    "default-src 'none'",
    `script-src ${js ? hash(js) : "'none'"}`,
    `style-src ${hash(css)}`,
    'font-src data:', 'img-src data:', "connect-src 'none'", "worker-src 'none'",
    "form-action 'none'", "base-uri 'none'", "object-src 'none'"
  ].join('; ');
  html = html
    .replace(/<meta http-equiv="Content-Security-Policy" content="[^"]+">/, () => `<meta http-equiv="Content-Security-Policy" content="${csp}">`)
    .replace(/<link rel="preload"[^>]+>\n/g, '')
    .replace('<link rel="icon" href="img/icon.svg" type="image/svg+xml">', () => `<link rel="icon" href="${icon}">`)
    .replace('<link rel="stylesheet" href="css/farol.css">', () => `<style>${css}</style>`);
  if (js) html = html.replace(/(<script src="[^"]+"><\/script>\s*)+/, () => `<script>${js}</script>\n`);
  if (/src="(js|vendor)\//.test(html) || html.includes('href="css/')) throw new Error('recurso externo sobrando em ' + page);
  writeFileSync(join(out, page + '.html'), html);
  console.log(`dist/html/${page}.html  ${(html.length / 1024).toFixed(0)} KB`);
}
