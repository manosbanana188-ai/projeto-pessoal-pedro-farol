// Carrega os scripts do navegador no Node, com DOMParser do linkedom.
import { DOMParser } from 'linkedom';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

globalThis.DOMParser = DOMParser;
export const root = join(dirname(fileURLToPath(import.meta.url)), '..');

for (const f of ['sites', 'parser', 'mitre', 'route', 'analyzer', 'kql', 'qr', 'online']) {
  await import(join(root, 'web', 'js', f + '.js'));
}

export const { FarolParser, FarolAnalyzer, FarolKQL, FarolMitre, FarolRoute, FarolQR, FarolOnline } = globalThis;

export function amostra(nome) {
  return new Uint8Array(readFileSync(join(root, 'amostras', nome)));
}

export function analisar(bytes, extra) {
  const msg = FarolParser.parse(bytes);
  const result = FarolAnalyzer.analyze(msg, extra);
  return { msg, result };
}

export function eml(texto) {
  return new TextEncoder().encode(texto.replace(/\r?\n/g, '\r\n'));
}
