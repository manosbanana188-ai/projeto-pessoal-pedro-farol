#!/usr/bin/env node
// Mede a acurácia do Farol em bases rotuladas de e-mails.
//
// Uso:
//   npm run avaliar -- --phishing <pasta|arquivo.mbox> --legitimos <pasta|arquivo.mbox> [--saida AVALIACAO.md]
//
// Aceita pastas com arquivos .eml (busca recursiva) e arquivos mbox (vários e-mails num arquivo só,
// como o corpus de phishing de José Nazario). Arquivos sem extensão dentro das pastas
// (formato do corpus SpamAssassin) também são lidos como um e-mail cada.
//
// Limite: roda no Node, então não lê QR codes nem PDFs (isso só existe no navegador).
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, extname, join } from 'node:path';
import { DOMParser } from 'linkedom';

globalThis.DOMParser = DOMParser;
const root = new URL('..', import.meta.url).pathname;
for (const f of ['sites', 'parser', 'mitre', 'route', 'analyzer']) await import(join(root, 'web', 'js', f + '.js'));
const { FarolParser, FarolAnalyzer } = globalThis;

function args() {
  const a = process.argv.slice(2);
  const o = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith('--')) o[a[i].slice(2)] = a[i + 1], i++;
  }
  if (!o.phishing || !o.legitimos) {
    console.error('Uso: npm run avaliar -- --phishing <pasta|mbox> --legitimos <pasta|mbox> [--saida AVALIACAO.md]');
    process.exit(2);
  }
  return o;
}

function* splitMbox(buf) {
  const text = buf.toString('latin1');
  const parts = text.split(/\r?\n(?=From [^\r\n]*\d{4}\r?\n)/);
  for (const p of parts) {
    const body = p.replace(/^From [^\r\n]*\r?\n/, '');
    if (body.trim()) yield Buffer.from(body.replace(/^>(>*From )/gm, '$1'), 'latin1');
  }
}

function* emails(path) {
  const st = statSync(path);
  if (st.isDirectory()) {
    for (const name of readdirSync(path).sort()) {
      if (name.startsWith('.') || /^cmds$/i.test(name)) continue;
      yield* emails(join(path, name));
    }
    return;
  }
  const buf = readFileSync(path);
  const head = buf.subarray(0, 5).toString('latin1');
  if (extname(path).toLowerCase() === '.mbox' || head === 'From ') {
    let i = 0;
    for (const m of splitMbox(buf)) yield { id: `${basename(path)}#${++i}`, bytes: new Uint8Array(m) };
  } else {
    yield { id: basename(path), bytes: new Uint8Array(buf) };
  }
}

function run(path, label) {
  const out = [];
  for (const e of emails(path)) {
    try {
      const msg = FarolParser.parse(e.bytes);
      if (!msg.headers.length) continue;
      const r = FarolAnalyzer.analyze(msg);
      out.push({ id: e.id, label, verdict: r.verdict, score: r.score, ids: r.indicators.filter((i) => i.level !== 'ok' && i.weight).map((i) => i.id) });
    } catch (err) {
      out.push({ id: e.id, label, verdict: 'erro', score: 0, ids: [], error: err.message });
    }
  }
  return out;
}

function metrics(rows, positive) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const r of rows) {
    const pred = positive.includes(r.verdict);
    if (r.label === 'phishing') pred ? tp++ : fn++;
    else pred ? fp++ : tn++;
  }
  const precision = tp / (tp + fp || 1);
  const recall = tp / (tp + fn || 1);
  const f1 = (2 * precision * recall) / (precision + recall || 1);
  const fpr = fp / (fp + tn || 1);
  return { tp, fp, tn, fn, precision, recall, f1, fpr };
}

const pct = (x) => (x * 100).toFixed(1).replace('.', ',') + '%';
const o = args();
const t0 = Date.now();
const rows = [...run(o.phishing, 'phishing'), ...run(o.legitimos, 'legitimo')];
const strict = metrics(rows, ['phishing']);
const lenient = metrics(rows, ['phishing', 'suspeito']);
const nP = rows.filter((r) => r.label === 'phishing').length;
const nL = rows.length - nP;

const freq = {};
for (const r of rows) for (const id of new Set(r.ids)) {
  freq[id] = freq[id] || { phishing: 0, legitimo: 0 };
  freq[id][r.label]++;
}
const top = Object.entries(freq).sort((a, b) => (b[1].phishing + b[1].legitimo) - (a[1].phishing + a[1].legitimo)).slice(0, 20);

const md = [
  '# Avaliação do Farol',
  '',
  `Gerado em ${new Date().toISOString().slice(0, 10)} · ${nP} e-mails de phishing · ${nL} legítimos · ${((Date.now() - t0) / 1000).toFixed(1)} s`,
  '',
  `Bases: \`${o.phishing}\` (phishing) e \`${o.legitimos}\` (legítimos).`,
  '',
  '| Critério | Precisão | Recall | F1 | Falso positivo |',
  '|---|---:|---:|---:|---:|',
  `| Só **Phishing** conta como detecção | ${pct(strict.precision)} | ${pct(strict.recall)} | ${pct(strict.f1)} | ${pct(strict.fpr)} |`,
  `| **Phishing ou Suspeito** contam | ${pct(lenient.precision)} | ${pct(lenient.recall)} | ${pct(lenient.f1)} | ${pct(lenient.fpr)} |`,
  '',
  `Matriz (só Phishing): VP ${strict.tp} · FP ${strict.fp} · VN ${strict.tn} · FN ${strict.fn}`,
  '',
  '## Indicadores mais frequentes',
  '',
  '| Indicador | Em phishing | Em legítimos |',
  '|---|---:|---:|',
  ...top.map(([id, f]) => `| \`${id}\` | ${f.phishing} (${pct(f.phishing / (nP || 1))}) | ${f.legitimo} (${pct(f.legitimo / (nL || 1))}) |`),
  '',
  'Limite: a avaliação roda no Node, sem leitura de QR codes e PDFs.',
  ''
].join('\n');

console.log(md);
if (o.saida) writeFileSync(o.saida, md);
