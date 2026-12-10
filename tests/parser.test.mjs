import { test } from 'node:test';
import assert from 'node:assert/strict';
import { eml, FarolParser, FarolAnalyzer } from './setup.mjs';

test('decodifica palavras codificadas (RFC 2047) em B e Q', () => {
  const m = FarolParser.parse(eml('From: =?UTF-8?B?Sm/Do28=?= <a@b.com>\nSubject: =?UTF-8?Q?Reuni=C3=A3o_hoje?=\n\ncorpo'));
  assert.equal(m.get('subject'), 'Reunião hoje');
  assert.match(m.get('from'), /^João/);
});

test('decodifica quoted-printable e charset latin-1', () => {
  const bytes = new Uint8Array([...new TextEncoder().encode('From: a@b.com\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCobran=E7a em aberto=\r\n hoje')]);
  assert.equal(FarolParser.parse(bytes).text, 'Cobrança em aberto hoje');
});

test('lê nome de anexo em RFC 2231 (filename*)', () => {
  const m = FarolParser.parse(eml([
    'From: a@b.com', 'Content-Type: multipart/mixed; boundary="X"', '', '--X', 'Content-Type: text/plain', '', 'oi',
    '--X', "Content-Type: application/octet-stream", "Content-Disposition: attachment; filename*=utf-8''relat%C3%B3rio.pdf.exe",
    'Content-Transfer-Encoding: base64', '', 'TVqQAA==', '--X--'
  ].join('\n')));
  assert.equal(m.attachments[0].filename, 'relatório.pdf.exe');
  const r = FarolAnalyzer.analyze(m);
  assert.ok(r.indicators.some((i) => i.id === 'att-exec'));
  assert.ok(r.indicators.some((i) => i.id === 'att-double'));
});

test('limita multipart aninhado demais sem travar', () => {
  let s = 'From: a@b.com\nContent-Type: multipart/mixed; boundary="b0"\n\n';
  for (let i = 0; i < 40; i++) s += `--b${i}\nContent-Type: multipart/mixed; boundary="b${i + 1}"\n\n`;
  const m = FarolParser.parse(eml(s));
  assert.ok(m.warnings.some((w) => /aninhado/.test(w)));
});

test('arquivo sem cabeçalhos é reconhecido como inválido', () => {
  const lixo = new Uint8Array(4096).map((_, i) => (i * 7919) % 256);
  assert.equal(FarolParser.parse(lixo).headers.length, 0);
});

test('cabeçalho gigante não degrada o parser de endereço', () => {
  const t = Date.now();
  const m = FarolParser.parse(eml('From: ' + '"a'.repeat(500000) + '\nSubject: x\n\ny'));
  FarolAnalyzer.analyze(m);
  assert.ok(Date.now() - t < 3000);
});

test('caractere RLO no nome do anexo é sinalizado e neutralizado na tela', () => {
  const m = FarolParser.parse(eml([
    'From: a@b.com', 'Content-Type: multipart/mixed; boundary="X"', '', '--X',
    'Content-Type: application/octet-stream; name="fatura‮fdp.exe"', 'Content-Disposition: attachment', '', 'x', '--X--'
  ].join('\n')));
  const r = FarolAnalyzer.analyze(m);
  assert.ok(r.indicators.some((i) => i.id === 'att-rlo'));
  assert.ok(!/‮/.test(r.attachments[0].filename));
});
