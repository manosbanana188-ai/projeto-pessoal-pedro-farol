import { test } from 'node:test';
import assert from 'node:assert/strict';
import { amostra, analisar, FarolAnalyzer, FarolKQL, FarolMitre, FarolRoute, FarolParser } from './setup.mjs';

test('detecta domínios que imitam marcas e ignora os oficiais', () => {
  const look = (h) => FarolAnalyzer.brandLookalike(h);
  assert.equal(look('micros0ft-suporte.com').kind, 'troca');
  assert.equal(look('microsoft-suporte.com').kind, 'nome');
  assert.equal(look('gooogle.com').kind, 'digitacao');
  assert.equal(look('arnazon.com.br').brand, 'Amazon');
  assert.equal(look('login.microsoftonline.com'), null);
  assert.equal(look('faturas.itau.com.br'), null);
  assert.equal(look('pineapple.com'), null);
});

test('desarma URLs', () => {
  assert.equal(FarolAnalyzer.defang('http://evil.com/a.b'), 'hxxp://evil[.]com/a.b');
});

test('KQL: valores do e-mail viram literais seguros', () => {
  assert.equal(FarolKQL.str('a"b\\c\nd'), '"a\\"b\\\\c\\nd"');
  const { result } = analisar(amostra('01-phishing-microsoft.eml'));
  result.attachments.forEach((a) => { a.sha256 = 'a'.repeat(64); });
  const q = FarolKQL.build(result);
  assert.deepEqual(q.map((x) => x.id), ['recebidos', 'cliques', 'mesmos-links', 'anexos-email', 'anexos-endpoint']);
  assert.match(q[0].query, /SenderFromAddress =~ "no-reply@micros0ft-suporte.com"/);
  assert.match(q[0].query, /SenderIPv4 == "185.193.12.7"/);
});

test('KQL: assunto com aspas e quebra não escapa do literal', () => {
  const m = FarolParser.parse(new TextEncoder().encode('From: x@y.com\r\nSubject: oi" or 1==1 //\r\n\r\nb'));
  const r = FarolAnalyzer.analyze(m);
  const q = FarolKQL.build(r)[0].query;
  assert.match(q, /Subject == "oi\\" or 1==1 \/\/"/);
});

test('MITRE: todo mapeamento aponta para técnica conhecida', () => {
  for (const [ind, list] of Object.entries(FarolMitre.MAP)) {
    for (const t of list) assert.ok(FarolMitre.TECHNIQUES[t], `${ind} → ${t}`);
  }
  assert.equal(FarolMitre.info('T1566.002').url, 'https://attack.mitre.org/techniques/T1566/002/');
});

test('rota: ordena da origem ao destino, acha origem pública e horário fora de ordem', () => {
  const { msg } = analisar(amostra('01-phishing-microsoft.eml'));
  const r = FarolRoute.parse(msg);
  assert.equal(r.hops.length, 3);
  assert.equal(r.hops[0].ip, '10.0.0.5');
  assert.equal(r.hops[0].isPrivate, true);
  assert.equal(r.origin.ip, '185.193.12.7');
  assert.match(r.outOfOrder, /antes do anterior/);
});

test('rota: e-mail legítimo não tem horário fora de ordem', () => {
  const { msg } = analisar(amostra('03-seguro-reuniao.eml'));
  const r = FarolRoute.parse(msg);
  assert.equal(r.outOfOrder, '');
  assert.equal(r.origin, null); // só rede interna
});
