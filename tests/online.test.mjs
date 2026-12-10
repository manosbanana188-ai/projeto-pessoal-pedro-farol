import { test } from 'node:test';
import assert from 'node:assert/strict';
import { investigate, handle, cleanUrl, cleanDomain, cleanIp, urlscanSubmit, urlscanResult, SOURCES } from '../web/api/_core.js';
import { fakeFetch } from './fixtures/fake-fetch.mjs';

const env = { VT_API_KEY: 'k', GSB_API_KEY: 'k', URLHAUS_AUTH_KEY: 'k', URLSCAN_API_KEY: 'k' };

test('investigação: domínio novo, malicioso e sumido', async () => {
  const r = await investigate({
    dominios: ['centralmeinacional.com.br', 'exemplo.com.br', 'sumiu.com.br'],
    urls: ['https://centralmeinacional.com.br/declarar-mei'], ips: ['185.193.12.7'], remetente: 'exemplo.com.br'
  }, env, fakeFetch());
  const ids = r.achados.map((a) => a.id);
  for (const id of ['net-new-domain', 'net-new-cert', 'net-vt', 'net-gsb', 'net-old-domain', 'net-popular', 'net-dmarc-strict', 'net-rdap-missing', 'net-nxdomain', 'net-owner']) {
    assert.ok(ids.includes(id), 'faltou ' + id);
  }
  const host = r.dominios[0].hospedagem;
  assert.equal(host.ok, true);
  assert.equal(host.data.asn, 'AS64500');
});

test('sem chaves: só fontes abertas, sem chamar serviços pagos', async () => {
  const calls = [];
  const r = await investigate({ dominios: ['exemplo.com.br'], urls: ['https://exemplo.com.br'] }, {}, fakeFetch(calls));
  assert.equal(r.fontes.virustotal, false);
  assert.ok(!calls.some((c) => /virustotal|safebrowsing|urlhaus|urlscan/.test(c)));
});

test('nunca acessa o site suspeito: só os hosts fixos das fontes', async () => {
  const calls = [];
  await investigate({ dominios: ['centralmeinacional.com.br'], urls: ['https://centralmeinacional.com.br/x'] }, env, fakeFetch(calls));
  const allowed = Object.values(SOURCES).map((s) => new URL(s).host);
  for (const c of calls) assert.ok(allowed.includes(new URL(c).host), 'chamada inesperada: ' + c);
});

test('validação de entrada', () => {
  assert.equal(cleanDomain('Exemplo.COM.br.'), 'exemplo.com.br');
  assert.equal(cleanDomain('exemplo.com/../x'), '');
  assert.equal(cleanDomain('localhost'), '');
  assert.equal(cleanIp('10.0.0.1'), '');
  assert.equal(cleanIp('192.168.0.1'), '');
  assert.equal(cleanIp('8.8.8.8'), '8.8.8.8');
  assert.equal(cleanUrl('file:///etc/passwd'), '');
  assert.equal(cleanUrl('http://169.254.169.254/latest'), '');
  assert.equal(cleanUrl('https://exemplo.com.br/a'), 'https://exemplo.com.br/a');
});

test('endpoint: bloqueia outra origem e aceita a mesma', async () => {
  const req = (origin) => new Request('https://farol.exemplo.app/api/investigar', {
    method: 'POST', headers: { origin, host: 'farol.exemplo.app', 'content-type': 'application/json', 'x-forwarded-for': '1.2.3.' + Math.floor(Math.random() * 200) },
    body: JSON.stringify({ dominios: ['exemplo.com.br'] })
  });
  assert.equal((await handle(req('https://site-malicioso.com'), {}, 'investigar', fakeFetch())).status, 403);
  const ok = await handle(req('https://farol.exemplo.app'), {}, 'investigar', fakeFetch());
  assert.equal(ok.status, 200);
  assert.ok((await ok.json()).dominios.length === 1);
});

test('urlscan: envia como não listado e resume o resultado', async () => {
  const { uuid } = await urlscanSubmit('https://centralmeinacional.com.br/declarar-mei', env, fakeFetch());
  const r = await urlscanResult(uuid, env, fakeFetch());
  assert.equal(r.malicioso, true);
  assert.deepEqual(r.marcas, ['Gov.br']);
  await assert.rejects(() => urlscanResult('../../etc', env, fakeFetch()));
});

test('alvos da consulta: só domínios não oficiais, links suspeitos e IP de origem', async () => {
  const { analisar, amostra, FarolOnline, FarolAnalyzer } = await import('./setup.mjs');
  const { result } = analisar(amostra('01-phishing-microsoft.eml'));
  const t = FarolOnline.targets(result);
  assert.ok(t.dominios.includes('micros0ft-suporte.com'));
  assert.ok(!t.dominios.includes('microsoft.com'), 'domínio oficial não precisa ser consultado');
  assert.ok(!t.dominios.includes('gmail.com'));
  assert.deepEqual(t.ips, ['185.193.12.7']);
  assert.ok(t.urls.every((u) => !/microsoft\.com/.test(new URL(u).hostname)));
  // achados online entram na pontuação
  const before = analisar(amostra('03-seguro-reuniao.eml')).result;
  FarolAnalyzer.addFindings(before, [{ id: 'net-new-domain', level: 'alto', weight: 25, title: 'Domínio criado há 2 dias', evidence: 'x', source: 'RDAP' }]);
  assert.equal(before.score, 25);
  assert.equal(before.verdict, 'suspeito');
  assert.ok(before.techniques.some((t2) => t2.id === 'T1583.001'));
});

test('b.br é categoria verificada de banco', async () => {
  const { FarolAnalyzer } = await import('./setup.mjs');
  assert.equal(FarolAnalyzer.isOfficialHost('www.itau.b.br'), true);
  assert.equal(FarolAnalyzer.brandLookalike('itau-seguranca.b.br'), null);
});
