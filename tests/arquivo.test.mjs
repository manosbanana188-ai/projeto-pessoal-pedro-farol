import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FarolAnalyzer, FarolQR } from './setup.mjs';

test('sites populares: pega hífen, troca e digitação, sem acusar o original', () => {
  const L = FarolAnalyzer.brandLookalike;
  assert.equal(L('air-bnb.com').kind, 'hifen');
  assert.equal(L('wikipedla.org').kind, 'digitacao');
  for (const ok of ['airbnb.com', 'wikipedia.org', 'archives.gov', 'githubusercontent.com', 'amazon.com.br']) assert.equal(L(ok), null, ok);
});

test('marcas brasileiras novas', () => {
  const L = FarolAnalyzer.brandLookalike;
  assert.equal(L('magalu-ofertas.com').brand, 'Magalu');
  assert.equal(L('c6-bank.com').brand, 'C6 Bank');
  assert.equal(L('vivo.com.br'), null);
});

test('arquivo avulso: veredito vem do pior alerta dos links', () => {
  const alto = FarolAnalyzer.analyzeLinks([{ href: 'https://linked-in.com/login', source: 'qr' }]);
  assert.equal(alto.verdict, 'phishing');
  const medio = FarolAnalyzer.analyzeLinks([{ href: 'https://bit.ly/abc', source: 'qr' }]);
  assert.equal(medio.verdict, 'suspeito');
  const limpo = FarolAnalyzer.analyzeLinks([{ href: 'https://www.gov.br/receitafederal', source: 'qr' }]);
  assert.equal(limpo.verdict, 'seguro');
});

test('lê cobrança Pix (BR Code)', () => {
  const p = FarolQR.parsePix('00020126670014br.gov.bcb.pix0122golpista.pix@gmail.com0219Taxa de desbloqueio5204000053039865406149.905802BR5914Joao S Pereira6009SAO PAULO62070503***6304B305');
  assert.equal(p.recebedor, 'Joao S Pereira');
  assert.equal(p.chave, 'golpista.pix@gmail.com');
  assert.equal(p.valor, '149.90');
  assert.equal(p.dinamico, false);
  assert.equal(FarolQR.parsePix('https://exemplo.com'), null);
});
