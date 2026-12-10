import { test } from 'node:test';
import assert from 'node:assert/strict';
import { amostra, analisar, FarolParser, FarolAnalyzer } from './setup.mjs';

const ids = (r) => r.indicators.map((i) => i.id);

test('01: phishing clássico vira PHISHING com os indicadores esperados', () => {
  const { result } = analisar(amostra('01-phishing-microsoft.eml'));
  assert.equal(result.verdict, 'phishing');
  assert.ok(result.score >= 55);
  for (const id of ['from-lookalike', 'from-display-brand', 'spf', 'dmarc', 'link-mismatch', 'link-ip', 'att-double', 'att-html-pwd', 'reply-to', 'route-order']) {
    assert.ok(ids(result).includes(id), 'faltou ' + id);
  }
});

test('02: boleto de conta gratuita fica SUSPEITO', () => {
  const { result } = analisar(amostra('02-suspeito-boleto.eml'));
  assert.equal(result.verdict, 'suspeito');
  assert.ok(ids(result).includes('link-short'));
  assert.ok(ids(result).includes('from-free-role'));
});

test('03: e-mail interno legítimo fica SEGURO e sem pontos', () => {
  const { result } = analisar(amostra('03-seguro-reuniao.eml'));
  assert.equal(result.verdict, 'seguro');
  assert.equal(result.score, 0);
  assert.equal(result.techniques.length, 0);
});

test('04: relato encaminhado como anexo expõe o e-mail anexado', () => {
  const { msg, result } = analisar(amostra('04-relato-com-anexo.eml'));
  assert.equal(msg.attachedMessages.length, 1);
  assert.ok(ids(result).includes('attached-msg'));
  const inner = FarolAnalyzer.analyze(FarolParser.parse(FarolParser.binaryToBytes(msg.attachedMessages[0].binary)));
  assert.equal(inner.verdict, 'phishing');
});

test('05: quishing vira PHISHING quando os links do QR e do PDF entram na análise', () => {
  const bytes = amostra('05-quishing-rh.eml');
  const sem = analisar(bytes).result;
  const com = analisar(bytes, { links: [
    { href: 'https://beneficios-colaborador.web.app/vale/login?id=88412', source: 'qr', origin: 'imagem no corpo do e-mail' },
    { href: 'https://rh-portal-beneficios.xyz/atualizar?c=88412', source: 'qr', origin: 'Comunicado_RH.pdf, página 1' },
    { href: 'http://bit.ly/rh-beneficios-2027', source: 'pdf', origin: 'Comunicado_RH.pdf, página 1' }
  ] }).result;
  assert.ok(com.score > sem.score);
  assert.equal(com.verdict, 'phishing');
  assert.ok(ids(com).includes('qr-link'));
  assert.ok(ids(com).includes('link-freehost'));
});
