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

test('links: golpe do MEI com redirecionador e destino em base64', () => {
  const l = { href: 'https://click.declararmeumei.com.br/click/aHR0cHM6Ly9jZW50cmFsbWVpbmFjaW9uYWwuY29tLmJyL2RlY2xhcmFyLW1laXw5ZTdkMDIzZC0yZWY2LTQ2YTItYWNlOC1jZmU4MDA3NmFjM2I=:1xax2e:-YKUcS19dLUXcc-92Or2aBGWGdAMpsJUlAcR7EEXwN8/', text: 'Iniciar declaração anual' };
  const ids = FarolAnalyzer.analyzeLink(l).map((f) => f.id);
  assert.equal(l.finalUrl, 'https://centralmeinacional.com.br/declarar-mei');
  for (const id of ['link-gov', 'link-redirect', 'link-b64', 'link-tracking', 'link-gov:destino']) assert.ok(ids.includes(id), id);
  const pote = { href: 'https://click.declararmeumei.com.br/click/aG9uZXlwb3R8OWU3ZDAyM2QtMmVmNi00NmEyLWFjZTgtY2ZlODAwNzZhYzNi:1xax2e:u6WEwKzzivofzfIj4IeUgrHD9qKSHKbHPIK_QpdVI8w/', text: 'Do not click' };
  assert.ok(FarolAnalyzer.analyzeLink(pote).some((f) => f.id === 'link-honeypot'));
});

test('links: cara de governo sem alarme falso', () => {
  const G = FarolAnalyzer.govLookalike;
  for (const ruim of ['declaracao-mei.com', 'consultacpf.online', 'detran-sp-multas.com', 'portal-ipva.com']) assert.ok(G(ruim), ruim);
  for (const ok of ['www.gov.br', 'servicos.receita.fazenda.gov.br', 'receitasnestle.com.br', 'portalmeioambiente.com.br', 'centralpisos.com.br']) assert.equal(G(ok), null, ok);
});

test('links: estrutura fora do padrão', () => {
  const ids = (h, t) => FarolAnalyzer.analyzeLink({ href: h, text: t || '' }).map((f) => f.id);
  assert.ok(ids('http://a.b.c.secure-login-update.com:8080/login.php?email=x@y.com').includes('link-port'));
  assert.ok(ids('http://a.b.c.secure-login-update.com:8080/login.php?email=x@y.com').includes('link-subdomains'));
  assert.ok(ids('http://a.b.c.secure-login-update.com:8080/login.php?email=x@y.com').includes('link-bait-domain'));
  assert.ok(ids('http://a.b.c.secure-login-update.com:8080/login.php?email=x@y.com').includes('link-email-param'));
  assert.ok(ids('https://site.com/r?url=https%3A%2F%2Fevil.top%2Flogin').includes('link-redirect'));
  assert.deepEqual(ids('https://www.gov.br/receitafederal/pt-br'), []);
});

test('raio-x dos links: HTTPS, HTTP, domínios do remetente e externos', async () => {
  const { analisar, amostra } = await import('./setup.mjs');
  const st = analisar(amostra('01-phishing-microsoft.eml')).result.linkStats;
  assert.equal(st.total, 2);
  assert.equal(st.https, 1);
  assert.equal(st.http, 1);
  assert.equal(st.external, 2);
  const interno = analisar(amostra('03-seguro-reuniao.eml')).result.linkStats;
  assert.equal(interno.external, 0);
  assert.equal(interno.domains[0].same, true);
});
