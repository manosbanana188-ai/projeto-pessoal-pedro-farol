/*
 * Farol — núcleo das consultas online (roda no servidor: Vercel Functions ou Cloudflare Pages Functions).
 *
 * Princípios:
 *  - O servidor NUNCA acessa o site suspeito. Ele só pergunta sobre o domínio/URL a serviços conhecidos
 *    (lista fixa de hosts abaixo). Não há como usar esta função para buscar uma URL qualquer (sem SSRF).
 *  - Recebe só domínios, IPs e URLs — nunca o conteúdo do e-mail.
 *  - Chaves de API ficam em variáveis de ambiente do servidor; nada vai para o navegador.
 *  - Toda resposta de terceiro é tratada como dado não confiável e reduzida a campos simples.
 */

export const SOURCES = {
  rdap: 'https://rdap.org/domain/',
  rdapBr: 'https://rdap.registro.br/domain/',
  crtsh: 'https://crt.sh/',
  doh: 'https://cloudflare-dns.com/dns-query',
  tranco: 'https://tranco-list.eu/api/ranks/domain/',
  gsb: 'https://safebrowsing.googleapis.com/v4/threatMatches:find',
  vt: 'https://www.virustotal.com/api/v3/',
  urlhaus: 'https://urlhaus-api.abuse.ch/v1/host/',
  urlscan: 'https://urlscan.io/api/v1/'
};

const TIMEOUT_MS = 9000;
const MAX_DOMAINS = 6;
const MAX_URLS = 10;
const MAX_IPS = 3;

const DOMAIN_RE = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function cleanDomain(d) {
  d = String(d || '').trim().toLowerCase().replace(/\.$/, '');
  return DOMAIN_RE.test(d) ? d : '';
}

export function cleanIp(ip) {
  ip = String(ip || '').trim();
  if (!IPV4_RE.test(ip)) return '';
  const p = ip.split('.').map(Number);
  const priv = p[0] === 10 || p[0] === 127 || p[0] === 0 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] >= 224;
  return priv ? '' : ip;
}

export function cleanUrl(u) {
  try {
    const url = new URL(String(u || '').trim());
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    if (url.href.length > 2048) return '';
    if (!cleanDomain(url.hostname) && !cleanIp(url.hostname)) return '';
    return url.href;
  } catch (e) {
    return '';
  }
}

function registrable(host) {
  const multi = ['com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'b.br', 'jus.br', 'leg.br', 'mp.br', 'art.br', 'ind.br',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'co.jp', 'com.ar', 'com.mx', 'co.in', 'com.pt', 'co.za'];
  const l = host.split('.');
  if (l.length <= 2) return host;
  return multi.includes(l.slice(-2).join('.')) ? l.slice(-3).join('.') : l.slice(-2).join('.');
}

async function getJson(fetchFn, url, init = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), init.timeout || TIMEOUT_MS);
  try {
    const r = await fetchFn(url, { ...init, signal: ctl.signal, redirect: 'follow' });
    const text = await r.text();
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch (e) { body = null; }
    return { status: r.status, ok: r.ok, body };
  } finally {
    clearTimeout(t);
  }
}

const str = (v, n = 200) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').slice(0, n);
const days = (date) => Math.floor((Date.now() - new Date(date).getTime()) / 86400000);

function finding(id, level, weight, title, evidence, source, link) {
  return { id, level, weight, title: str(title, 160), evidence: str(evidence, 240), source, link: link || '' };
}

function ageText(d) {
  if (d < 1) return 'hoje';
  if (d < 60) return d + ' dia' + (d > 1 ? 's' : '');
  if (d < 730) return Math.round(d / 30) + ' meses';
  return (d / 365).toFixed(1).replace('.', ',') + ' anos';
}

// ---------------------------------------------------------------- fontes sem chave

async function rdap(fetchFn, domain) {
  const reg = registrable(domain);
  const base = reg.endsWith('.br') ? SOURCES.rdapBr : SOURCES.rdap;
  const r = await getJson(fetchFn, base + encodeURIComponent(reg), { headers: { accept: 'application/rdap+json' } });
  if (r.status === 404) return { found: false, reg };
  if (!r.ok || !r.body) throw new Error('RDAP ' + r.status);
  const ev = (r.body.events || []).reduce((o, e) => { o[e.eventAction] = e.eventDate; return o; }, {});
  let owner = '', ownerId = '', ownerIdType = '';
  for (const ent of r.body.entities || []) {
    if (!(ent.roles || []).includes('registrant')) continue;
    const fn = (ent.vcardArray && ent.vcardArray[1] || []).find((x) => x[0] === 'fn');
    owner = fn ? str(fn[3], 120) : '';
    const pid = (ent.publicIds || [])[0];
    if (pid) { ownerId = str(pid.identifier, 40); ownerIdType = str(pid.type, 10).toUpperCase(); }
  }
  return {
    found: true, reg,
    created: ev.registration || '', updated: ev['last changed'] || ev['last update of RDAP database'] || '',
    expires: ev.expiration || '', owner, ownerId, ownerIdType,
    status: (r.body.status || []).slice(0, 4).map((s) => str(s, 40))
  };
}

async function doh(fetchFn, name, type) {
  const r = await getJson(fetchFn, `${SOURCES.doh}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' }, timeout: 5000 });
  if (!r.ok || !r.body) throw new Error('DNS ' + r.status);
  return { rcode: r.body.Status, answers: (r.body.Answer || []).map((a) => str(a.data, 500).replace(/^"|"$/g, '').replace(/" "/g, '')) };
}

async function dns(fetchFn, domain) {
  const reg = registrable(domain);
  const [a, mx, dmarc, bimi] = await Promise.all([
    doh(fetchFn, domain, 'A'), doh(fetchFn, reg, 'MX'), doh(fetchFn, '_dmarc.' + reg, 'TXT'), doh(fetchFn, 'default._bimi.' + reg, 'TXT')
  ]);
  const dmarcRec = dmarc.answers.find((x) => /^v=DMARC1/i.test(x)) || '';
  const policy = (/;\s*p=(\w+)/i.exec(dmarcRec) || [])[1] || '';
  return {
    exists: a.rcode !== 3,
    ips: a.answers.filter((x) => IPV4_RE.test(x)).slice(0, 4),
    mx: mx.answers.slice(0, 3),
    dmarc: policy.toLowerCase(),
    bimi: bimi.answers.some((x) => /^v=BIMI1/i.test(x))
  };
}

async function asn(fetchFn, ip) {
  const rev = ip.split('.').reverse().join('.');
  const o = await doh(fetchFn, rev + '.origin.asn.cymru.com', 'TXT');
  const first = (o.answers[0] || '').split('|').map((s) => s.trim());
  if (!first[0]) return null;
  const asnum = first[0].split(' ')[0];
  const n = await doh(fetchFn, 'AS' + asnum + '.asn.cymru.com', 'TXT');
  const parts = (n.answers[0] || '').split('|').map((s) => s.trim());
  return { ip, asn: 'AS' + asnum, country: str(first[2], 4), name: str(parts[4] || '', 80) };
}

async function crtsh(fetchFn, domain) {
  const reg = registrable(domain);
  const r = await getJson(fetchFn, `${SOURCES.crtsh}?q=${encodeURIComponent(reg)}&output=json`, { timeout: 12000 });
  if (!r.ok || !Array.isArray(r.body)) throw new Error('crt.sh ' + r.status);
  const certs = r.body.slice(0, 5000);
  if (!certs.length) return { count: 0 };
  const first = certs.reduce((m, c) => (c.not_before && (!m || c.not_before < m) ? c.not_before : m), '');
  const last = certs.reduce((m, c) => (c.not_before && c.not_before > (m.not_before || '') ? c : m), {});
  const issuer = (/O=([^,]+)/.exec(last.issuer_name || '') || [])[1] || str(last.issuer_name, 80);
  return { count: certs.length, first, lastIssued: last.not_before || '', issuer: str(issuer, 80) };
}

async function tranco(fetchFn, domain) {
  const reg = registrable(domain);
  const r = await getJson(fetchFn, SOURCES.tranco + encodeURIComponent(reg), { timeout: 6000 });
  if (!r.ok || !r.body) throw new Error('Tranco ' + r.status);
  const ranks = (r.body.ranks || []).map((x) => x.rank).filter(Boolean);
  return { rank: ranks.length ? Math.min(...ranks) : 0 };
}

// ---------------------------------------------------------------- fontes com chave (opcionais)

async function virustotalDomain(fetchFn, domain, key) {
  const r = await getJson(fetchFn, SOURCES.vt + 'domains/' + encodeURIComponent(registrable(domain)), { headers: { 'x-apikey': key } });
  if (r.status === 404) return { known: false };
  if (!r.ok || !r.body) throw new Error('VirusTotal ' + r.status);
  const a = r.body.data && r.body.data.attributes || {};
  const s = a.last_analysis_stats || {};
  return { known: true, malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, created: a.creation_date ? new Date(a.creation_date * 1000).toISOString() : '' };
}

async function urlhaus(fetchFn, domain, key) {
  const body = 'host=' + encodeURIComponent(domain);
  const r = await getJson(fetchFn, SOURCES.urlhaus, { method: 'POST', body, headers: { 'Auth-Key': key, 'content-type': 'application/x-www-form-urlencoded' } });
  if (!r.ok || !r.body) throw new Error('URLhaus ' + r.status);
  return { listed: r.body.query_status === 'ok', count: r.body.url_count ? Number(r.body.url_count) : (r.body.urls || []).length };
}

async function safeBrowsing(fetchFn, urls, key) {
  const r = await getJson(fetchFn, SOURCES.gsb + '?key=' + encodeURIComponent(key), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client: { clientId: 'farol', clientVersion: '1.6' },
      threatInfo: {
        threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
        platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'],
        threatEntries: urls.map((url) => ({ url }))
      }
    })
  });
  if (!r.ok) throw new Error('Safe Browsing ' + r.status);
  return ((r.body && r.body.matches) || []).map((m) => ({ url: str(m.threat && m.threat.url, 300), type: str(m.threatType, 40) }));
}

// ---------------------------------------------------------------- orquestração

async function attempt(fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (e) {
    return { ok: false, error: str(e && e.message || 'falhou', 80) };
  }
}

export function availableSources(env) {
  return {
    registro: true, certificados: true, dns: true, hospedagem: true, popularidade: true,
    safebrowsing: !!env.GSB_API_KEY, virustotal: !!env.VT_API_KEY, urlhaus: !!env.URLHAUS_AUTH_KEY, urlscan: !!env.URLSCAN_API_KEY
  };
}

export async function investigate(input, env, fetchFn = fetch) {
  const domains = [...new Set((input.dominios || []).map(cleanDomain).filter(Boolean))].slice(0, MAX_DOMAINS);
  const urls = [...new Set((input.urls || []).map(cleanUrl).filter(Boolean))].slice(0, MAX_URLS);
  const ips = [...new Set((input.ips || []).map(cleanIp).filter(Boolean))].slice(0, MAX_IPS);
  const sender = cleanDomain(input.remetente);

  const perDomain = await Promise.all(domains.map(async (d) => {
    const [reg, dn, ct, tr, vt, uh] = await Promise.all([
      attempt(() => rdap(fetchFn, d)),
      attempt(() => dns(fetchFn, d)),
      attempt(() => crtsh(fetchFn, d)),
      attempt(() => tranco(fetchFn, d)),
      env.VT_API_KEY ? attempt(() => virustotalDomain(fetchFn, d, env.VT_API_KEY)) : Promise.resolve(null),
      env.URLHAUS_AUTH_KEY ? attempt(() => urlhaus(fetchFn, d, env.URLHAUS_AUTH_KEY)) : Promise.resolve(null)
    ]);
    const firstIp = dn.ok && dn.data.ips[0] ? dn.data.ips[0] : '';
    const host = firstIp ? await attempt(() => asn(fetchFn, firstIp)) : null;
    return { dominio: d, registrable: registrable(d), registro: reg, dns: dn, certificados: ct, popularidade: tr, virustotal: vt, urlhaus: uh, hospedagem: host };
  }));

  const ipInfo = await Promise.all(ips.map((ip) => attempt(() => asn(fetchFn, ip))));
  const gsb = env.GSB_API_KEY && urls.length ? await attempt(() => safeBrowsing(fetchFn, urls, env.GSB_API_KEY)) : null;

  return {
    consultado_em: new Date().toISOString(),
    fontes: availableSources(env),
    dominios: perDomain,
    ips: ipInfo,
    safebrowsing: gsb,
    achados: findings(perDomain, gsb, sender)
  };
}

// Transforma as respostas em indicadores com nível e pontos
export function findings(perDomain, gsb, sender) {
  const out = [];
  for (const d of perDomain) {
    const name = d.registrable;
    const isSender = sender && registrable(sender) === name;
    const where = isSender ? ' (remetente)' : '';
    const reg = d.registro;
    let age = null;
    if (reg && reg.ok && reg.data.found && reg.data.created) age = days(reg.data.created);
    else if (d.virustotal && d.virustotal.ok && d.virustotal.data.created) age = days(d.virustotal.data.created);

    if (reg && reg.ok && !reg.data.found) {
      out.push(finding('net-rdap-missing', 'medio', 8, 'Domínio não encontrado no registro' + where, name + ' · pode ter sido derrubado ou nunca registrado', 'RDAP'));
    } else if (age !== null) {
      if (age < 30) out.push(finding('net-new-domain', 'alto', 25, 'Domínio criado há ' + ageText(age) + where, name + ' · registrado em ' + (reg && reg.ok && reg.data.created || '').slice(0, 10), 'RDAP'));
      else if (age < 180) out.push(finding('net-young-domain', 'medio', 10, 'Domínio recente: ' + ageText(age) + where, name, 'RDAP'));
      else out.push(finding('net-old-domain', 'ok', 0, 'Domínio existe há ' + ageText(age) + where, name, 'RDAP'));
    }
    if (reg && reg.ok && reg.data.owner) {
      out.push(finding('net-owner', 'info', 0, 'Titular do domínio' + where, reg.data.owner + (reg.data.ownerId ? ' · ' + reg.data.ownerIdType + ' ' + reg.data.ownerId : '') + ' · ' + name, 'Registro.br'));
    }
    const dn = d.dns;
    if (dn && dn.ok) {
      if (!dn.data.exists) out.push(finding('net-nxdomain', 'medio', 8, 'Domínio não responde no DNS' + where, name + ' · fora do ar ou derrubado', 'DNS'));
      if (isSender && !dn.data.dmarc) out.push(finding('net-no-dmarc', 'baixo', 3, 'Domínio do remetente não publica DMARC', name + ' · qualquer um pode se passar por ele', 'DNS'));
      if (isSender && (dn.data.dmarc === 'reject' || dn.data.dmarc === 'quarantine')) out.push(finding('net-dmarc-strict', 'ok', 0, 'Domínio do remetente tem DMARC rígido (p=' + dn.data.dmarc + ')', name, 'DNS'));
      if (dn.data.bimi) out.push(finding('net-bimi', 'ok', 0, 'Marca com logotipo verificado (BIMI)' + where, name, 'DNS'));
    }
    const ct = d.certificados;
    if (ct && ct.ok && ct.data.count && ct.data.first) {
      const cAge = days(ct.data.first);
      if (cAge < 14) out.push(finding('net-new-cert', 'medio', 8, 'Primeiro certificado HTTPS emitido há ' + ageText(cAge) + where, name + ' · emissor ' + ct.data.issuer, 'crt.sh'));
    }
    const tr = d.popularidade;
    if (tr && tr.ok && tr.data.rank && tr.data.rank <= 100000) out.push(finding('net-popular', 'ok', 0, 'Site popular (Tranco #' + tr.data.rank + ')' + where, name, 'Tranco'));
    const vt = d.virustotal;
    if (vt && vt.ok && vt.data.known) {
      const bad = vt.data.malicious;
      if (bad >= 2) out.push(finding('net-vt', 'alto', 35, 'VirusTotal: ' + bad + ' antivírus marcam como malicioso' + where, name, 'VirusTotal', 'https://www.virustotal.com/gui/domain/' + name));
      else if (bad === 1 || vt.data.suspicious >= 2) out.push(finding('net-vt', 'medio', 10, 'VirusTotal: marcado por ' + (bad || vt.data.suspicious) + ' antivírus' + where, name, 'VirusTotal', 'https://www.virustotal.com/gui/domain/' + name));
    }
    const uh = d.urlhaus;
    if (uh && uh.ok && uh.data.listed) out.push(finding('net-urlhaus', 'alto', 35, 'Listado no URLhaus (distribuição de malware)' + where, name + ' · ' + uh.data.count + ' URL(s)', 'URLhaus', 'https://urlhaus.abuse.ch/host/' + name + '/'));
  }
  if (gsb && gsb.ok) {
    for (const m of gsb.data) out.push(finding('net-gsb', 'alto', 40, 'Google Safe Browsing: ' + (m.type === 'SOCIAL_ENGINEERING' ? 'página de phishing' : 'malware/indesejado'), m.url.replace(/^http/i, 'hxxp').replace(/\./g, '[.]'), 'Google Safe Browsing'));
  }
  return out;
}

// ---------------------------------------------------------------- urlscan (sob demanda)

export async function urlscanSubmit(url, env, fetchFn = fetch) {
  const u = cleanUrl(url);
  if (!u) throw new Error('URL inválida');
  if (!env.URLSCAN_API_KEY) throw new Error('urlscan não configurado');
  const r = await getJson(fetchFn, SOURCES.urlscan + 'scan/', {
    method: 'POST', headers: { 'API-Key': env.URLSCAN_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ url: u, visibility: 'unlisted' })
  });
  if (!r.ok || !r.body || !r.body.uuid) throw new Error('urlscan ' + r.status + (r.body && r.body.message ? ': ' + str(r.body.message, 80) : ''));
  return { uuid: str(r.body.uuid, 60) };
}

export async function urlscanResult(uuid, env, fetchFn = fetch) {
  if (!/^[0-9a-f-]{36}$/i.test(uuid || '')) throw new Error('uuid inválido');
  const r = await getJson(fetchFn, SOURCES.urlscan + 'result/' + uuid + '/', { headers: env.URLSCAN_API_KEY ? { 'API-Key': env.URLSCAN_API_KEY } : {} });
  if (r.status === 404) return { pronto: false };
  if (!r.ok || !r.body) throw new Error('urlscan ' + r.status);
  const b = r.body, v = (b.verdicts && b.verdicts.overall) || {};
  return {
    pronto: true,
    dominio_final: str(b.page && b.page.domain, 120),
    ip: str(b.page && b.page.ip, 50),
    pais: str(b.page && b.page.country, 4),
    titulo: str(b.page && b.page.title, 160),
    malicioso: !!v.malicious,
    pontuacao: Number(v.score) || 0,
    marcas: (v.brands || []).slice(0, 5).map((x) => str(typeof x === 'string' ? x : x.name, 40)),
    relatorio: 'https://urlscan.io/result/' + uuid + '/'
  };
}

// ---------------------------------------------------------------- proteção básica do endpoint

const hits = new Map();
export function rateLimited(ip, limit = 40, windowMs = 10 * 60 * 1000) {
  const now = Date.now();
  const list = (hits.get(ip) || []).filter((t) => now - t < windowMs);
  list.push(now);
  hits.set(ip, list);
  if (hits.size > 5000) hits.clear();
  return list.length > limit;
}

export function sameOrigin(request, env) {
  const origin = request.headers.get('origin');
  if (!origin) return request.method === 'GET';
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host');
  const allowed = String(env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const o = new URL(origin);
    return o.host === host || allowed.includes(o.origin);
  } catch (e) {
    return false;
  }
}

export function json(data, status = 200, cache = 'no-store') {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': cache,
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer'
    }
  });
}

// Roteador comum às duas plataformas
export async function handle(request, env, route, fetchFn = fetch) {
  if (!sameOrigin(request, env)) return json({ erro: 'origem não permitida' }, 403);
  const ip = request.headers.get('x-forwarded-for')?.split(',')[0].trim() || request.headers.get('cf-connecting-ip') || 'anon';
  if (route !== 'status' && rateLimited(ip)) return json({ erro: 'muitas consultas; tente em alguns minutos' }, 429);
  try {
    if (route === 'status') return json({ ok: true, fontes: availableSources(env) }, 200, 'public, max-age=300');
    if (route === 'investigar' && request.method === 'POST') {
      const len = Number(request.headers.get('content-length') || 0);
      if (len > 20000) return json({ erro: 'pedido grande demais' }, 413);
      const body = await request.json().catch(() => ({}));
      return json(await investigate(body || {}, env, fetchFn));
    }
    if (route === 'urlscan' && request.method === 'POST') {
      const body = await request.json().catch(() => ({}));
      return json(await urlscanSubmit(body.url, env, fetchFn));
    }
    if (route === 'urlscan' && request.method === 'GET') {
      const uuid = new URL(request.url).searchParams.get('uuid');
      return json(await urlscanResult(uuid, env, fetchFn));
    }
    return json({ erro: 'rota não encontrada' }, 404);
  } catch (e) {
    return json({ erro: str(e && e.message || 'falha', 120) }, 502);
  }
}
