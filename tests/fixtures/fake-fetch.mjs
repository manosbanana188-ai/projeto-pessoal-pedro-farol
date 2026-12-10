// fetch simulado para testar as consultas online sem internet
const recent = new Date(Date.now() - 5 * 86400000).toISOString();
const old = '2009-03-02T00:00:00Z';

export function fakeFetch(calls = []) {
  return async (url, init = {}) => {
    calls.push(String(url));
    const u = new URL(url);
    const reply = (status, body) => new Response(body === undefined ? '' : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (u.host === 'rdap.registro.br' || u.host === 'rdap.org') {
      const d = decodeURIComponent(u.pathname.split('/').pop());
      if (d === 'sumiu.com.br') return reply(404, { errorCode: 404 });
      const isNew = /centralmeinacional|declararmeumei/.test(d);
      return reply(200, {
        events: [{ eventAction: 'registration', eventDate: isNew ? recent : old }],
        status: ['active'],
        entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', isNew ? 'Fulano de Tal' : 'Empresa Exemplo SA']]], publicIds: [{ type: 'cnpj', identifier: '00.000.000/0001-00' }] }]
      });
    }
    if (u.host === 'cloudflare-dns.com') {
      const name = u.searchParams.get('name'), type = u.searchParams.get('type');
      if (/sumiu/.test(name)) return reply(200, { Status: 3 });
      if (type === 'A') return reply(200, { Status: 0, Answer: [{ data: '185.193.12.7' }] });
      if (type === 'MX') return reply(200, { Status: 0, Answer: [{ data: '10 mx.exemplo.com.' }] });
      if (name.startsWith('_dmarc.')) return reply(200, { Status: 0, Answer: /gov|exemplo/.test(name) ? [{ data: '"v=DMARC1; p=reject; rua=mailto:x@y"' }] : [] });
      if (name.startsWith('default._bimi.')) return reply(200, { Status: 0, Answer: [] });
      if (name.endsWith('origin.asn.cymru.com')) return reply(200, { Status: 0, Answer: [{ data: '"64500 | 185.193.12.0/24 | AM | ripencc | 2015-01-01"' }] });
      if (name.endsWith('.asn.cymru.com')) return reply(200, { Status: 0, Answer: [{ data: '"64500 | AM | ripencc | 2015-01-01 | HOSPEDAGEM-BARATA, AM"' }] });
      return reply(200, { Status: 0, Answer: [] });
    }
    if (u.host === 'crt.sh') {
      const q = u.searchParams.get('q');
      return reply(200, /centralmeinacional|declararmeumei/.test(q)
        ? [{ issuer_name: 'C=US, O=Let\'s Encrypt, CN=R11', not_before: recent.slice(0, 19), name_value: q }]
        : [{ issuer_name: 'C=US, O=DigiCert Inc, CN=x', not_before: '2012-01-01T00:00:00', name_value: q }]);
    }
    if (u.host === 'tranco-list.eu') {
      const d = decodeURIComponent(u.pathname.split('/').pop());
      return reply(200, { domain: d, ranks: d === 'exemplo.com.br' ? [{ date: '2026-12-01', rank: 4200 }] : [] });
    }
    if (u.host === 'www.virustotal.com') {
      return reply(200, { data: { attributes: { last_analysis_stats: { malicious: /centralmeinacional/.test(u.pathname) ? 7 : 0, suspicious: 0, harmless: 60 } } } });
    }
    if (u.host === 'urlhaus-api.abuse.ch') return reply(200, { query_status: 'no_results' });
    if (u.host === 'safebrowsing.googleapis.com') {
      const body = JSON.parse(init.body);
      const hit = body.threatInfo.threatEntries.find((e) => /centralmeinacional/.test(e.url));
      return reply(200, hit ? { matches: [{ threatType: 'SOCIAL_ENGINEERING', threat: { url: hit.url } }] } : {});
    }
    if (u.host === 'urlscan.io') {
      if (u.pathname === '/api/v1/scan/') return reply(200, { uuid: '11111111-2222-3333-4444-555555555555' });
      return reply(200, { page: { domain: 'centralmeinacional.com.br', ip: '185.193.12.7', country: 'AM', title: 'Portal do Empreendedor' }, verdicts: { overall: { malicious: true, score: 100, brands: ['Gov.br'] } } });
    }
    return reply(500, { erro: 'host inesperado: ' + u.host });
  };
}
