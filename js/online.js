/*
 * Farol — consulta online (opcional)
 * Envia SÓ domínios, links e o IP de origem para a função /api/investigar do próprio site,
 * que consulta Registro.br/RDAP, crt.sh, DNS, Tranco e (se configurados) Safe Browsing,
 * VirusTotal e URLhaus. O conteúdo do e-mail nunca sai do navegador.
 */
(function (global) {
  'use strict';

  var statusPromise = null;

  function available() {
    if (statusPromise) return statusPromise;
    if (typeof location === 'undefined' || !/^https?:$/.test(location.protocol)) {
      statusPromise = Promise.resolve(null);
      return statusPromise;
    }
    var ctl = new AbortController();
    var t = setTimeout(function () { ctl.abort(); }, 4000);
    statusPromise = fetch('api/status', { credentials: 'omit', signal: ctl.signal })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { return j && j.ok ? j : null; })
      .catch(function () { return null; })
      .then(function (j) { clearTimeout(t); return j; });
    return statusPromise;
  }

  function uniq(list) {
    return list.filter(function (x, i) { return x && list.indexOf(x) === i; });
  }

  // O que vale a pena investigar neste resultado
  function targets(result) {
    var A = global.FarolAnalyzer;
    var flaggedFirst = (result.links || []).slice().sort(function (a, b) {
      var w = function (l) { return (l.flags || []).reduce(function (s, f) { return s + (f.w || 0); }, 0); };
      return w(b) - w(a);
    });
    var domains = [];
    var s = result.summary || {};
    if (s.from && s.from.domain) domains.push(A.registrable(s.from.domain));
    if (s.replyTo && s.replyTo.domain) domains.push(A.registrable(s.replyTo.domain));
    flaggedFirst.forEach(function (l) {
      if (l.reg) domains.push(l.reg);
      if (l.finalUrl) {
        try { domains.push(A.registrable(new URL(l.finalUrl).hostname.toLowerCase())); } catch (e) { /* ignora */ }
      }
    });
    domains = uniq(domains).filter(function (d) {
      return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(d) && !A.isOfficialHost(d) && !A.isFreemail(d);
    }).slice(0, 6);

    var urls = [];
    flaggedFirst.forEach(function (l) {
      if (l.host && !A.isOfficialHost(l.host)) urls.push(l.href);
      if (l.finalUrl) urls.push(l.finalUrl);
    });
    urls = uniq(urls).slice(0, 10);

    var ips = [];
    if (result.route && result.route.origin && result.route.origin.ip) ips.push(result.route.origin.ip);
    flaggedFirst.forEach(function (l) { if (l.host && /^\d{1,3}(\.\d{1,3}){3}$/.test(l.host)) ips.push(l.host); });
    ips = uniq(ips).slice(0, 3);
    return { dominios: domains, urls: urls, ips: ips, remetente: s.from && s.from.domain ? s.from.domain : '' };
  }

  function investigate(t, signal) {
    return fetch('api/investigar', {
      method: 'POST',
      credentials: 'omit',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(t),
      signal: signal
    }).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok) throw new Error(j && j.erro ? j.erro : 'HTTP ' + r.status);
        return j;
      });
    });
  }

  function urlscanStart(url) {
    return fetch('api/urlscan', {
      method: 'POST', credentials: 'omit', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: url })
    }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.erro || 'HTTP ' + r.status); return j; }); });
  }

  function urlscanPoll(uuid) {
    return fetch('api/urlscan?uuid=' + encodeURIComponent(uuid), { credentials: 'omit' })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.erro || 'HTTP ' + r.status); return j; }); });
  }

  global.FarolOnline = { available: available, targets: targets, investigate: investigate, urlscanStart: urlscanStart, urlscanPoll: urlscanPoll };
})(typeof window !== 'undefined' ? window : globalThis);
