/*
 * Farol — a rota do e-mail
 * Lê os cabeçalhos Received (de baixo para cima = da origem até a sua caixa),
 * extrai servidores, IPs e horários, e calcula o tempo entre cada salto.
 * País por IP: base local DB-IP IP to Country Lite (CC BY 4.0), sem consulta externa.
 */
(function (global) {
  'use strict';

  var MAX_HOPS = 40;

  function isPrivateV4(ip) {
    var p = ip.split('.').map(Number);
    return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
  }

  function validV4(ip) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every(function (n) { return +n <= 255; });
  }

  function parseHop(value) {
    var v = value.replace(/\s+/g, ' ').slice(0, 1500);
    var semi = v.lastIndexOf(';');
    var datePart = semi !== -1 ? v.slice(semi + 1).trim() : '';
    var body = semi !== -1 ? v.slice(0, semi) : v;
    var from = /\bfrom\s+([^\s;()]+)/i.exec(body);
    var by = /\bby\s+([^\s;()]+)/i.exec(body);
    var proto = /\bwith\s+([A-Za-z0-9]+)/i.exec(body);
    var ip = '';
    var fromSection = by ? body.slice(0, by.index) : body;
    var m = /\[(?:IPv6:)?([0-9a-fA-F:.]+)\]/.exec(fromSection) || /\b(\d{1,3}(?:\.\d{1,3}){3})\b/.exec(fromSection);
    if (m) ip = m[1];
    var v4 = validV4(ip);
    var date = datePart ? new Date(datePart.replace(/\s*\([^)]*\)\s*$/, '')) : null;
    return {
      raw: value,
      from: from ? from[1].replace(/[\[\]]/g, '') : '',
      by: by ? by[1] : '',
      protocol: proto ? proto[1].toUpperCase() : '',
      ip: ip,
      ipVersion: v4 ? 4 : (ip.indexOf(':') !== -1 ? 6 : 0),
      isPrivate: v4 ? isPrivateV4(ip) : /^(fe80|fc|fd|::1)/i.test(ip),
      date: date && !isNaN(date) ? date : null,
      dateRaw: datePart,
      deltaMs: null,
      country: ''
    };
  }

  function fmtDuration(ms) {
    var neg = ms < 0;
    ms = Math.abs(ms);
    var s = Math.round(ms / 1000);
    var out;
    if (s < 60) out = s + ' s';
    else if (s < 3600) out = Math.round(s / 60) + ' min';
    else if (s < 86400) out = (s / 3600).toFixed(1).replace('.', ',') + ' h';
    else out = (s / 86400).toFixed(1).replace('.', ',') + ' dias';
    return (neg ? '−' : '') + out;
  }

  function parse(msg) {
    var received = msg.getAll('received').slice(0, MAX_HOPS);
    if (!received.length) return null;
    var hops = received.map(parseHop).reverse(); // origem primeiro
    var outOfOrder = '';
    for (var i = 1; i < hops.length; i++) {
      if (hops[i].date && hops[i - 1].date) {
        hops[i].deltaMs = hops[i].date - hops[i - 1].date;
        if (hops[i].deltaMs < -5 * 60 * 1000 && !outOfOrder) {
          outOfOrder = 'O salto ' + (i + 1) + ' (' + (hops[i].by || '?') + ') registra horário ' +
            fmtDuration(hops[i].deltaMs) + ' antes do anterior. Cabeçalhos podem ter sido forjados.';
        }
      }
    }
    var origin = null;
    for (var k = 0; k < hops.length; k++) {
      if (hops[k].ip && !hops[k].isPrivate) { origin = { ip: hops[k].ip, host: hops[k].from, index: k }; break; }
    }
    var total = null;
    var dated = hops.filter(function (h) { return h.date; });
    if (dated.length >= 2) total = dated[dated.length - 1].date - dated[0].date;
    return { hops: hops, origin: origin, outOfOrder: outOfOrder, totalMs: total };
  }

  // ---------- GeoIP local ----------
  var geoPromise = null;

  function loadGeo(url) {
    if (geoPromise) return geoPromise;
    if (typeof fetch === 'undefined' || (typeof location !== 'undefined' && location.protocol === 'file:')) {
      geoPromise = Promise.resolve(null);
      return geoPromise;
    }
    geoPromise = fetch(url, { credentials: 'omit' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.arrayBuffer(); })
      .then(function (buf) {
        var dv = new DataView(buf);
        if (String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3)) !== 'FGEO') throw new Error('formato');
        var nCodes = dv.getUint32(8, true);
        var off = 12;
        var codes = [];
        for (var i = 0; i < nCodes; i++) { codes.push(String.fromCharCode(dv.getUint8(off), dv.getUint8(off + 1))); off += 2; }
        var n = dv.getUint32(off, true); off += 4;
        var starts = new Uint32Array(n);
        for (var j = 0; j < n; j++) starts[j] = dv.getUint32(off + j * 4, true);
        off += n * 4;
        var idx = new Uint8Array(buf, off, n);
        return function lookup(ip) {
          if (!validV4(ip)) return '';
          var p = ip.split('.').map(Number);
          var x = ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
          var lo = 0, hi = n - 1, ans = -1;
          while (lo <= hi) {
            var mid = (lo + hi) >> 1;
            if (starts[mid] <= x) { ans = mid; lo = mid + 1; } else hi = mid - 1;
          }
          var c = ans >= 0 ? codes[idx[ans]] : '';
          return c && c !== '--' && c !== 'ZZ' ? c : '';
        };
      })
      .catch(function () { return null; });
    return geoPromise;
  }

  function locate(route, lookup) {
    if (!route || !lookup) return route;
    route.hops.forEach(function (h) { if (h.ip && !h.isPrivate) h.country = lookup(h.ip); });
    if (route.origin) route.origin.country = route.hops[route.origin.index].country;
    return route;
  }

  var regionNames = null;
  function countryName(code) {
    if (!code) return '';
    try {
      regionNames = regionNames || new Intl.DisplayNames(['pt-BR'], { type: 'region' });
      return regionNames.of(code) || code;
    } catch (e) {
      return code;
    }
  }

  global.FarolRoute = { parse: parse, loadGeo: loadGeo, locate: locate, countryName: countryName, fmtDuration: fmtDuration };
})(typeof window !== 'undefined' ? window : globalThis);
