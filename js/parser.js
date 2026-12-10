/*
 * Farol — parser de e-mail (.eml / RFC 5322 + MIME)
 * Roda 100% no navegador. Não executa nada do e-mail: só lê texto e bytes.
 */
(function (global) {
  'use strict';

  var LIMITS = {
    maxDepth: 8,        // profundidade máxima de multipart aninhado
    maxParts: 300,      // total de partes MIME processadas
    maxHeaders: 1500,   // cabeçalhos por parte
    maxTextChars: 2000000 // texto decodificado guardado por tipo (2 MB)
  };

  // ---------- bytes <-> "string binária" (1 char = 1 byte) ----------
  function bytesToBinary(bytes) {
    var out = [];
    var CHUNK = 0x8000;
    for (var i = 0; i < bytes.length; i += CHUNK) {
      out.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    return out.join('');
  }

  function binaryToBytes(str) {
    var arr = new Uint8Array(str.length);
    for (var i = 0; i < str.length; i++) arr[i] = str.charCodeAt(i) & 0xff;
    return arr;
  }

  function decodeBytes(bytes, charset) {
    var cs = (charset || 'utf-8').trim().toLowerCase().replace(/^["']|["']$/g, '');
    if (cs === 'us-ascii' || cs === 'ascii') cs = 'utf-8';
    try {
      return new TextDecoder(cs, { fatal: false }).decode(bytes);
    } catch (e) {
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    }
  }

  // ---------- Content-Transfer-Encoding ----------
  function decodeBase64(str) {
    var clean = str.replace(/[^A-Za-z0-9+/=]/g, '');
    clean = clean.replace(/=+$/, '');
    while (clean.length % 4 !== 0) clean += '=';
    try {
      return atob(clean);
    } catch (e) {
      return '';
    }
  }

  function decodeQuotedPrintable(str) {
    return str
      .replace(/=\r?\n/g, '')
      .replace(/=([0-9A-Fa-f]{2})/g, function (_, hex) {
        return String.fromCharCode(parseInt(hex, 16));
      });
  }

  function decodeTransfer(body, encoding) {
    var enc = (encoding || '').trim().toLowerCase();
    if (enc === 'base64') return decodeBase64(body);
    if (enc === 'quoted-printable') return decodeQuotedPrintable(body);
    return body;
  }

  // ---------- RFC 2047 (=?charset?B|Q?texto?=) ----------
  var ENCODED_WORD = /=\?([^?\s]+)\?([BbQq])\?([^?]*)\?=/g;

  function decodeEncodedWords(value) {
    if (!value || value.indexOf('=?') === -1) return value;
    // espaços entre palavras codificadas adjacentes são ignorados
    var joined = value.replace(/(=\?[^?\s]+\?[BbQq]\?[^?]*\?=)\s+(?==\?[^?\s]+\?[BbQq]\?[^?]*\?=)/g, '$1');
    return joined.replace(ENCODED_WORD, function (_, charset, enc, text) {
      var cs = charset.split('*')[0];
      var bin;
      if (enc.toUpperCase() === 'B') {
        bin = decodeBase64(text);
      } else {
        bin = text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g, function (m, hex) {
          return String.fromCharCode(parseInt(hex, 16));
        });
      }
      return decodeBytes(binaryToBytes(bin), cs);
    });
  }

  // Cabeçalhos chegam como string binária; cabeçalhos UTF-8 "crus" (RFC 6532) precisam de decodificação
  function headerBinaryToText(bin) {
    if (!/[\x80-\xff]/.test(bin)) return bin;
    return decodeBytes(binaryToBytes(bin), 'utf-8');
  }

  // ---------- cabeçalhos ----------
  function splitHeaderBody(raw) {
    if (/^\r?\n/.test(raw)) {
      return { head: '', body: raw.replace(/^\r?\n/, '') };
    }
    var m = /\r?\n\r?\n/.exec(raw);
    if (!m) return { head: raw, body: '' };
    return { head: raw.slice(0, m.index), body: raw.slice(m.index + m[0].length) };
  }

  function parseHeaders(head) {
    var lines = head.split(/\r?\n/);
    var unfolded = [];
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (/^[ \t]/.test(line) && unfolded.length) {
        unfolded[unfolded.length - 1] += ' ' + line.replace(/^[ \t]+/, '');
      } else if (line.length) {
        unfolded.push(line);
      }
      if (unfolded.length > LIMITS.maxHeaders) break;
    }
    var headers = [];
    for (var j = 0; j < unfolded.length; j++) {
      var mm = /^([!-9;-~]+):[ \t]?(.*)$/.exec(unfolded[j]);
      if (!mm) continue;
      var rawValue = headerBinaryToText(mm[2]);
      headers.push({
        name: mm[1],
        key: mm[1].toLowerCase(),
        raw: rawValue,
        value: decodeEncodedWords(rawValue).trim()
      });
    }
    return headers;
  }

  function getHeader(headers, name) {
    var key = name.toLowerCase();
    for (var i = 0; i < headers.length; i++) if (headers[i].key === key) return headers[i].value;
    return '';
  }

  function getAllHeaders(headers, name) {
    var key = name.toLowerCase();
    var out = [];
    for (var i = 0; i < headers.length; i++) if (headers[i].key === key) out.push(headers[i].value);
    return out;
  }

  // ---------- parâmetros (Content-Type / Content-Disposition), com RFC 2231 ----------
  function parseParams(value) {
    var result = { value: '', params: {} };
    if (!value) return result;
    var parts = [];
    var cur = '';
    var inQuote = false;
    for (var i = 0; i < value.length; i++) {
      var ch = value[i];
      if (ch === '"' && value[i - 1] !== '\\') inQuote = !inQuote;
      if (ch === ';' && !inQuote) {
        parts.push(cur);
        cur = '';
      } else {
        cur += ch;
      }
    }
    parts.push(cur);
    result.value = parts.shift().trim().toLowerCase();

    var extended = {};
    parts.forEach(function (p) {
      var eq = p.indexOf('=');
      if (eq === -1) return;
      var k = p.slice(0, eq).trim().toLowerCase();
      var v = p.slice(eq + 1).trim();
      if (v.charAt(0) === '"' && v.charAt(v.length - 1) === '"') {
        v = v.slice(1, -1).replace(/\\(.)/g, '$1');
      }
      var m = /^([^*]+)\*(\d+)?(\*)?$/.exec(k);
      if (m) {
        var base = m[1];
        extended[base] = extended[base] || [];
        extended[base].push({ idx: m[2] ? parseInt(m[2], 10) : 0, encoded: !!m[3] || !m[2], v: v });
      } else {
        result.params[k] = decodeEncodedWords(v);
      }
    });

    Object.keys(extended).forEach(function (base) {
      var pieces = extended[base].sort(function (a, b) { return a.idx - b.idx; });
      var charset = 'utf-8';
      var bin = '';
      pieces.forEach(function (piece, n) {
        var v = piece.v;
        if (piece.encoded) {
          if (n === 0) {
            var mm = /^([^']*)'[^']*'(.*)$/.exec(v);
            if (mm) {
              charset = mm[1] || 'utf-8';
              v = mm[2];
            }
          }
          bin += v.replace(/%([0-9A-Fa-f]{2})/g, function (_, hex) {
            return String.fromCharCode(parseInt(hex, 16));
          });
        } else {
          bin += v;
        }
      });
      result.params[base] = decodeBytes(binaryToBytes(bin), charset);
    });
    return result;
  }

  function splitMultipart(body, boundary) {
    var delim = '--' + boundary;
    var close = delim + '--';
    var lines = body.split(/\r?\n/);
    var parts = [];
    var current = null;
    for (var i = 0; i < lines.length; i++) {
      var trimmed = lines[i].replace(/[ \t]+$/, '');
      if (trimmed === close) {
        if (current) parts.push(current.join('\r\n'));
        current = null;
        break;
      }
      if (trimmed === delim) {
        if (current) parts.push(current.join('\r\n'));
        current = [];
        continue;
      }
      if (current) current.push(lines[i]);
    }
    if (current && current.length) parts.push(current.join('\r\n'));
    return parts;
  }

  // ---------- parser principal ----------
  function parseEntity(raw, state, depth) {
    state.partCount++;
    if (state.partCount > LIMITS.maxParts) {
      state.warnings.push('Limite de ' + LIMITS.maxParts + ' partes MIME atingido; o restante foi ignorado.');
      return;
    }
    var split = splitHeaderBody(raw);
    var headers = parseHeaders(split.head);
    var ct = parseParams(getHeader(headers, 'content-type') || 'text/plain; charset=us-ascii');
    var cd = parseParams(getHeader(headers, 'content-disposition'));
    var cte = getHeader(headers, 'content-transfer-encoding');
    var type = ct.value || 'text/plain';

    if (type.indexOf('multipart/') === 0 && ct.params.boundary) {
      if (depth >= LIMITS.maxDepth) {
        state.warnings.push('Multipart aninhado demais (profundidade > ' + LIMITS.maxDepth + ').');
        return;
      }
      var sub = splitMultipart(split.body, ct.params.boundary);
      for (var i = 0; i < sub.length; i++) parseEntity(sub[i], state, depth + 1);
      return;
    }

    var filename = cd.params.filename || ct.params.name || '';
    var isAttachment = cd.value === 'attachment' || (!!filename && type.indexOf('text/') !== 0) ||
      (!!filename && cd.value !== 'inline');

    if (type === 'message/rfc822' || /\.eml$/i.test(filename)) {
      var inner = decodeTransfer(split.body, cte);
      state.attachedMessages.push({ name: filename || 'mensagem-anexada.eml', binary: inner });
      state.attachments.push({
        filename: filename || 'mensagem-anexada.eml',
        contentType: type,
        disposition: cd.value || 'attachment',
        bytes: binaryToBytes(inner),
        isMessage: true
      });
      return;
    }

    var decodedBin = decodeTransfer(split.body, cte);

    if (!isAttachment && (type === 'text/plain' || type === 'text/html')) {
      var text = decodeBytes(binaryToBytes(decodedBin), ct.params.charset);
      if (type === 'text/plain') {
        if (state.text.length < LIMITS.maxTextChars) state.text += (state.text ? '\n\n' : '') + text.slice(0, LIMITS.maxTextChars);
      } else if (state.html.length < LIMITS.maxTextChars) {
        state.html += (state.html ? '\n' : '') + text.slice(0, LIMITS.maxTextChars);
      }
      return;
    }

    if (isAttachment || type.indexOf('text/') !== 0) {
      state.attachments.push({
        filename: filename || '(sem nome)',
        contentType: type,
        disposition: cd.value || '',
        contentId: getHeader(headers, 'content-id'),
        bytes: binaryToBytes(decodedBin),
        isMessage: false
      });
    }
  }

  function parse(input) {
    var bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    var raw = bytesToBinary(bytes);
    var top = splitHeaderBody(raw);
    var headers = parseHeaders(top.head);
    var state = {
      text: '',
      html: '',
      attachments: [],
      attachedMessages: [],
      warnings: [],
      partCount: 0
    };
    parseEntity(raw, state, 0);

    if (!headers.length) {
      state.warnings.push('Nenhum cabeçalho encontrado. O arquivo pode não ser um .eml completo.');
    }

    return {
      size: bytes.length,
      bytes: bytes,
      headers: headers,
      headerText: headerBinaryToText(top.head),
      get: function (name) { return getHeader(headers, name); },
      getAll: function (name) { return getAllHeaders(headers, name); },
      text: state.text,
      html: state.html,
      attachments: state.attachments,
      attachedMessages: state.attachedMessages,
      warnings: state.warnings,
      partCount: state.partCount
    };
  }

  global.FarolParser = {
    parse: parse,
    decodeEncodedWords: decodeEncodedWords,
    binaryToBytes: binaryToBytes,
    bytesToBinary: bytesToBinary,
    LIMITS: LIMITS
  };
})(typeof window !== 'undefined' ? window : globalThis);
