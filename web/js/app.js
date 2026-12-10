/*
 * Farol — interface
 * Regra de segurança: nada do e-mail entra no DOM como HTML. Tudo é criado com
 * createElement + textContent. Nenhuma chamada de rede. Nada é salvo em disco/localStorage.
 */
(function () {
  'use strict';

  var MAX_BYTES = 15 * 1024 * 1024;
  var MAX_HISTORY = 6;
  var history = []; // só em memória

  var VERDICTS = {
    phishing: { label: 'PHISHING', title: 'Phishing provável', cls: 'phishing' },
    suspeito: { label: 'SUSPEITO', title: 'Suspeito: revise antes de agir', cls: 'suspeito' },
    seguro: { label: 'SEGURO', title: 'Sem sinais fortes de phishing', cls: 'seguro' }
  };
  function verdictOf(r) {
    if (r.verdict === 'neutro') return { label: r.neutralLabel || 'SEM LINK', title: r.neutralTitle || 'QR code sem link', cls: 'neutro' };
    return VERDICTS[r.verdict];
  }
  var LEVEL_LABEL = { alto: 'ALTO', medio: 'MÉDIO', baixo: 'BAIXO', info: 'INFO', ok: 'OK' };

  var $report = document.getElementById('report');
  var $file = document.getElementById('file');
  var $drop = document.getElementById('drop');
  var $source = document.getElementById('source');
  var $recent = document.getElementById('recent');
  var $recentEmpty = document.getElementById('recent-empty');

  // ---------- helpers de DOM (sem innerHTML) ----------
  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else if (k.indexOf('on') === 0 && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else node.setAttribute(k, v === true ? '' : String(v));
      });
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    if (children === null || children === undefined) return node;
    if (!Array.isArray(children)) children = [children];
    children.forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    });
    return node;
  }

  var SVG_NS = 'http://www.w3.org/2000/svg';
  function svg(viewBox, paths, cls) {
    var s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('viewBox', viewBox);
    s.setAttribute('aria-hidden', 'true');
    if (cls) s.setAttribute('class', cls);
    paths.forEach(function (p) {
      var e = document.createElementNS(SVG_NS, p[0]);
      Object.keys(p[1]).forEach(function (k) { e.setAttribute(k, p[1][k]); });
      s.appendChild(e);
    });
    return s;
  }

  function verdictIcon(v) {
    if (v === 'neutro') return svg('0 0 20 20', [['rect', { x: 2, y: 2, width: 16, height: 16 }], ['path', { d: 'M10 9v5' }], ['path', { d: 'M10 6v.5' }]], 'vicon');
    if (v === 'seguro') return svg('0 0 20 20', [['rect', { x: 2, y: 2, width: 16, height: 16 }], ['path', { d: 'M6 10.2l2.8 2.8L14.2 7.4' }]], 'vicon');
    if (v === 'suspeito') return svg('0 0 20 20', [['path', { d: 'M10 2.5L18 17H2z' }], ['path', { d: 'M10 8v4' }], ['path', { d: 'M10 14.5v.5' }]], 'vicon');
    return svg('0 0 20 20', [['path', { d: 'M6.5 2.5h7l4 4v7l-4 4h-7l-4-4v-7z' }], ['path', { d: 'M7.5 7.5l5 5M12.5 7.5l-5 5' }]], 'vicon');
  }

  var NUM = new Intl.NumberFormat('pt-BR');
  var NUM1 = new Intl.NumberFormat('pt-BR', { maximumFractionDigits: 1 });
  var DATE = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'medium', timeStyle: 'short' });

  function fmtDate(raw) {
    if (!raw) return '—';
    var d = new Date(raw);
    return isNaN(d) ? raw : DATE.format(d);
  }

  function fmtBytes(n) {
    if (n < 1024) return NUM.format(n) + '\u00a0B';
    if (n < 1024 * 1024) return NUM1.format(n / 1024) + '\u00a0KB';
    return NUM1.format(n / 1024 / 1024) + '\u00a0MB';
  }

  function sha256(bytes) {
    if (!(window.crypto && crypto.subtle)) return Promise.resolve('');
    return crypto.subtle.digest('SHA-256', bytes).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
    }).catch(function () { return ''; });
  }

  function showError(msg) {
    $report.textContent = '';
    append($report, el('div', { class: 'alert', role: 'alert' }, [
      el('strong', { text: 'Não foi possível analisar. ' }),
      msg
    ]));
    $report.focus();
  }

  // ---------- entrada ----------
  function fileKind(file) {
    var n = (file.name || '').toLowerCase();
    if (/^image\//.test(file.type) || /\.(png|jpe?g|gif|webp|bmp)$/.test(n)) return 'imagem';
    if (file.type === 'application/pdf' || /\.pdf$/.test(n)) return 'pdf';
    return 'eml';
  }

  // Imagem com QR code ou PDF solto (sem e-mail em volta)
  function runFile(bytes, name, mime) {
    if (busy) return;
    if (!window.FarolQR) { showError('A leitura de QR code não está disponível nesta versão.'); return; }
    busy = true;
    lastRun = { bytes: bytes, name: name, parent: '', mime: mime };
    setBusy(true);
    showLoading(name);
    FarolQR.scan([{ filename: name, contentType: mime, bytes: bytes }], null).then(function (qr) {
      if (!qr.codes.length && !qr.links.length) {
        var msg = /pdf/.test(mime)
          ? 'Nenhum QR code nem link encontrado neste PDF.' + (qr.notes.length ? ' ' + qr.notes.join(' ') : '')
          : 'Nenhum QR code encontrado na imagem. Tente uma foto mais nítida, de frente e com o QR inteiro aparecendo, ou um print da tela.';
        showError(msg);
        return null;
      }
      var pix = qr.codes.map(function (c) { return FarolQR.parsePix(c.data); }).filter(Boolean);
      pix.forEach(function (p) {
        if (p.url) qr.links.push({ href: 'https://' + p.url.replace(/^https?:\/\//, ''), text: '', source: 'qr', origin: 'Pix (cobrança dinâmica)' });
      });
      var result = FarolAnalyzer.analyzeLinks(qr.links, { orgDomains: orgDomains });
      if (!result.links.length) {
        result.verdict = 'neutro';
        result.neutralLabel = pix.length ? 'PIX' : 'SEM LINK';
        result.neutralTitle = pix.length ? 'Cobrança Pix: confira o recebedor' : 'QR code sem link';
      }
      result.orgDomains = orgDomains.slice();
      result.qr = qr;
      result.warnings = qr.notes.slice();
      result.pix = pix;
      result.bodyText = qr.codes.map(function (c) { return '[' + c.origin + ']\n' + c.data; }).join('\n\n');
      return sha256(bytes).then(function (h) {
        result.kql = window.FarolKQL ? FarolKQL.build(result) : [];
        var entry = { name: name, parent: '', msg: null, result: result, fileHash: h, at: new Date(), mode: 'arquivo' };
        return maybeInvestigate(entry).then(function () {
          history = history.filter(function (x) { return x.name !== name; });
          history.unshift(entry);
          if (history.length > MAX_HISTORY) history.pop();
          renderHistory();
          render(entry);
        });
      });
    }).catch(function (e) {
      showError('A leitura falhou (' + (e && e.message ? e.message : 'erro desconhecido') + '). Tente outra imagem ou o PDF original.');
    }).then(function () {
      busy = false;
      setBusy(false);
    });
  }

  // Colar print da tela (Ctrl+V) com QR code
  document.addEventListener('paste', function (e) {
    var items = (e.clipboardData && e.clipboardData.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].kind === 'file' && /^image\//.test(items[i].type)) {
        var f = items[i].getAsFile();
        if (!f) continue;
        e.preventDefault();
        f.arrayBuffer().then(function (buf) { runFile(new Uint8Array(buf), 'imagem-colada.png', f.type || 'image/png'); });
        return;
      }
    }
  });

  // ---------- vários arquivos / mbox → triagem em lote ----------
  var MAX_BATCH = 300;
  var batch = null; // { items: [entry], filters: {...} }

  function readBytes(file) {
    return file.arrayBuffer ? file.arrayBuffer().then(function (b) { return new Uint8Array(b); }) : new Promise(function (res, rej) {
      var r = new FileReader();
      r.onload = function () { res(new Uint8Array(r.result)); };
      r.onerror = rej;
      r.readAsArrayBuffer(file);
    });
  }

  function splitMbox(bytes) {
    var text = FarolParser.bytesToBinary(bytes);
    if (text.slice(0, 5) !== 'From ') return null;
    var parts = text.split(/\r?\n(?=From [^\r\n]*\r?\n)/);
    if (parts.length < 2) return null;
    return parts.map(function (p) {
      return FarolParser.binaryToBytes(p.replace(/^From [^\r\n]*\r?\n/, '').replace(/^>(>*From )/gm, '$1'));
    }).filter(function (b) { return b.length > 20; });
  }

  function handleFiles(list) {
    var files = Array.prototype.slice.call(list || []);
    if (!files.length) return;
    var emls = files.filter(function (f) { return fileKind(f) === 'eml' && !/\.msg$/i.test(f.name); });
    if (files.length === 1) {
      var f = files[0];
      if (fileKind(f) !== 'eml' || f.size > MAX_BYTES) { handleFile(f); return; }
      readBytes(f).then(function (bytes) {
        var parts = splitMbox(bytes);
        if (parts && parts.length > 1) runBatch(parts.map(function (b, i) { return { name: f.name + ' #' + (i + 1), bytes: b }; }));
        else handleFile(f);
      });
      return;
    }
    if (!emls.length) { handleFile(files[0]); return; }
    Promise.all(emls.filter(function (f) { return f.size <= MAX_BYTES; }).map(function (f) {
      return readBytes(f).then(function (bytes) {
        var parts = splitMbox(bytes);
        return parts && parts.length > 1
          ? parts.map(function (b, i) { return { name: f.name + ' #' + (i + 1), bytes: b }; })
          : [{ name: f.name, bytes: bytes }];
      });
    })).then(function (groups) {
      runBatch([].concat.apply([], groups));
    });
  }

  function analyzeOne(item, lookup) {
    var msg = FarolParser.parse(item.bytes);
    if (!msg.headers.length) return Promise.resolve({ name: item.name, error: 'sem cabeçalhos de e-mail' });
    var doc = null;
    try { doc = FarolAnalyzer.parseHtml(msg.html); } catch (e) { doc = null; }
    // em lote, só imagens são lidas para QR (PDFs ficam para a análise individual)
    var imgs = msg.attachments.filter(function (a) { return /^image\//i.test(a.contentType || ''); });
    var scan = window.FarolQR ? FarolQR.scan(imgs, doc) : Promise.resolve({ codes: [], links: [], notes: [] });
    return scan.then(function (qr) {
      var result = FarolAnalyzer.analyze(msg, { links: qr.links, orgDomains: orgDomains });
      result.qr = qr;
      result.orgDomains = orgDomains.slice();
      if (lookup && result.route) FarolRoute.locate(result.route, lookup);
      return Promise.all([sha256(item.bytes), Promise.all(result.attachments.map(function (a) { return sha256(a.bytes); }))]).then(function (h) {
        result.attachments.forEach(function (a, i) { a.sha256 = h[1][i]; });
        result.kql = window.FarolKQL ? FarolKQL.build(result) : [];
        return { name: item.name, parent: '', msg: msg, result: result, fileHash: h[0], at: new Date(), fromBatch: true };
      });
    }).catch(function (e) {
      return { name: item.name, error: e && e.message ? e.message : 'erro' };
    });
  }

  function runBatch(items) {
    if (busy) return;
    if (items.length > MAX_BATCH) items = items.slice(0, MAX_BATCH);
    busy = true;
    lastRun = { batch: items };
    setBusy(true);
    $report.textContent = '';
    var status = el('p', { class: 'loading', role: 'status' }, [el('span', { class: 'loading-light', 'aria-hidden': 'true' }), el('span', { text: 'Preparando ' + items.length + ' e-mails…' })]);
    append($report, status);
    var done = [];
    var geo = window.FarolRoute ? FarolRoute.loadGeo('data/geoip-v4.bin') : Promise.resolve(null);
    geo.then(function (lookup) {
      var chain = Promise.resolve();
      var i = 0;
      function next() {
        if (i >= items.length) return Promise.resolve();
        var item = items[i++];
        status.lastChild.textContent = 'Analisando ' + i + ' de ' + items.length + '… ' + item.name;
        return analyzeOne(item, lookup).then(function (entry) {
          if (item.parent) entry.parent = item.parent;
          done.push(entry);
          // relato encaminhado como anexo: o e-mail anexado entra no lote também
          if (entry.msg && entry.msg.attachedMessages.length && items.length < MAX_BATCH) {
            entry.msg.attachedMessages.forEach(function (m) {
              if (items.length < MAX_BATCH) items.push({ name: (m.name || 'e-mail anexado.eml'), parent: item.name, bytes: FarolParser.binaryToBytes(m.binary) });
            });
          }
          return next();
        });
      }
      return next();
    }).then(function () {
      batch = { items: done, filters: { verdict: 'todos', http: false, external: false, redirect: false, attach: false, q: '', sort: 'score' } };
      renderBatch();
    }).catch(function (e) {
      showError('A triagem em lote falhou (' + (e && e.message ? e.message : 'erro') + ').');
    }).then(function () {
      busy = false;
      setBusy(false);
    });
  }

  function batchFilter(entry) {
    var f = batch.filters;
    if (entry.error) return f.verdict === 'todos' && !f.http && !f.external && !f.redirect && !f.attach && !f.q;
    var r = entry.result, st = r.linkStats || {};
    if (f.verdict !== 'todos' && r.verdict !== f.verdict) return false;
    if (f.http && !(st.http > 0)) return false;
    if (f.external && !(st.external > 0)) return false;
    if (f.redirect && !(st.redirects > 0)) return false;
    if (f.attach && !r.attachments.filter(function (a) { return !a.inline; }).length) return false;
    if (f.q) {
      var hay = (entry.name + ' ' + r.summary.subject + ' ' + r.summary.from.address + ' ' + r.summary.from.name + ' ' +
        (st.domains || []).map(function (d) { return d.reg; }).join(' ')).toLowerCase();
      if (hay.indexOf(f.q.toLowerCase()) === -1) return false;
    }
    return true;
  }

  function renderBatch() {
    if (!batch) return;
    var items = batch.items;
    var ok = items.filter(function (e) { return !e.error; });
    var count = function (v) { return ok.filter(function (e) { return e.result.verdict === v; }).length; };
    var rows = items.filter(batchFilter);
    if (batch.filters.sort === 'score') rows = rows.slice().sort(function (a, b) { return (b.error ? -1 : b.result.score) - (a.error ? -1 : a.result.score); });
    $report.textContent = '';

    var f = batch.filters;
    function check(key, label) {
      var id = 'flt-' + key;
      var input = el('input', { type: 'checkbox', id: id });
      input.checked = !!f[key];
      input.addEventListener('change', function () { f[key] = input.checked; renderBatch(); });
      return el('label', { class: 'flt-check', for: id }, [input, ' ', label]);
    }
    var sel = el('select', { id: 'flt-verdict', class: 'flt-select' }, [['todos', 'Todos os vereditos'], ['phishing', 'Só Phishing'], ['suspeito', 'Só Suspeito'], ['seguro', 'Só Seguro']].map(function (o) {
      var op = el('option', { value: o[0] }, o[1]);
      if (f.verdict === o[0]) op.selected = true;
      return op;
    }));
    sel.addEventListener('change', function () { f.verdict = sel.value; renderBatch(); });
    var sort = el('select', { id: 'flt-sort', class: 'flt-select' }, [['score', 'Mais suspeitos primeiro'], ['ordem', 'Ordem dos arquivos']].map(function (o) {
      var op = el('option', { value: o[0] }, o[1]);
      if (f.sort === o[0]) op.selected = true;
      return op;
    }));
    sort.addEventListener('change', function () { f.sort = sort.value; renderBatch(); });
    var search = el('input', { type: 'search', id: 'flt-q', class: 'flt-search', placeholder: 'Buscar assunto, remetente ou domínio…', autocomplete: 'off', spellcheck: 'false' });
    search.value = f.q;
    search.addEventListener('input', function () {
      f.q = search.value;
      clearTimeout(search._t);
      search._t = setTimeout(function () { renderBatch(); var s2 = document.getElementById('flt-q'); if (s2) { s2.focus(); s2.setSelectionRange(s2.value.length, s2.value.length); } }, 250);
    });

    var exportBtn = el('button', { type: 'button', class: 'btn btn-line btn-sm' }, 'Exportar CSV');
    exportBtn.addEventListener('click', function () { download('farol-lote.csv', 'text/csv;charset=utf-8', batchCsv(rows)); });

    append($report, [
      el('div', { class: 'report-head' }, [
        el('div', { class: 'report-id' }, [
          el('h2', { class: 'report-title', text: 'Triagem em lote' }),
          el('p', { class: 'report-from', text: items.length + ' e-mail' + (items.length > 1 ? 's' : '') + ' analisado' + (items.length > 1 ? 's' : '') + (items.length - ok.length ? ' · ' + (items.length - ok.length) + ' sem cabeçalhos' : '') })
        ]),
        el('ul', { class: 'batch-counts' }, [
          el('li', null, [el('span', { class: 'tag tag-phishing', text: 'PHISHING' }), ' ', el('strong', { text: String(count('phishing')) })]),
          el('li', null, [el('span', { class: 'tag tag-suspeito', text: 'SUSPEITO' }), ' ', el('strong', { text: String(count('suspeito')) })]),
          el('li', null, [el('span', { class: 'tag tag-seguro', text: 'SEGURO' }), ' ', el('strong', { text: String(count('seguro')) })])
        ])
      ]),
      el('div', { class: 'filters', role: 'group', 'aria-label': 'Filtros' }, [
        el('div', { class: 'filters-row' }, [
          el('label', { class: 'visually-hidden', for: 'flt-verdict' }, 'Veredito'), sel,
          el('label', { class: 'visually-hidden', for: 'flt-sort' }, 'Ordenar'), sort,
          el('label', { class: 'visually-hidden', for: 'flt-q' }, 'Buscar'), search
        ]),
        el('div', { class: 'filters-row' }, [
          check('http', 'Com link sem HTTPS'),
          check('external', 'Com links para outros domínios'),
          check('redirect', 'Com redirecionador'),
          check('attach', 'Com anexo')
        ])
      ]),
      el('p', { class: 'muted small', text: rows.length + ' de ' + items.length + ' exibidos. Clique num e-mail para ver o relatório completo. Em lote, QR codes em PDF não são lidos: abra o e-mail para isso.' }),
      rows.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl tbl-batch' }, [
        el('thead', null, el('tr', null, ['Veredito', 'E-mail', 'Links', 'Sem HTTPS', 'Outros domínios', 'Principais alertas'].map(function (h, i) {
          return el('th', { scope: 'col', class: 'w-b' + i, text: h });
        }))),
        el('tbody', null, rows.map(function (e) {
          if (e.error) {
            return el('tr', null, [el('td', null, el('span', { class: 'tag tag-neutro', text: 'ERRO' })), el('th', { scope: 'row', class: 'mono', text: e.name }), el('td', { class: 'num' }, '—'), el('td', { class: 'num' }, '—'), el('td', { class: 'num' }, '—'), el('td', { class: 'muted', text: e.error })]);
          }
          var r = e.result, st = r.linkStats, v = verdictOf(r);
          var open = el('button', { type: 'button', class: 'batch-open' }, [
            el('span', { class: 'batch-subject', text: r.summary.subject || '(sem assunto)' }),
            el('span', { class: 'batch-from mono', translate: 'no', text: r.summary.from.address || e.name }),
            e.parent ? el('span', { class: 'batch-from', text: 'anexo de ' + e.parent }) : null
          ]);
          open.addEventListener('click', function () { render(e); });
          var top = r.indicators.filter(function (i) { return i.level === 'alto' || i.level === 'medio'; }).slice(0, 2);
          var ext = st.domains.filter(function (d) { return !d.same; });
          return el('tr', null, [
            el('td', null, [el('span', { class: 'tag tag-' + v.cls, text: v.label }), el('span', { class: 'batch-score mono', text: String(r.score) })]),
            el('th', { scope: 'row' }, open),
            el('td', { class: 'num mono', text: String(st.total) }),
            el('td', { class: 'num mono' + (st.http ? ' is-warn' : ''), text: String(st.http) }),
            el('td', null, ext.length ? [
              el('span', { class: 'mono num-inline', text: String(ext.length) }),
              el('span', { class: 'batch-domains mono', translate: 'no', text: ' ' + ext.slice(0, 2).map(function (d) { return d.reg; }).join(', ') + (ext.length > 2 ? '…' : '') })
            ] : el('span', { class: 'muted', text: '0' })),
            el('td', null, top.length ? el('ul', { class: 'flaglist' }, top.map(function (i) { return el('li', null, [levelTag(i.level), ' ', i.title]); })) : el('span', { class: 'muted', text: 'Nenhum alerta forte' }))
          ]);
        }))
      ])) : el('p', { class: 'muted pad', text: 'Nenhum e-mail com esses filtros.' }),
      el('div', { class: 'actions' }, [exportBtn])
    ]);
  }

  function csvCell(v) {
    v = String(v === undefined || v === null ? '' : v);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; // evita injeção de fórmula no Excel
    return '"' + v.replace(/"/g, '""') + '"';
  }

  function batchCsv(rows) {
    var head = ['arquivo', 'veredito', 'pontuacao', 'remetente', 'assunto', 'links', 'https', 'sem_https', 'redirecionadores', 'dominios_externos', 'alertas'];
    var lines = [head.join(';')];
    rows.forEach(function (e) {
      if (e.error) { lines.push([e.name, 'erro', '', '', '', '', '', '', '', '', e.error].map(csvCell).join(';')); return; }
      var r = e.result, st = r.linkStats;
      lines.push([
        e.name, r.verdict, r.score, r.summary.from.address, r.summary.subject, st.total, st.https, st.http, st.redirects,
        st.domains.filter(function (d) { return !d.same; }).map(function (d) { return d.reg; }).join(' '),
        r.indicators.filter(function (i) { return i.level === 'alto' || i.level === 'medio'; }).map(function (i) { return i.title; }).join(' | ')
      ].map(csvCell).join(';'));
    });
    return '﻿' + lines.join('\r\n');
  }

  function handleFile(file) {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      showError('O arquivo tem ' + fmtBytes(file.size) + ' e o limite é ' + fmtBytes(MAX_BYTES) + '. Remova os anexos grandes ou cole só o código-fonte do e-mail.');
      return;
    }
    if (/\.msg$/i.test(file.name)) {
      showError('Arquivos .msg do Outlook não são suportados. No Outlook, use "Salvar como" › .eml, ou cole o código-fonte.');
      return;
    }
    if (file.size === 0) {
      showError('O arquivo está vazio. Escolha outro .eml ou cole o código-fonte do e-mail.');
      return;
    }
    var kind = fileKind(file);
    var reader = new FileReader();
    reader.onload = function () {
      var bytes = new Uint8Array(reader.result);
      if (kind === 'eml') run(bytes, file.name);
      else runFile(bytes, file.name, file.type || (kind === 'pdf' ? 'application/pdf' : 'image/png'));
    };
    reader.onerror = function () { showError('O navegador não conseguiu ler o arquivo. Tente de novo ou cole o código-fonte do e-mail.'); };
    reader.readAsArrayBuffer(file);
  }

  var busy = false;
  var lastRun = null;

  // ---------- consulta online (opcional) ----------
  var ONLINE_KEY = 'farol.consulta-online';
  var onlineStatus = null;
  var onlineEnabled = true;
  try { onlineEnabled = localStorage.getItem(ONLINE_KEY) !== 'nao'; } catch (e) { onlineEnabled = true; }
  var $onlineOpt = document.getElementById('online-opt');
  var $onlineToggle = document.getElementById('online-toggle');
  var $privacy = document.getElementById('privacy-text');

  function updatePrivacy() {
    if (!$privacy) return;
    $privacy.textContent = onlineStatus && onlineEnabled
      ? 'O e-mail é lido só no seu navegador. Com a consulta online ligada, só domínios, links e o IP de origem vão para a internet. Links não são clicáveis e anexos nunca são executados.'
      : 'O e-mail é lido só no seu navegador. Nada dele é enviado, salvo ou aberto: links não são clicáveis e anexos nunca são executados.';
  }

  if (window.FarolOnline && $onlineOpt) {
    FarolOnline.available().then(function (st) {
      onlineStatus = st;
      if (!st) return;
      $onlineOpt.hidden = false;
      $onlineToggle.checked = onlineEnabled;
      updatePrivacy();
    });
    $onlineToggle.addEventListener('change', function () {
      onlineEnabled = $onlineToggle.checked;
      try { localStorage.setItem(ONLINE_KEY, onlineEnabled ? 'sim' : 'nao'); } catch (e) { /* só nesta aba */ }
      updatePrivacy();
    });
  }

  var SOURCE_NAMES = { registro: 'Registro (RDAP)', certificados: 'Certificados (crt.sh)', dns: 'DNS', hospedagem: 'Hospedagem (ASN)', popularidade: 'Popularidade (Tranco)', safebrowsing: 'Google Safe Browsing', virustotal: 'VirusTotal', urlhaus: 'URLhaus', urlscan: 'urlscan' };

  // Tela de contagem enquanto a internet responde; sempre termina (resultado, erro ou "ver sem esperar")
  function maybeInvestigate(entry) {
    if (!onlineStatus || !onlineEnabled || !window.FarolOnline) return Promise.resolve();
    var t = FarolOnline.targets(entry.result);
    if (!t.dominios.length && !t.urls.length && !t.ips.length) return Promise.resolve();
    var est = Math.min(25, 6 + 2 * t.dominios.length);
    var HARD = 35;
    var ctl = new AbortController();
    var started = Date.now();
    var r = entry.result, v = verdictOf(r);

    $report.textContent = '';
    var num = el('span', { class: 'cd-num mono', text: String(est) });
    var bar = el('span', { class: 'cd-bar-fill' });
    var label = el('span', { class: 'cd-label', text: 'segundos (estimativa)' });
    var skip = el('button', { type: 'button', class: 'btn btn-line btn-sm' }, 'Ver resultado sem esperar');
    var fontes = onlineStatus.fontes || {};
    append($report, el('section', { class: 'investigating', 'aria-live': 'polite', 'aria-busy': 'true' }, [
      el('div', { class: 'inv-head' }, [
        el('span', { class: 'loading-light', 'aria-hidden': 'true' }),
        el('div', null, [
          el('h2', { class: 'report-title', text: 'Investigando na internet' }),
          el('p', { class: 'muted' }, ['A análise local já terminou (', el('span', { class: 'tag tag-' + v.cls, text: v.label }), ' · ' + r.score + '). Agora o Farol confere os domínios em fontes externas.'])
        ])
      ]),
      el('div', { class: 'countdown', role: 'timer' }, [el('div', { class: 'cd-top' }, [num, label]), el('span', { class: 'cd-bar' }, bar)]),
      el('div', { class: 'inv-cols' }, [
        el('div', null, [
          el('p', { class: 'inv-sub', text: 'Domínios e endereços' }),
          el('ul', { class: 'inv-list mono', translate: 'no' }, t.dominios.map(function (d) { return el('li', { text: d }); })
            .concat(t.ips.map(function (ip) { return el('li', { text: ip + ' (IP de origem)' }); })))
        ]),
        el('div', null, [
          el('p', { class: 'inv-sub', text: 'Fontes' }),
          el('ul', { class: 'inv-list' }, Object.keys(SOURCE_NAMES).filter(function (k) { return k !== 'urlscan'; }).map(function (k) {
            return el('li', { class: fontes[k] ? 'is-on' : 'is-off', text: SOURCE_NAMES[k] + (fontes[k] ? '' : ' · sem chave configurada') });
          }))
        ])
      ]),
      el('div', { class: 'inv-actions' }, [skip, el('span', { class: 'muted small', text: 'Nada do conteúdo do e-mail é enviado.' })])
    ]));

    var timer = setInterval(function () {
      var el2 = (Date.now() - started) / 1000;
      var left = Math.max(0, Math.ceil(est - el2));
      num.textContent = left > 0 ? String(left) : '…';
      label.textContent = left > 0 ? 'segundos (estimativa)' : 'quase lá, algumas fontes estão lentas';
      bar.style.width = Math.min(100, (el2 / est) * 100) + '%';
      if (el2 > HARD) ctl.abort();
    }, 200);

    var skipped = false;
    var done = new Promise(function (resolve) {
      skip.addEventListener('click', function () { skipped = true; ctl.abort(); resolve(); });
      FarolOnline.investigate(t, ctl.signal).then(function (resp) {
        if (skipped) return;
        r.online = resp;
        r.onlineTargets = t;
        FarolAnalyzer.addFindings(r, resp.achados || []);
        resolve();
      }).catch(function (e) {
        r.onlineError = skipped ? 'Consulta interrompida: você pediu o resultado sem esperar.' : (e && e.name === 'AbortError' ? 'As fontes demoraram demais e a consulta foi interrompida.' : 'A consulta online falhou (' + (e && e.message ? e.message : 'erro') + ').');
        resolve();
      });
    });
    return done.then(function () {
      clearInterval(timer);
      if (skipped) r.onlineError = 'Consulta interrompida: você pediu o resultado sem esperar.';
    });
  }

  // ---------- domínios da organização (configuração, salva só neste navegador) ----------
  var ORG_KEY = 'farol.dominios-organizacao';
  var orgDomains = [];
  try { orgDomains = JSON.parse(localStorage.getItem(ORG_KEY) || '[]'); } catch (e) { orgDomains = []; }
  if (!Array.isArray(orgDomains)) orgDomains = [];

  var $orgInput = document.getElementById('org-input');
  var $orgStatus = document.getElementById('org-status');
  var $orgCount = document.getElementById('org-count');

  function showOrg() {
    if (!$orgInput) return;
    $orgInput.value = orgDomains.join(', ');
    $orgCount.textContent = orgDomains.length ? '(' + orgDomains.length + ')' : '';
  }
  showOrg();

  if ($orgInput) {
    document.getElementById('org-save').addEventListener('click', function () {
      var raw = $orgInput.value.split(/[\s,;]+/).filter(Boolean);
      var valid = raw.map(FarolAnalyzer.normalizeDomain).filter(Boolean);
      var invalid = raw.filter(function (d) { return !FarolAnalyzer.normalizeDomain(d); });
      orgDomains = valid.filter(function (d, i) { return valid.indexOf(d) === i; }).slice(0, 20);
      try { localStorage.setItem(ORG_KEY, JSON.stringify(orgDomains)); } catch (e) { /* sem armazenamento: vale só nesta aba */ }
      showOrg();
      $orgStatus.textContent = invalid.length
        ? 'Ignorado (não parece domínio): ' + invalid.slice(0, 3).join(', ')
        : (orgDomains.length ? 'Salvo.' : 'Lista vazia.');
      if (lastRun) {
        if (lastRun.batch) runBatch(lastRun.batch);
        else if (lastRun.mime) runFile(lastRun.bytes, lastRun.name, lastRun.mime);
        else run(lastRun.bytes, lastRun.name, lastRun.parent);
      }
    });
    $orgInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); document.getElementById('org-save').click(); }
    });
  }

  function showLoading(name) {
    $report.textContent = '';
    append($report, el('div', { class: 'loading', role: 'status' }, [
      el('span', { class: 'loading-light', 'aria-hidden': 'true' }),
      el('span', { text: 'Analisando ' + name + '… lendo cabeçalhos, links, anexos e QR codes.' })
    ]));
  }

  function run(bytes, name, parentName) {
    if (busy) return;
    var msg;
    try {
      msg = FarolParser.parse(bytes);
    } catch (e) {
      showError('O conteúdo não parece um e-mail válido (' + (e && e.message ? e.message : 'erro desconhecido') + '). Exporte o e-mail original como .eml ou cole o código-fonte completo.');
      return;
    }
    if (!msg.headers.length) {
      showError('Nenhum cabeçalho de e-mail encontrado (From, Subject, Received…). Exporte o e-mail original como .eml ou cole o código-fonte completo.');
      return;
    }
    busy = true;
    lastRun = { bytes: bytes, name: name, parent: parentName || '' };
    setBusy(true);
    showLoading(name);

    var doc = null;
    try { doc = FarolAnalyzer.parseHtml(msg.html); } catch (e) { doc = null; }
    var qrScan = window.FarolQR ? FarolQR.scan(msg.attachments, doc) : Promise.resolve({ codes: [], links: [], notes: [], scanned: 0 });

    qrScan.then(function (qr) {
      var result = FarolAnalyzer.analyze(msg, { links: qr.links, orgDomains: orgDomains });
      result.orgDomains = orgDomains.slice();
      result.qr = qr;
      if (qr.notes.length) result.warnings = (result.warnings || []).concat(qr.notes);
      var entry = { name: name, parent: parentName || '', msg: msg, result: result, fileHash: '', at: new Date() };
      var geo = result.route && window.FarolRoute ? FarolRoute.loadGeo('data/geoip-v4.bin') : Promise.resolve(null);
      return Promise.all([
        geo,
        sha256(bytes),
        Promise.all(result.attachments.map(function (a) { return sha256(a.bytes); }))
      ]).then(function (all) {
        var lookup = all[0];
        if (lookup) {
          FarolRoute.locate(result.route, lookup);
          var o = result.route.origin;
          result.indicators.forEach(function (i) {
            if (i.id === 'route-origin' && o && o.country) i.evidence += ' · ' + FarolRoute.countryName(o.country);
          });
        } else if (result.route) {
          result.geoUnavailable = true;
        }
        entry.fileHash = all[1];
        result.attachments.forEach(function (a, i) { a.sha256 = all[2][i]; });
        result.kql = window.FarolKQL ? FarolKQL.build(result) : [];
        return maybeInvestigate(entry).then(function () {
          history = history.filter(function (h) { return !(h.name === entry.name && h.parent === entry.parent); });
          history.unshift(entry);
          if (history.length > MAX_HISTORY) history.pop();
          renderHistory();
          render(entry);
        });
      });
    }).catch(function (e) {
      showError('A análise falhou (' + (e && e.message ? e.message : 'erro desconhecido') + '). Tente de novo ou cole o código-fonte do e-mail.');
    }).then(function () {
      busy = false;
      setBusy(false);
    });
  }

  function setBusy(on) {
    document.querySelectorAll('.sample-list button, #analyzeSource').forEach(function (b) { b.disabled = on; });
    $drop.classList.toggle('is-busy', on);
    $report.setAttribute('aria-busy', on ? 'true' : 'false');
  }

  $file.addEventListener('change', function () {
    handleFiles($file.files);
    $file.value = '';
  });

  ['dragenter', 'dragover'].forEach(function (ev) {
    $drop.addEventListener(ev, function (e) {
      e.preventDefault();
      $drop.classList.add('is-over');
    });
  });
  ['dragleave', 'drop'].forEach(function (ev) {
    $drop.addEventListener(ev, function (e) {
      e.preventDefault();
      $drop.classList.remove('is-over');
    });
  });
  $drop.addEventListener('drop', function (e) {
    handleFiles(e.dataTransfer && e.dataTransfer.files);
  });
  // impede que soltar o arquivo fora da área faça o navegador abrir o .eml
  window.addEventListener('dragover', function (e) { e.preventDefault(); });
  window.addEventListener('drop', function (e) { e.preventDefault(); });

  document.getElementById('analyzeSource').addEventListener('click', function () {
    var txt = $source.value;
    if (!txt.trim()) {
      $source.focus();
      return;
    }
    if (txt.length > MAX_BYTES) {
      showError('O texto colado passa de 15\u00a0MB. Cole só os cabeçalhos e o corpo, sem os anexos.');
      return;
    }
    run(new TextEncoder().encode(txt), 'texto-colado.eml');
  });

  // ---------- exemplos ----------
  var $samples = document.getElementById('samples');
  if ($samples && window.FarolAmostras) {
    FarolAmostras.forEach(function (a) {
      append($samples, el('button', {
        type: 'button',
        class: 'btn btn-line btn-sm',
        onclick: function () {
          var bin = atob(a.b64);
          run(FarolParser.binaryToBytes(bin), a.file);
        }
      }, a.label));
    });
  }

  // ---------- histórico ----------
  function renderHistory() {
    $recent.textContent = '';
    $recentEmpty.hidden = history.length > 0;
    history.forEach(function (h) {
      var v = verdictOf(h.result);
      append($recent, el('li', null, el('button', {
        type: 'button',
        class: 'recent-item',
        onclick: function () { render(h); }
      }, [
        el('span', { class: 'mono recent-name', translate: 'no', text: h.name }),
        el('span', { class: 'tag tag-' + v.cls, text: v.label })
      ])));
    });
  }

  // ---------- relatório ----------
  function render(entry) {
    var r = entry.result;
    var v = verdictOf(r);
    var s = r.summary;
    $report.textContent = '';

    var isFile = entry.mode === 'arquivo';
    var fromLine = isFile
      ? (r.qr.codes.length ? r.qr.codes.length + ' QR code' + (r.qr.codes.length > 1 ? 's' : '') + ' lido' + (r.qr.codes.length > 1 ? 's' : '') : 'nenhum QR code') +
        (r.links.length ? ' · ' + r.links.length + ' link' + (r.links.length > 1 ? 's' : '') + ' para analisar' : ' · nenhum link')
      : (s.from.address
        ? (s.from.name ? '“' + s.from.name + '” <' + s.from.address + '>' : s.from.address)
        : '(remetente ausente)');

    var head = el('div', { class: 'report-head' }, [
      el('div', { class: 'report-id' }, [
        el('h2', { class: 'report-title', text: v.title }),
        el('p', { class: 'report-from' }, [el('span', { class: 'muted', text: isFile ? 'Arquivo avulso: ' : 'De: ' }), fromLine]),
        el('p', { class: 'report-file' }, [
          el('span', { class: 'mono', translate: 'no', text: entry.name }),
          entry.parent ? el('span', { class: 'muted', text: ' · anexo de ' + entry.parent }) : null
        ])
      ]),
      el('div', { class: 'stamp stamp-' + v.cls }, el('div', { class: 'stamp-inner' }, [
        verdictIcon(r.verdict),
        el('span', { text: isFile ? v.label : v.label + ' · ' + r.score }),
        isFile ? null : el('span', { class: 'visually-hidden', text: ' de 100 pontos' })
      ]))
    ]);

    var meter = el('div', { class: 'meter', role: 'img', 'aria-label': 'Pontuação ' + r.score + ' de 100' }, [
      el('div', { class: 'meter-track' }, [
        el('span', { class: 'meter-zone z-seguro' }),
        el('span', { class: 'meter-zone z-suspeito' }),
        el('span', { class: 'meter-zone z-phishing' }),
        el('span', { class: 'meter-pin', 'data-score': r.score })
      ]),
      el('div', { class: 'meter-scale mono' }, [el('span', { text: '0' }), el('span', { text: '25' }), el('span', { text: '55' }), el('span', { text: '100' })])
    ]);
    // posição do marcador via CSSOM (permitido pela CSP, ao contrário de style="" no HTML)
    meter.querySelector('.meter-pin').style.left = r.score + '%';

    if (entry.fromBatch && batch) {
      var back = el('button', { type: 'button', class: 'btn btn-line btn-sm back-batch' }, '← Voltar para a triagem em lote');
      back.addEventListener('click', renderBatch);
      append($report, back);
    }
    append($report, isFile ? [head, el('p', { class: 'muted small', text: r.verdict === 'neutro'
      ? 'O QR não leva a nenhum link, então não há destino para julgar.'
      : 'Sem o e-mail em volta, o veredito vem do pior alerta dos links: um alerta alto dá Phishing, um médio dá Suspeito.' })] : [head, meter]);

    if (r.warnings && r.warnings.length) {
      append($report, el('div', { class: 'note' }, r.warnings.map(function (w) { return el('p', { text: w }); })));
    }

    if (entry.msg && entry.msg.attachedMessages.length) {
      append($report, el('div', { class: 'note note-blue' }, [
        el('p', null, [el('strong', { text: 'Este e-mail traz outro e-mail anexado. ' }),
          'Se for um relato de usuário, o suspeito provavelmente é o anexo.']),
        el('div', { class: 'note-actions' }, entry.msg.attachedMessages.map(function (m, i) {
          return el('button', {
            type: 'button',
            class: 'btn btn-ink',
            onclick: function () { run(FarolParser.binaryToBytes(m.binary), m.name || 'anexo-' + (i + 1) + '.eml', entry.name); }
          }, 'Analisar ' + (m.name || 'e-mail anexado'));
        }))
      ]));
    }

    if (r.pix && r.pix.length) append($report, pixBlock(r.pix));
    if (!r.orgDomains.length && r.verdict !== 'phishing' && r.verdict !== 'neutro') {
      append($report, el('p', { class: 'note note-blue small' }, [
        el('strong', { text: 'Dica: ' }),
        'cadastre os domínios da sua organização em “Domínios da sua organização”. Golpes e simulações costumam imitar o domínio da própria empresa (como ',
        el('span', { class: 'mono', translate: 'no', text: 'empresa-rh.com.br' }),
        '), e isso só é detectado quando o Farol sabe qual é o domínio verdadeiro.'
      ]));
    }
    if (r.techniques && r.techniques.length) append($report, attackSummary(r));
    if (r.linkStats && r.linkStats.total) append($report, linkSummary(r));
    append($report, summaryBlock(entry));
    append($report, tabs(entry));
    append($report, actions(entry));
    $report.focus({ preventScroll: true });
    if (window.matchMedia('(max-width: 900px)').matches) $report.scrollIntoView({ block: 'start' });
  }

  function pixBlock(list) {
    return el('div', { class: 'pix' }, list.map(function (p) {
      var rows = [
        ['Recebedor', p.recebedor || '(não informado)'],
        ['Cidade', p.cidade || '—'],
        ['Valor', p.valor ? 'R$ ' + p.valor.replace('.', ',') : 'em aberto (você digita)'],
        [p.dinamico ? 'Cobrança dinâmica (URL)' : 'Chave Pix', p.dinamico ? (p.url ? FarolAnalyzer.defang('https://' + p.url.replace(/^https?:\/\//, '')) : '—') : (p.chave || '—')]
      ];
      if (p.descricao) rows.push(['Descrição', p.descricao]);
      return el('div', { class: 'pix-item' }, [
        el('p', { class: 'pix-title' }, [el('strong', { text: 'Este QR é uma cobrança Pix. ' }), 'Confira se o recebedor é mesmo quem você espera antes de pagar: o Farol não consegue saber de quem é a conta.']),
        el('dl', { class: 'summary pix-rows' }, rows.map(function (r) {
          return el('div', { class: 'summary-row' }, [el('dt', { text: r[0] }), el('dd', { class: /Chave|URL/.test(r[0]) ? 'mono' : '', text: r[1] })]);
        }))
      ]);
    }));
  }

  function summaryBlock(entry) {
    if (entry.mode === 'arquivo') {
      var rr = entry.result;
      var rowsF = rr.qr.codes.map(function (c, i) {
        return ['QR ' + (i + 1) + ' · ' + c.origin, c.data.length > 300 ? c.data.slice(0, 299) + '…' : (/^https?:/i.test(c.data) ? FarolAnalyzer.defang(c.data) : c.data)];
      });
      rowsF.push(['SHA-256 do arquivo', entry.fileHash || 'indisponível neste navegador']);
      return el('dl', { class: 'summary' }, rowsF.map(function (r) {
        return el('div', { class: 'summary-row summary-wide' }, [el('dt', { text: r[0] }), el('dd', { class: 'mono', translate: 'no', text: r[1] })]);
      }));
    }
    var s = entry.result.summary;
    var rows = [
      ['Assunto', s.subject || '(sem assunto)'],
      ['Responder para', s.replyTo.address || '—'],
      ['Return-Path', s.returnPath.address || '—'],
      ['Para', s.to || '—'],
      ['Data', fmtDate(s.date)],
      ['Autenticação', ['spf', 'dkim', 'dmarc'].map(function (k) { return k + '=' + (entry.result.auth[k] || '?'); }).join(' · ')],
      ['SHA-256 do arquivo', entry.fileHash || 'indisponível neste navegador']
    ];
    return el('dl', { class: 'summary' }, rows.map(function (r) {
      var isCode = r[0].indexOf('SHA') === 0 || r[0] === 'Autenticação';
      return el('div', { class: 'summary-row' }, [el('dt', { text: r[0] }), el('dd', { class: isCode ? 'mono' : '', translate: isCode ? 'no' : null, text: r[1] })]);
    }));
  }

  // ---------- abas ----------
  function tabs(entry) {
    var r = entry.result;
    var counted = r.indicators.filter(function (i) { return i.level !== 'ok' && i.level !== 'info'; }).length;
    var defs = entry.mode === 'arquivo' ? [
      { id: 'ind', label: 'Indicadores', count: counted, build: function () { return indicatorsTable(r); } },
      { id: 'links', label: 'Links', count: r.links.length, build: function () { return linksTable(r); } },
      { id: 'net', label: 'Internet', count: r.online ? (r.online.dominios || []).length : null, build: function () { return internetView(entry); } },
      { id: 'kql', label: 'KQL', count: (r.kql || []).length, build: function () { return kqlView(r); } },
      { id: 'corpo', label: 'Conteúdo', count: null, build: function () { return el('pre', { class: 'raw raw-wrap', translate: 'no', text: r.bodyText || '(vazio)' }); } }
    ] : [
      { id: 'ind', label: 'Indicadores', count: counted, build: function () { return indicatorsTable(r); } },
      { id: 'rota', label: 'Rota', count: r.route ? r.route.hops.length : 0, build: function () { return routeView(r); } },
      { id: 'links', label: 'Links', count: r.links.length, build: function () { return linksTable(r); } },
      { id: 'anexos', label: 'Anexos', count: r.attachments.length, build: function () { return attachmentsTable(r); } },
      { id: 'net', label: 'Internet', count: r.online ? (r.online.dominios || []).length : null, build: function () { return internetView(entry); } },
      { id: 'kql', label: 'KQL', count: (r.kql || []).length, build: function () { return kqlView(r); } },
      { id: 'cab', label: 'Cabeçalhos', count: entry.msg.headers.length, build: function () { return el('pre', { class: 'raw', text: entry.msg.headerText || '(sem cabeçalhos)' }); } },
      { id: 'corpo', label: 'Texto', count: null, build: function () { return el('pre', { class: 'raw raw-wrap', text: (r.bodyText || '(sem texto)').slice(0, 200000) }); } }
    ];
    var uid = 'r' + Date.now();
    var list = el('div', { class: 'tablist', role: 'tablist', 'aria-label': 'Detalhes do relatório' });
    var panels = el('div', { class: 'panels' });
    var buttons = [];

    defs.forEach(function (d, i) {
      var tabId = uid + '-tab-' + d.id;
      var panelId = uid + '-panel-' + d.id;
      var btn = el('button', {
        type: 'button', role: 'tab', id: tabId, class: 'tab',
        'aria-selected': 'false', 'aria-controls': panelId, tabindex: '-1'
      }, [d.label, d.count !== null ? el('span', { class: 'tab-count', text: String(d.count) }) : null]);
      var panel = el('div', { role: 'tabpanel', id: panelId, 'aria-labelledby': tabId, class: 'panel', tabindex: '0' });
      panel.hidden = true;
      btn.addEventListener('click', function () { select(i); });
      btn.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          var n = (i + (e.key === 'ArrowRight' ? 1 : -1) + defs.length) % defs.length;
          select(n);
          buttons[n].focus();
        }
      });
      buttons.push(btn);
      list.appendChild(btn);
      panels.appendChild(panel);
      d.panel = panel;
    });

    function select(n) {
      defs.forEach(function (d, i) {
        var on = i === n;
        buttons[i].setAttribute('aria-selected', on ? 'true' : 'false');
        buttons[i].setAttribute('tabindex', on ? '0' : '-1');
        d.panel.hidden = !on;
        if (on && !d.panel.firstChild) append(d.panel, d.build());
      });
    }

    var start = 0;
    defs.forEach(function (d, i) { if (d.id === entry.activeTab) start = i; });
    entry.activeTab = null;
    select(start);
    return el('div', { class: 'tabs' }, [list, panels]);
  }

  function levelTag(level) {
    return el('span', { class: 'lvl lvl-' + level, text: LEVEL_LABEL[level] || level });
  }

  function table(cls, headers, widths, rows) {
    return el('div', { class: 'table-wrap' }, el('table', { class: 'tbl ' + cls }, [
      el('thead', null, el('tr', null, headers.map(function (h, i) {
        return el('th', { scope: 'col', class: 'w-' + widths[i], text: h });
      }))),
      el('tbody', null, rows)
    ]));
  }

  function indicatorsTable(r) {
    if (!r.indicators.length) return el('p', { class: 'muted pad', text: r.mode === 'arquivo' ? 'Nenhum alerta nos links lidos. Isso não garante que o destino seja seguro: confira o endereço antes de abrir.' : 'Nenhum indicador encontrado.' });
    return table('tbl-ind', ['Nível', 'Indicador', 'Evidência no e-mail', 'Pontos'], ['lvl', 'ind', 'ev', 'pts'],
      r.indicators.map(function (i) {
        return el('tr', { class: i.level === 'ok' ? 'is-ok' : '' }, [
          el('td', null, levelTag(i.level)),
          el('th', { scope: 'row' }, [
            el('span', { text: i.title }),
            i.level !== 'ok' && i.mitre && i.mitre.length ? mitreChips(i.mitre) : null
          ]),
          el('td', { class: 'mono ev', translate: 'no' }, [
            i.evidence,
            i.online ? el('span', { class: 'src-online', text: 'internet · ' + (i.source || '') }) : null
          ]),
          el('td', { class: 'mono num', text: (i.level === 'ok' || !i.weight) ? '—' : '+' + i.weight })
        ]);
      }));
  }

  function linkWeight(l) {
    return l.flags.reduce(function (a, f) { return a + (f.w || 0); }, 0);
  }

  function linksTable(r) {
    if (!r.links.length) return el('p', { class: 'muted pad', text: 'Nenhum link encontrado.' });
    var sorted = r.links.slice().sort(function (a, b) { return linkWeight(b) - linkWeight(a); });
    var flagged = r.links.filter(function (l) { return l.flags.some(function (f) { return f.level !== 'info'; }); }).length;
    return el('div', null, [
      el('p', { class: 'muted small pad-b', text: r.links.length + ' link' + (r.links.length > 1 ? 's' : '') + ', ' + flagged + ' com alerta. Os endereços aparecem desarmados (hxxp, [.]) e não são clicáveis. HTTPS só quer dizer que a conexão é criptografada: golpes também usam.' }),
      table('tbl-links', ['Texto exibido', 'Destino', 'Alertas'], ['txt', 'dest', 'flags'],
        sorted.map(function (l) {
          var dest = [
            el('span', { class: 'proto proto-' + (l.https ? 'https' : 'http'), text: l.https ? 'HTTPS' : (l.host ? 'HTTP' : '—') }),
            ' ',
            el('span', { class: 'mono', translate: 'no', text: l.defanged })
          ];
          if (l.finalUrl) {
            dest.push(el('span', { class: 'dest-final' }, [
              el('span', { class: 'muted', text: '→ destino final (' + (l.finalHow || 'redirecionamento') + '): ' }),
              el('span', { class: 'mono', translate: 'no', text: FarolAnalyzer.defang(l.finalUrl) })
            ]));
          }
          (l.decoded || []).filter(function (t) { return !l.finalUrl || t.indexOf(l.finalUrl) === -1; }).slice(0, 2).forEach(function (t) {
            dest.push(el('span', { class: 'dest-final' }, [
              el('span', { class: 'muted', text: 'dados decodificados: ' }),
              el('span', { class: 'mono', translate: 'no', text: t.length > 90 ? t.slice(0, 89) + '…' : t })
            ]));
          });
          return el('tr', null, [
            el('td', null, l.source === 'qr' || l.source === 'pdf'
              ? [el('span', { class: 'src-tag src-' + l.source, text: l.source === 'qr' ? 'QR CODE' : 'PDF' }), ' ', el('span', { class: 'muted', text: l.origin || '' })]
              : (l.text || (l.source === 'texto' ? '(no texto)' : '(sem texto)'))),
            el('td', { class: 'ev' }, dest),
            el('td', null, l.flags.length
              ? el('ul', { class: 'flaglist' }, l.flags.map(function (f) { return el('li', null, [levelTag(f.level), ' ', f.label]); }))
              : el('span', { class: 'muted', text: 'Nenhum alerta' }))
          ]);
        }))
    ]);
  }

  function attachmentsTable(r) {
    if (!r.attachments.length) return el('p', { class: 'muted pad', text: 'Nenhum anexo.' });
    return el('div', null, [
      el('p', { class: 'muted small pad-b', text: 'Anexos nunca são abertos. Use o SHA-256 para consultar em VirusTotal ou na sua ferramenta de análise.' }),
      table('tbl-att', ['Arquivo', 'Tipo · tamanho', 'SHA-256', 'Alertas'], ['file', 'type', 'hash', 'flags'],
        r.attachments.map(function (a) {
          return el('tr', null, [
            el('th', { scope: 'row', class: 'mono', translate: 'no', text: a.filename + (a.inline ? ' (embutido)' : '') }),
            el('td', { text: a.contentType + ' · ' + fmtBytes(a.size) }),
            el('td', { class: 'mono hash', translate: 'no', text: a.sha256 || '—' }),
            el('td', null, a.flags.length
              ? el('ul', { class: 'flaglist' }, a.flags.map(function (f) { return el('li', null, [levelTag(f.level), ' ', f.label]); }))
              : el('span', { class: 'muted', text: '—' }))
          ]);
        }))
    ]);
  }

  // ---------- raio-x dos links ----------
  function linkSummary(r) {
    var st = r.linkStats;
    function tile(n, label, warn) {
      return el('li', { class: 'xray-tile' + (warn && n ? ' is-warn' : '') }, [el('strong', { class: 'mono', text: String(n) }), el('span', { text: label })]);
    }
    return el('section', { class: 'xray', 'aria-label': 'Raio-X dos links' }, [
      el('p', { class: 'xray-title' }, ['Raio-X dos links', st.senderReg ? el('span', { class: 'muted', text: ' · remetente: ' + st.senderReg }) : null]),
      el('ul', { class: 'xray-tiles' }, [
        tile(st.total, st.total === 1 ? 'link' : 'links'),
        tile(st.https, 'com HTTPS'),
        tile(st.http, 'sem HTTPS', true),
        tile(st.external, st.external === 1 ? 'domínio diferente do remetente' : 'domínios diferentes do remetente', true),
        tile(st.redirects, st.redirects === 1 ? 'redirecionador' : 'redirecionadores', true),
        tile(st.flagged, 'com alerta', true)
      ]),
      el('ul', { class: 'xray-domains' }, st.domains.slice(0, 12).map(function (d) {
        var kind = d.same ? 'do remetente' : d.official ? 'oficial' : 'externo';
        return el('li', { class: 'xd' + (d.flagged ? ' is-flagged' : '') + (d.same ? ' is-same' : '') }, [
          el('span', { class: 'mono', translate: 'no', text: d.reg }),
          el('span', { class: 'xd-meta', text: ' ' + kind + (d.hidden ? ' · escondido' : '') + (d.count > 1 ? ' · ' + d.count + '×' : '') })
        ]);
      }).concat(st.domains.length > 12 ? [el('li', { class: 'xd muted', text: '+' + (st.domains.length - 12) + ' domínios' })] : []))
    ]);
  }

  // ---------- ATT&CK ----------
  function mitreChips(list) {
    return el('span', { class: 'mitre-chips' }, list.map(function (t) {
      return el('a', { class: 'mitre-chip', href: t.url, target: '_blank', rel: 'noopener noreferrer', title: t.name, translate: 'no' }, t.id);
    }));
  }

  function attackSummary(r) {
    return el('div', { class: 'attack' }, [
      el('p', { class: 'attack-label' }, [
        'Técnicas do MITRE ATT&CK observadas ',
        el('span', { class: 'muted', text: '(' + r.techniques.length + ')' })
      ]),
      el('ul', { class: 'attack-list' }, r.techniques.map(function (t) {
        return el('li', null, el('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer' }, [
          el('span', { class: 'mono', translate: 'no', text: t.id }), ' ', el('span', { text: t.name })
        ]));
      }))
    ]);
  }

  // ---------- rota ----------
  function routeView(r) {
    var route = r.route;
    if (!route) return el('p', { class: 'muted pad', text: 'Sem cabeçalhos Received. O arquivo pode ter sido exportado sem os cabeçalhos completos.' });
    var lead = [];
    lead.push(route.hops.length + ' salto' + (route.hops.length > 1 ? 's' : ''));
    if (route.totalMs !== null && route.totalMs >= 0) lead.push('tempo total ' + FarolRoute.fmtDuration(route.totalMs));
    if (route.origin) lead.push('origem ' + route.origin.ip + (route.origin.country ? ' · ' + FarolRoute.countryName(route.origin.country) : ''));

    var items = route.hops.map(function (h, i) {
      var isFirst = i === 0, isLast = i === route.hops.length - 1;
      var isOrigin = route.origin && route.origin.index === i;
      var flags = [];
      if (isOrigin) flags.push(el('span', { class: 'lvl lvl-info', text: 'ORIGEM' }));
      if (h.isPrivate) flags.push(el('span', { class: 'hop-note', text: 'rede interna' }));
      if (h.deltaMs !== null && h.deltaMs < -5 * 60 * 1000) flags.push(el('span', { class: 'lvl lvl-medio', text: 'HORÁRIO FORA DE ORDEM' }));
      else if (h.deltaMs !== null && h.deltaMs > 6 * 3600 * 1000) flags.push(el('span', { class: 'lvl lvl-baixo', text: 'ATRASO LONGO' }));

      var where = [];
      if (h.ip) where.push(h.ip);
      if (h.country) where.push(FarolRoute.countryName(h.country));
      return el('li', { class: 'hop' + (isOrigin ? ' is-origin' : '') + (isLast ? ' is-last' : '') }, [
        el('div', { class: 'hop-leg mono', text: h.deltaMs === null ? (isFirst ? 'partida' : '—') : (h.deltaMs < 0 ? '' : '+') + FarolRoute.fmtDuration(h.deltaMs) }),
        el('span', { class: 'hop-mark', 'aria-hidden': 'true' }),
        el('div', { class: 'hop-body' }, [
          el('p', { class: 'hop-title' }, [
            el('span', { class: 'mono', translate: 'no', text: h.from || '(remetente não informado)' }),
            el('span', { class: 'muted', text: ' → ' }),
            el('span', { class: 'mono', translate: 'no', text: h.by || '?' })
          ]),
          el('p', { class: 'hop-meta' }, [
            where.length ? el('span', { translate: 'no', text: where.join(' · ') }) : el('span', { class: 'muted', text: 'sem IP' }),
            h.protocol ? el('span', { class: 'muted', text: ' · ' + h.protocol }) : null,
            h.date ? el('span', { class: 'muted', text: ' · ' + DATE.format(h.date) }) : null
          ]),
          flags.length ? el('p', { class: 'hop-flags' }, flags) : null
        ])
      ]);
    });

    return el('div', { class: 'route' }, [
      el('p', { class: 'route-lead', text: lead.join(' · ') }),
      el('ol', { class: 'hops', 'aria-label': 'Saltos do e-mail, da origem até a caixa de entrada' }, items),
      el('p', { class: 'muted small route-note' }, r.geoUnavailable
        ? 'País por IP indisponível ao abrir o arquivo direto do computador. Funciona com o Farol hospedado ou na extensão.'
        : ['Lido de baixo para cima nos cabeçalhos Received: do primeiro servidor até a sua caixa. Cabeçalhos abaixo do seu servidor podem ser forjados pelo remetente. País por ',
          el('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener noreferrer', text: 'IP Geolocation by DB-IP' }), '.'])
    ]);
  }

  // ---------- Internet (consulta online) ----------
  function cellStatus(level, text, sub) {
    return el('td', { class: 'net-' + level }, [el('span', { class: 'net-val', text: text }), sub ? el('span', { class: 'net-sub', text: sub }) : null]);
  }

  function ageOf(iso) {
    if (!iso) return null;
    var d = Math.floor((Date.now() - new Date(iso).getTime()) / 86400000);
    if (isNaN(d)) return null;
    return { days: d, text: d < 1 ? 'hoje' : d < 60 ? d + ' dia' + (d > 1 ? 's' : '') : d < 730 ? Math.round(d / 30) + ' meses' : (d / 365).toFixed(1).replace('.', ',') + ' anos' };
  }

  function internetView(entry) {
    var r = entry.result;
    if (!r.online) {
      var why = r.onlineError
        ? r.onlineError
        : !onlineStatus
          ? 'A consulta online só funciona com o Farol hospedado na Vercel ou na Cloudflare (ela usa uma função do próprio site). Aberto direto do computador ou na extensão, o Farol trabalha só com o que está no e-mail.'
          : !onlineEnabled
            ? 'A consulta online está desligada. Ligue em “Consultar a internet automaticamente”, ao lado, e analise de novo.'
            : 'Nada para consultar: o e-mail não tem domínios externos nem IP de origem público.';
      return el('p', { class: 'muted pad', text: why });
    }
    var on = r.online;
    var rows = (on.dominios || []).map(function (d) {
      var reg = d.registro, dn = d.dns, ct = d.certificados, tr = d.popularidade, vt = d.virustotal, uh = d.urlhaus, h = d.hospedagem;
      var age = reg && reg.ok && reg.data.found ? ageOf(reg.data.created) : null;
      var cells = [];
      cells.push(el('th', { scope: 'row', class: 'mono', translate: 'no', text: d.registrable }));
      if (!reg || !reg.ok) cells.push(cellStatus('unk', 'sem resposta'));
      else if (!reg.data.found) cells.push(cellStatus('bad', 'não registrado'));
      else if (age) cells.push(cellStatus(age.days < 30 ? 'bad' : age.days < 180 ? 'warn' : 'good', age.text, reg.data.created ? 'desde ' + reg.data.created.slice(0, 10) : ''));
      else cells.push(cellStatus('unk', 'sem data'));
      cells.push(reg && reg.ok && reg.data.owner ? cellStatus('info', reg.data.owner, reg.data.ownerId ? reg.data.ownerIdType + ' ' + reg.data.ownerId : '') : cellStatus('unk', '—'));
      if (ct && ct.ok && ct.data.count) {
        var ca = ageOf(ct.data.first);
        cells.push(cellStatus(ca && ca.days < 14 ? 'warn' : 'good', ct.data.count + ' certificado' + (ct.data.count > 1 ? 's' : ''), (ca ? 'primeiro há ' + ca.text : '') + (ct.data.issuer ? ' · ' + ct.data.issuer : '')));
      } else cells.push(cellStatus(ct && ct.ok ? 'warn' : 'unk', ct && ct.ok ? 'nenhum' : 'sem resposta'));
      if (dn && dn.ok) {
        var bits = [];
        bits.push(dn.data.mx.length ? 'recebe e-mail' : 'sem MX');
        bits.push(dn.data.dmarc ? 'DMARC p=' + dn.data.dmarc : 'sem DMARC');
        if (dn.data.bimi) bits.push('BIMI');
        cells.push(cellStatus(!dn.data.exists ? 'bad' : (dn.data.dmarc === 'reject' || dn.data.dmarc === 'quarantine') ? 'good' : 'info', dn.data.exists ? 'no ar' : 'fora do ar', bits.join(' · ')));
      } else cells.push(cellStatus('unk', 'sem resposta'));
      cells.push(h && h.ok && h.data ? cellStatus('info', h.data.name || h.data.asn, h.data.asn + (h.data.country ? ' · ' + h.data.country : '') + ' · ' + h.data.ip) : cellStatus('unk', '—'));
      var rep = [];
      var repLevel = 'good';
      if (vt && vt.ok) {
        if (!vt.data.known) rep.push('VirusTotal: desconhecido');
        else { rep.push('VirusTotal: ' + vt.data.malicious + ' malicioso'); if (vt.data.malicious >= 2) repLevel = 'bad'; else if (vt.data.malicious === 1) repLevel = 'warn'; }
      }
      if (uh && uh.ok) { rep.push(uh.data.listed ? 'URLhaus: listado' : 'URLhaus: limpo'); if (uh.data.listed) repLevel = 'bad'; }
      if (tr && tr.ok) rep.push(tr.data.rank ? 'Tranco #' + tr.data.rank : 'fora do ranking Tranco');
      cells.push(cellStatus(rep.length ? repLevel : 'unk', rep.length ? (repLevel === 'bad' ? 'listado' : repLevel === 'warn' ? 'atenção' : 'sem registros') : '—', rep.join(' · ')));
      return el('tr', null, cells);
    });

    var gsb = on.safebrowsing;
    var fontes = on.fontes || {};
    var off = Object.keys(SOURCE_NAMES).filter(function (k) { return k !== 'urlscan' && !fontes[k]; }).map(function (k) { return SOURCE_NAMES[k]; });

    var scanTargets = (r.onlineTargets && r.onlineTargets.urls || []).slice(0, 4);
    var scanBlock = fontes.urlscan && scanTargets.length ? el('div', { class: 'urlscan' }, [
      el('h3', { class: 'kql-title', text: 'Abrir a página num navegador isolado (urlscan.io)' }),
      el('p', { class: 'muted small', text: 'O urlscan visita o link e devolve o que a página mostra, se imita alguma marca e se já é conhecida como maliciosa. Atenção: visitar o link conta como clique. Em simulações de phishing e em links com token do destinatário, isso registra o clique no nome da vítima.' }),
      el('ul', { class: 'urlscan-list' }, scanTargets.map(function (u) { return urlscanItem(entry, u); }))
    ]) : null;

    return el('div', { class: 'net' }, [
      el('p', { class: 'muted small pad-b', text: 'Consultado em ' + DATE.format(new Date(on.consultado_em)) + '. Verde: sinal de site estabelecido. Amarelo: atenção. Vermelho: sinal forte de golpe.' }),
      gsb && gsb.ok ? el('p', { class: 'note ' + (gsb.data.length ? '' : 'note-blue'), text: gsb.data.length ? 'Google Safe Browsing lista ' + gsb.data.length + ' link(s) deste e-mail como perigoso(s).' : 'Google Safe Browsing: nenhum link deste e-mail está na lista de sites perigosos.' }) : null,
      rows.length ? el('div', { class: 'table-wrap' }, el('table', { class: 'tbl tbl-net' }, [
        el('thead', null, el('tr', null, ['Domínio', 'Idade', 'Titular', 'Certificados', 'DNS e e-mail', 'Hospedagem', 'Reputação'].map(function (h, i) { return el('th', { scope: 'col', class: 'w-n' + i, text: h }); }))),
        el('tbody', null, rows)
      ])) : el('p', { class: 'muted pad', text: 'Nenhum domínio externo para consultar.' }),
      scanBlock,
      off.length ? el('p', { class: 'muted small', text: 'Sem chave configurada no servidor: ' + off.join(', ') + '. Veja o README para ativar.' }) : null,
      el('p', { class: 'muted small' }, ['Fontes: Registro.br/RDAP, crt.sh, DNS da Cloudflare, Team Cymru (hospedagem), Tranco' + (fontes.virustotal ? ', VirusTotal' : '') + (fontes.urlhaus ? ', URLhaus' : '') + (fontes.safebrowsing ? ', Google Safe Browsing' : '') + '.'])
    ]);
  }

  function urlscanItem(entry, url) {
    var li = el('li', { class: 'urlscan-item' });
    var btn = el('button', { type: 'button', class: 'btn btn-line btn-sm' }, 'Escanear');
    var info = el('span', { class: 'urlscan-info muted small' });
    append(li, [el('span', { class: 'mono', translate: 'no', text: FarolAnalyzer.defang(url) }), el('span', { class: 'urlscan-row' }, [btn, info])]);
    var armed = false;
    btn.addEventListener('click', function () {
      if (!armed) {
        armed = true;
        btn.textContent = 'Confirmar: visitar o link';
        info.textContent = 'Isso conta como clique no link.';
        return;
      }
      btn.disabled = true;
      var start = Date.now();
      info.textContent = 'Enviando…';
      FarolOnline.urlscanStart(url).then(function (s) {
        return new Promise(function (resolve, reject) {
          (function poll() {
            var secs = Math.round((Date.now() - start) / 1000);
            info.textContent = 'Abrindo a página no urlscan… ' + secs + ' s (costuma levar 15 a 40 s)';
            if (secs > 90) { reject(new Error('o urlscan demorou demais')); return; }
            setTimeout(function () {
              FarolOnline.urlscanPoll(s.uuid).then(function (res) { if (res.pronto) resolve(res); else poll(); }, reject);
            }, 5000);
          })();
        });
      }).then(function (res) {
        info.textContent = '';
        var parts = [res.malicioso ? 'MALICIOSO' : 'sem veredito malicioso', res.dominio_final ? 'destino ' + res.dominio_final : '', res.titulo ? '“' + res.titulo + '”' : '', res.marcas.length ? 'imita: ' + res.marcas.join(', ') : ''].filter(Boolean);
        append(info, [el('span', { class: res.malicioso ? 'is-warn' : '', text: parts.join(' · ') + ' · ' }), el('a', { href: res.relatorio, target: '_blank', rel: 'noopener noreferrer', text: 'relatório completo' })]);
        if (res.malicioso || res.marcas.length) {
          FarolAnalyzer.addFindings(entry.result, [{
            id: 'net-urlscan', level: res.malicioso ? 'alto' : 'medio', weight: res.malicioso ? 30 : 12, source: 'urlscan.io', link: res.relatorio,
            title: res.malicioso ? 'urlscan: página maliciosa' : 'urlscan: página imita ' + res.marcas.join(', '),
            evidence: FarolAnalyzer.defang(url) + (res.marcas.length ? ' · marcas: ' + res.marcas.join(', ') : '')
          }]);
          entry.activeTab = 'net';
          render(entry);
        }
      }).catch(function (e) {
        btn.disabled = false;
        info.textContent = 'Falhou: ' + (e && e.message ? e.message : 'erro');
      });
    });
    return li;
  }

  // ---------- KQL ----------
  function kqlView(r) {
    if (!r.kql || !r.kql.length) return el('p', { class: 'muted pad', text: 'Sem dados suficientes (remetente, links ou anexos) para montar consultas.' });
    return el('div', { class: 'kql' }, [
      el('p', { class: 'muted small pad-b' }, ['Cole no ', el('strong', { text: 'Microsoft Defender XDR › Investigação e resposta › Busca avançada' }), ' ou no Log Analytics do Microsoft Sentinel. Período: últimos 30 dias.']),
      el('div', { class: 'kql-list' }, r.kql.map(function (q) {
        var btn = el('button', { type: 'button', class: 'btn btn-line btn-sm' }, 'Copiar consulta');
        btn.addEventListener('click', function () { copy(q.query, btn); });
        return el('section', { class: 'kql-item', 'aria-label': q.title }, [
          el('div', { class: 'kql-head' }, [
            el('div', null, [el('h3', { class: 'kql-title', text: q.title }), el('p', { class: 'muted small', text: q.desc })]),
            btn
          ]),
          el('pre', { class: 'raw kql-code', translate: 'no', text: q.query })
        ]);
      }))
    ]);
  }

  // ---------- exportação ----------
  function reportObject(entry) {
    var r = entry.result;
    return {
      ferramenta: 'Farol',
      gerado_em: new Date().toISOString(),
      arquivo: entry.name,
      sha256: entry.fileHash,
      veredito: r.verdict,
      pontuacao: r.score,
      remetente: r.summary.from.address,
      nome_exibicao: r.summary.from.name,
      reply_to: r.summary.replyTo.address,
      return_path: r.summary.returnPath.address,
      assunto: r.summary.subject,
      data: r.summary.date,
      message_id: r.summary.messageId,
      autenticacao: r.auth,
      indicadores: r.indicators.map(function (i) {
        return { nivel: i.level, pontos: i.weight, indicador: i.title, evidencia: i.evidence, mitre: (i.level === 'ok' ? [] : (i.mitre || [])).map(function (t) { return t.id; }) };
      }),
      mitre_attack: (r.techniques || []).map(function (t) { return { id: t.id, nome: t.name }; }),
      rota: r.route ? r.route.hops.map(function (h) {
        return { de: h.from, por: h.by, ip: h.ip, pais: h.country, protocolo: h.protocol, data: h.date ? h.date.toISOString() : null, intervalo_s: h.deltaMs === null ? null : Math.round(h.deltaMs / 1000) };
      }) : [],
      qr_codes: r.qr ? r.qr.codes.map(function (c) { return { conteudo: FarolAnalyzer.defang(c.data), onde: c.origin }; }) : [],
      kql: (r.kql || []).map(function (q) { return { titulo: q.title, consulta: q.query }; }),
      internet: r.online ? { consultado_em: r.online.consultado_em, dominios: r.online.dominios, safebrowsing: r.online.safebrowsing } : null,
      links: r.links.map(function (l) { return { texto: l.text, origem: l.source, onde: l.origin || '', url_desarmada: l.defanged, alertas: l.flags.map(function (f) { return f.label; }) }; }),
      anexos: r.attachments.map(function (a) { return { nome: a.filename, tipo: a.contentType, bytes: a.size, sha256: a.sha256, alertas: a.flags.map(function (f) { return f.label; }) }; })
    };
  }

  function reportText(entry) {
    var o = reportObject(entry);
    var lines = [
      'FAROL — RELATÓRIO DE TRIAGEM',
      '============================',
      'Arquivo:     ' + o.arquivo,
      'SHA-256:     ' + (o.sha256 || '-'),
      'Veredito:    ' + o.veredito.toUpperCase() + ' (' + o.pontuacao + '/100)',
      'Remetente:   ' + (o.nome_exibicao ? '"' + o.nome_exibicao + '" ' : '') + '<' + (o.remetente || '-') + '>',
      'Reply-To:    ' + (o.reply_to || '-'),
      'Return-Path: ' + (o.return_path || '-'),
      'Assunto:     ' + (o.assunto || '-'),
      'Data:        ' + (o.data || '-'),
      'Auth:        spf=' + (o.autenticacao.spf || '?') + ' dkim=' + (o.autenticacao.dkim || '?') + ' dmarc=' + (o.autenticacao.dmarc || '?'),
      '',
      'INDICADORES'
    ];
    o.indicadores.forEach(function (i) {
      lines.push('  [' + (LEVEL_LABEL[i.nivel] || i.nivel) + '] ' + i.indicador + (i.nivel === 'ok' || !i.pontos ? '' : ' (+' + i.pontos + ')'));
      if (i.evidencia) lines.push('        ' + i.evidencia);
    });
    if (o.mitre_attack.length) {
      lines.push('', 'MITRE ATT&CK');
      o.mitre_attack.forEach(function (t) { lines.push('  ' + t.id + '  ' + t.nome); });
    }
    if (o.rota.length) {
      lines.push('', 'ROTA (origem → destino)');
      o.rota.forEach(function (h, i) { lines.push('  ' + (i + 1) + '. ' + (h.de || '?') + ' → ' + (h.por || '?') + (h.ip ? '  [' + h.ip + (h.pais ? ' ' + h.pais : '') + ']' : '') + (h.intervalo_s !== null ? '  +' + h.intervalo_s + 's' : '')); });
    }
    lines.push('', 'IOCs');
    iocs(entry).forEach(function (x) { lines.push('  ' + x); });
    lines.push('', 'Gerado pelo Farol em ' + o.gerado_em + '. Triagem heurística: confirme antes de agir.');
    return lines.join('\n');
  }

  function iocs(entry) {
    var r = entry.result;
    var out = [];
    var seen = {};
    function push(x) { if (x && !seen[x]) { seen[x] = true; out.push(x); } }
    if (r.summary.from.address) push('remetente: ' + FarolAnalyzer.defang(r.summary.from.address.replace('@', '[@]')));
    if (r.summary.replyTo.address) push('reply-to: ' + FarolAnalyzer.defang(r.summary.replyTo.address.replace('@', '[@]')));
    r.links.forEach(function (l) { if (l.flags.length || l.source === 'qr') push('url: ' + l.defanged); });
    if (r.route && r.route.origin) push('ip-origem: ' + r.route.origin.ip);
    r.attachments.forEach(function (a) { if (a.sha256) push('sha256: ' + a.sha256 + '  ' + a.filename); });
    if (entry.fileHash) push('sha256-eml: ' + entry.fileHash);
    return out;
  }

  function download(name, mime, content) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = el('a', { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1500);
  }

  function baseName(entry) {
    return 'farol-' + entry.name.replace(/\.[^.]+$/, '').replace(/[^a-zA-Z0-9_-]+/g, '-').slice(0, 60);
  }

  function copy(text, btn) {
    var done = function () {
      var old = btn.textContent;
      btn.textContent = 'Copiado';
      setTimeout(function () { btn.textContent = old; }, 1600);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
    } else {
      fallbackCopy(text);
      done();
    }
  }

  function fallbackCopy(text) {
    var ta = el('textarea', { class: 'visually-hidden', readonly: true });
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) { /* sem suporte */ }
    ta.remove();
  }

  function actions(entry) {
    var copyBtn = el('button', { type: 'button', class: 'btn btn-line' }, 'Copiar IOCs');
    copyBtn.addEventListener('click', function () { copy(iocs(entry).join('\n') || '(nenhum IOC)', copyBtn); });
    return el('div', { class: 'actions' }, [
      el('button', { type: 'button', class: 'btn btn-ink', onclick: function () { download(baseName(entry) + '.txt', 'text/plain;charset=utf-8', reportText(entry)); } }, 'Exportar relatório (.txt)'),
      el('button', { type: 'button', class: 'btn btn-line', onclick: function () { download(baseName(entry) + '.json', 'application/json', JSON.stringify(reportObject(entry), null, 2)); } }, 'Exportar JSON'),
      copyBtn
    ]);
  }
})();
