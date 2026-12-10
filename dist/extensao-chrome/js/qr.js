/*
 * Farol — leitura de QR codes (quishing) e de links dentro de PDFs
 * Imagens: decodificadas pelo navegador e lidas com jsQR (vendor/jsqr).
 * PDFs: pdf.js (vendor/pdfjs) carregado sob demanda; roda num worker, sem scripts do PDF,
 * sem fontes externas. Tudo local: nenhum byte sai do navegador.
 */
(function (global) {
  'use strict';

  var IMG_TYPES = /^image\/(png|jpe?g|gif|webp|bmp)$/i;
  var IMG_EXT = /\.(png|jpe?g|gif|webp|bmp)$/i;
  var MAX_IMAGES = 24;
  var MAX_IMAGE_BYTES = 8 * 1024 * 1024;
  var MAX_PDFS = 4;
  var MAX_PDF_PAGES = 5;
  var MAX_SIDE = 1800;
  var TIMEOUT_MS = 20000;

  function withTimeout(p, ms) {
    return Promise.race([p, new Promise(function (_, rej) { setTimeout(function () { rej(new Error('tempo esgotado')); }, ms); })]);
  }

  function canvasFor(w, h) {
    if (typeof OffscreenCanvas !== 'undefined') return new OffscreenCanvas(w, h);
    var c = document.createElement('canvas');
    c.width = w;
    c.height = h;
    return c;
  }

  function decodePixels(imageData) {
    if (typeof global.jsQR !== 'function') return null;
    var r = global.jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: 'attemptBoth' });
    return r && r.data ? r.data : null;
  }

  function scanImageBytes(bytes, type) {
    if (typeof createImageBitmap === 'undefined') return Promise.resolve(null);
    return createImageBitmap(new Blob([bytes], { type: type || 'image/png' })).then(function (bmp) {
      if (bmp.width < 40 || bmp.height < 40) { bmp.close && bmp.close(); return null; }
      var scale = Math.min(1, MAX_SIDE / Math.max(bmp.width, bmp.height));
      var w = Math.max(1, Math.round(bmp.width * scale));
      var h = Math.max(1, Math.round(bmp.height * scale));
      var c = canvasFor(w, h);
      var ctx = c.getContext('2d', { willReadFrequently: true });
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(bmp, 0, 0, w, h);
      bmp.close && bmp.close();
      return decodePixels(ctx.getImageData(0, 0, w, h));
    }).catch(function () { return null; });
  }

  function dataUriToBytes(uri) {
    var m = /^data:(image\/[a-z0-9.+-]+);base64,([a-z0-9+/=\s]+)$/i.exec(uri.slice(0, 12 * 1024 * 1024));
    if (!m) return null;
    try {
      var bin = atob(m[2].replace(/\s+/g, ''));
      var out = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return { type: m[1], bytes: out };
    } catch (e) {
      return null;
    }
  }

  // ---------- PDF ----------
  var pdfjsPromise = null;
  function loadPdfjs() {
    if (pdfjsPromise) return pdfjsPromise;
    if (typeof location !== 'undefined' && location.protocol === 'file:') {
      pdfjsPromise = Promise.reject(new Error('file'));
    } else {
      var base = new URL('vendor/pdfjs/', document.baseURI).href;
      pdfjsPromise = import(base + 'pdf.min.mjs').then(function (lib) {
        lib.GlobalWorkerOptions.workerSrc = base + 'pdf.worker.min.mjs';
        return { lib: lib, base: base };
      });
    }
    pdfjsPromise.catch(function () {});
    return pdfjsPromise;
  }

  function scanPdf(bytes, name, out) {
    return loadPdfjs().then(function (p) {
      var task = p.lib.getDocument({
        data: bytes.slice(),
        disableFontFace: true,
        enableXfa: false,
        isEvalSupported: false,
        standardFontDataUrl: p.base + 'standard_fonts/',
        useSystemFonts: false,
        stopAtErrors: false,
        useWasm: false,
        verbosity: 0
      });
      return withTimeout(task.promise, TIMEOUT_MS).then(function (doc) {
        var pages = Math.min(doc.numPages, MAX_PDF_PAGES);
        var chain = Promise.resolve();
        for (var i = 1; i <= pages; i++) {
          (function (n) {
            chain = chain.then(function () {
              return doc.getPage(n).then(function (page) {
                return page.getAnnotations({ intent: 'display' }).then(function (anns) {
                  anns.forEach(function (a) {
                    if (a.subtype === 'Link' && a.url) out.links.push({ href: a.url, text: '', source: 'pdf', origin: name + ', página ' + n });
                  });
                  var vp = page.getViewport({ scale: 1 });
                  var scale = Math.min(2.5, MAX_SIDE / Math.max(vp.width, vp.height));
                  var view = page.getViewport({ scale: scale });
                  var c = canvasFor(Math.ceil(view.width), Math.ceil(view.height));
                  var ctx = c.getContext('2d', { willReadFrequently: true });
                  return page.render({ canvasContext: ctx, viewport: view, annotationMode: 0 }).promise.then(function () {
                    var data = decodePixels(ctx.getImageData(0, 0, c.width, c.height));
                    if (data) out.codes.push({ data: data, origin: name + ', página ' + n });
                    page.cleanup();
                  });
                });
              });
            });
          })(i);
        }
        return chain.then(function () { return doc.destroy(); });
      }).catch(function (e) {
        task.destroy && task.destroy();
        out.notes.push('Não foi possível ler o PDF ' + name + ' (' + (e && e.message ? e.message : 'erro') + ').');
      });
    }, function () {
      out.notes.push('A leitura de PDFs funciona com o Farol hospedado ou na extensão. Abrindo o arquivo direto do computador, os PDFs não são lidos.');
    });
  }

  /*
   * attachments: [{filename, contentType, bytes}], doc: documento HTML inerte (ou null)
   * Retorna { codes: [{data, origin}], links: [{href, source:'qr'|'pdf', origin}], notes: [] }
   */
  function scan(attachments, doc) {
    var out = { codes: [], links: [], notes: [], scanned: 0 };
    var jobs = [];

    var images = (attachments || []).filter(function (a) {
      return a.bytes && a.bytes.length <= MAX_IMAGE_BYTES && (IMG_TYPES.test(a.contentType || '') || IMG_EXT.test(a.filename || ''));
    }).slice(0, MAX_IMAGES);
    images.forEach(function (a) {
      out.scanned++;
      jobs.push(scanImageBytes(a.bytes, a.contentType).then(function (data) {
        if (data) out.codes.push({ data: data, origin: (!a.filename || a.filename === '(sem nome)') ? (a.contentId ? 'imagem no corpo do e-mail' : 'imagem anexada') : a.filename });
      }));
    });

    if (doc) {
      var inline = Array.prototype.slice.call(doc.querySelectorAll('img[src^="data:image" i]'), 0, MAX_IMAGES);
      inline.forEach(function (img, i) {
        var d = dataUriToBytes(img.getAttribute('src') || '');
        if (!d) return;
        out.scanned++;
        jobs.push(scanImageBytes(d.bytes, d.type).then(function (data) {
          if (data) out.codes.push({ data: data, origin: 'imagem no corpo ' + (i + 1) });
        }));
      });
    }

    var pdfs = (attachments || []).filter(function (a) {
      return a.bytes && (/pdf/i.test(a.contentType || '') || /\.pdf$/i.test(a.filename || ''));
    }).slice(0, MAX_PDFS);
    var pdfChain = Promise.resolve();
    pdfs.forEach(function (a) {
      out.scanned++;
      pdfChain = pdfChain.then(function () { return scanPdf(a.bytes, a.filename || 'documento.pdf', out); });
    });
    jobs.push(pdfChain);

    return withTimeout(Promise.all(jobs), TIMEOUT_MS * 2).catch(function () {
      out.notes.push('A leitura de imagens e PDFs passou do tempo limite e foi interrompida.');
    }).then(function () {
      out.codes.forEach(function (c) {
        var t = c.data.trim();
        if (/^https?:\/\//i.test(t)) out.links.push({ href: t, text: '', source: 'qr', origin: c.origin });
        else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(t)) out.links.push({ href: 'http://' + t, text: '', source: 'qr', origin: c.origin });
      });
      return out;
    });
  }

  // ---------- Pix (BR Code / copia e cola) ----------
  function tlv(str) {
    var out = {};
    var i = 0;
    while (i + 4 <= str.length) {
      var id = str.substr(i, 2);
      var len = parseInt(str.substr(i + 2, 2), 10);
      if (isNaN(len) || i + 4 + len > str.length) break;
      out[id] = str.substr(i + 4, len);
      i += 4 + len;
    }
    return out;
  }

  function parsePix(text) {
    var t = (text || '').trim();
    if (!/^000201/.test(t) || !/br\.gov\.bcb\.pix/i.test(t)) return null;
    var top = tlv(t);
    var acc = null;
    for (var id = 26; id <= 51; id++) {
      var v = top[String(id)];
      if (v && /br\.gov\.bcb\.pix/i.test(v)) { acc = tlv(v); break; }
    }
    var extra = top['62'] ? tlv(top['62']) : {};
    return {
      recebedor: top['59'] || '',
      cidade: top['60'] || '',
      valor: top['54'] || '',
      chave: acc ? (acc['01'] || '') : '',
      descricao: acc ? (acc['02'] || '') : '',
      url: acc && acc['25'] ? acc['25'] : '',
      txid: extra['05'] || '',
      dinamico: top['01'] === '12' || !!(acc && acc['25'])
    };
  }

  global.FarolQR = { scan: scan, parsePix: parsePix };
})(typeof window !== 'undefined' ? window : globalThis);
