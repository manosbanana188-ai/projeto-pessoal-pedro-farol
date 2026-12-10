/*
 * Farol — motor de regras
 * Recebe o resultado do FarolParser e devolve veredito, pontuação e indicadores com evidência.
 * Heurístico: serve para triagem, não substitui análise humana.
 */
(function (global) {
  'use strict';

  // ---------- configuração ----------
  var THRESHOLDS = { phishing: 55, suspeito: 25 };

  var BRANDS = [
    { name: 'Microsoft', keys: ['microsoft', 'office365', 'onedrive', 'sharepoint', 'outlook'], domains: ['microsoft.com', 'office.com', 'office365.com', 'microsoftonline.com', 'microsoft365.com', 'sharepoint.com', 'outlook.com', 'live.com', 'hotmail.com', 'onedrive.com', 'azure.com'] },
    { name: 'Google', keys: ['google', 'gmail'], domains: ['google.com', 'google.com.br', 'gmail.com', 'googlemail.com', 'youtube.com', 'gstatic.com'] },
    { name: 'Apple', keys: ['apple', 'appleid', 'icloud'], domains: ['apple.com', 'icloud.com', 'me.com'], tokenOnly: true },
    { name: 'Amazon', keys: ['amazon'], domains: ['amazon.com', 'amazon.com.br', 'amazonses.com', 'amazonaws.com'] },
    { name: 'PayPal', keys: ['paypal'], domains: ['paypal.com', 'paypal.com.br'] },
    { name: 'Netflix', keys: ['netflix'], domains: ['netflix.com'] },
    { name: 'LinkedIn', keys: ['linkedin'], domains: ['linkedin.com'] },
    { name: 'DocuSign', keys: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
    { name: 'Adobe', keys: ['adobe'], domains: ['adobe.com'] },
    { name: 'Dropbox', keys: ['dropbox'], domains: ['dropbox.com'] },
    { name: 'Meta', keys: ['facebook', 'instagram', 'whatsapp'], domains: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com'] },
    { name: 'DHL', keys: ['dhl'], domains: ['dhl.com', 'dhl.com.br'], tokenOnly: true },
    { name: 'Itaú', keys: ['itau'], domains: ['itau.com.br', 'itau.com'], tokenOnly: true },
    { name: 'Bradesco', keys: ['bradesco'], domains: ['bradesco.com.br', 'bradesco.com'] },
    { name: 'Santander', keys: ['santander'], domains: ['santander.com.br', 'santander.com'] },
    { name: 'Nubank', keys: ['nubank'], domains: ['nubank.com.br', 'nu.com.br'] },
    { name: 'Caixa', keys: ['caixa', 'caixaeconomica'], domains: ['caixa.gov.br'], tokenOnly: true },
    { name: 'Banco do Brasil', keys: ['bancodobrasil'], domains: ['bb.com.br'] },
    { name: 'Correios', keys: ['correios'], domains: ['correios.com.br'] },
    { name: 'Receita Federal / gov.br', keys: ['receitafederal', 'govbr'], domains: ['gov.br'] },
    { name: 'Mercado Livre', keys: ['mercadolivre', 'mercadopago'], domains: ['mercadolivre.com.br', 'mercadopago.com.br', 'mercadolibre.com'] },
    { name: 'Serasa', keys: ['serasa'], domains: ['serasa.com.br', 'serasaexperian.com.br'] },
    { name: 'Banco Inter', keys: ['bancointer'], domains: ['bancointer.com.br', 'inter.co'] },
    { name: 'C6 Bank', keys: ['c6bank'], domains: ['c6bank.com.br'] },
    { name: 'PicPay', keys: ['picpay'], domains: ['picpay.com'] },
    { name: 'PagBank / PagSeguro', keys: ['pagbank', 'pagseguro'], domains: ['pagbank.com.br', 'pagseguro.uol.com.br', 'pagseguro.com.br'] },
    { name: 'Sicredi', keys: ['sicredi'], domains: ['sicredi.com.br'] },
    { name: 'Sicoob', keys: ['sicoob'], domains: ['sicoob.com.br'] },
    { name: 'Magalu', keys: ['magazineluiza', 'magalu'], domains: ['magazineluiza.com.br', 'magalu.com', 'magalu.com.br'] },
    { name: 'Americanas', keys: ['americanas'], domains: ['americanas.com.br'] },
    { name: 'Casas Bahia', keys: ['casasbahia'], domains: ['casasbahia.com.br'] },
    { name: 'Shopee', keys: ['shopee'], domains: ['shopee.com.br', 'shopee.com'] },
    { name: 'iFood', keys: ['ifood'], domains: ['ifood.com.br'] },
    { name: 'Drogasil / Droga Raia', keys: ['drogasil', 'drogaraia'], domains: ['drogasil.com.br', 'drogaraia.com.br'] },
    { name: 'Detran', keys: ['detran'], domains: ['gov.br'] },
    { name: 'INSS', keys: ['meuinss', 'inss'], domains: ['gov.br'], tokenOnly: true },
    { name: 'Vivo', keys: ['vivo'], domains: ['vivo.com.br', 'telefonica.com.br'], tokenOnly: true },
    { name: 'Claro', keys: ['claro'], domains: ['claro.com.br'], tokenOnly: true },
    { name: 'Sem Parar', keys: ['semparar'], domains: ['semparar.com.br'] }
  ];

  var FREEMAIL = ['gmail.com', 'googlemail.com', 'hotmail.com', 'outlook.com', 'live.com', 'yahoo.com', 'yahoo.com.br',
    'icloud.com', 'me.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'mail.com', 'uol.com.br', 'bol.com.br',
    'terra.com.br', 'zoho.com', 'yandex.com', 'yandex.ru', 'tutanota.com'];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rebrand.ly', 'ow.ly', 'encurtador.com.br',
    'shorturl.at', 'rb.gy', 'tiny.cc', 's.id', 'buff.ly', 'goo.su', 'bitly.com', 'short.io', 'lnkd.in', 'v.gd', 'qrco.de'];

  var FREE_HOSTING = ['web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'glitch.me',
    'github.io', 'blogspot.com', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'r2.dev', 'ngrok.io', 'ngrok-free.app',
    'herokuapp.com', 'onrender.com', 'replit.app', 'webflow.io', 'square.site', 'forms.gle', 'ipfs.io', 'dweb.link',
    'translate.goog', 'azurewebsites.net', 'onmicrosoft.com', 'codeanyapp.com', 'surge.sh'];

  var SUSPICIOUS_TLDS = ['zip', 'mov', 'top', 'xyz', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'rest',
    'icu', 'cyou', 'sbs', 'cfd', 'buzz', 'monster', 'quest', 'lol', 'shop', 'live'];

  var MULTI_SUFFIX = ['com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'mil.br', 'art.br', 'blog.br', 'eco.br', 'ind.br',
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'co.jp', 'com.ar', 'com.mx', 'co.in', 'com.pt', 'com.co',
    'co.za', 'com.tr', 'com.cn'];

  var DANGEROUS_EXT = ['exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'ps1',
    'msi', 'msp', 'jar', 'lnk', 'iso', 'img', 'vhd', 'vhdx', 'one', 'cpl', 'reg', 'dll', 'xll', 'appx', 'msix', 'apk',
    'chm', 'url', 'library-ms', 'search-ms', 'svgz'];
  var MACRO_EXT = ['docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'sldm'];
  var HTML_EXT = ['html', 'htm', 'shtml', 'xhtml', 'svg', 'mht', 'mhtml'];
  var ARCHIVE_EXT = ['zip', 'rar', '7z', 'gz', 'tgz', 'tar', 'ace', 'cab', 'arj', 'xz', 'bz2', 'z'];

  var KEYWORDS = {
    urgencia: ['urgente', 'imediatamente', 'em 24 horas', 'em 48 horas', 'ultimo aviso', 'ultima chance', 'sera bloquead',
      'sera suspens', 'sera cancelad', 'sera excluid', 'expira hoje', 'prazo final', 'acao necessaria', 'acao imediata',
      'urgent', 'immediately', 'final notice', 'expires today', 'action required', 'within 24 hours'],
    credenciais: ['senha', 'confirme seus dados', 'atualize seus dados', 'atualizar cadastro', 'atualize seu cadastro',
      'verifique sua conta', 'validar sua conta', 'valide sua conta', 'codigo de seguranca', 'dados bancarios',
      'password', 'verify your account', 'confirm your identity', 'reset your password', 'login credentials'],
    pagamento: ['fatura', 'boleto', 'pagamento pendente', 'pix', 'transferencia', 'nota fiscal', 'reembolso', 'cobranca',
      'debito em aberto', 'invoice', 'wire transfer', 'refund', 'gift card', 'cartao presente', 'restituicao'],
    ameaca: ['bloqueio', 'bloqueada', 'bloqueado', 'suspensa', 'suspenso', 'desativad', 'acesso incomum',
      'atividade suspeita', 'tentativa de acesso', 'unusual activity', 'suspended', 'locked', 'protesto', 'negativad']
  };

  var GROUP_LABEL = { urgencia: 'urgência', credenciais: 'credenciais', pagamento: 'pagamento', ameaca: 'ameaça' };

  var ROLE_WORDS = ['suporte', 'seguranca', 'financeiro', 'helpdesk', 'help desk', 'administrador', 'admin', 'ti ',
    'tecnologia', 'rh', 'recursos humanos', 'diretoria', 'ceo', 'presidente', 'support', 'security', 'billing', 'it team'];

  // ---------- utilidades ----------
  function norm(s) {
    return (s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
  }

  function endsWithDomain(host, domain) {
    return host === domain || host.slice(-(domain.length + 1)) === '.' + domain;
  }

  function inList(host, list) {
    for (var i = 0; i < list.length; i++) if (endsWithDomain(host, list[i])) return list[i];
    return null;
  }

  function registrable(host) {
    if (!host) return '';
    host = host.toLowerCase().replace(/\.$/, '');
    if (isIp(host)) return host;
    var labels = host.split('.');
    if (labels.length <= 2) return host;
    var lastTwo = labels.slice(-2).join('.');
    if (MULTI_SUFFIX.indexOf(lastTwo) !== -1) return labels.slice(-3).join('.');
    return lastTwo;
  }

  function mainLabel(regDomain) {
    var labels = regDomain.split('.');
    var lastTwo = labels.slice(-2).join('.');
    if (MULTI_SUFFIX.indexOf(lastTwo) !== -1 && labels.length >= 3) return labels[labels.length - 3];
    return labels[0];
  }

  function isIp(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host) && host.indexOf(':') !== -1;
  }

  function tld(host) {
    var parts = host.split('.');
    return parts[parts.length - 1];
  }

  function extractAddress(value) {
    if (!value) return { name: '', address: '', domain: '' };
    value = value.slice(0, 2000); // limita entrada para as regex não degradarem em cabeçalhos gigantes
    var first = value;
    // pega o primeiro endereço de uma lista, respeitando aspas
    var inQ = false, depth = 0;
    for (var i = 0; i < value.length; i++) {
      var c = value[i];
      if (c === '"') inQ = !inQ;
      else if (c === '<') depth++;
      else if (c === '>') depth--;
      else if (c === ',' && !inQ && depth <= 0) { first = value.slice(0, i); break; }
    }
    var m = /^(.*)<([^>]+)>\s*$/.exec(first.trim());
    var name = '', address = '';
    if (m) {
      name = m[1].trim().replace(/^"|"$/g, '').trim();
      address = m[2].trim();
    } else {
      address = first.trim().replace(/^<|>$/g, '');
      var paren = /\(([^)]*)\)/.exec(address);
      if (paren) {
        name = paren[1];
        address = address.replace(/\([^)]*\)/, '').trim();
      }
    }
    var at = address.lastIndexOf('@');
    var domain = at !== -1 ? address.slice(at + 1).toLowerCase().replace(/[>\s]/g, '') : '';
    return { name: name, address: address, domain: domain };
  }

  function levenshtein(a, b) {
    if (Math.abs(a.length - b.length) > 2) return 99;
    var prev = [], cur = [];
    for (var j = 0; j <= b.length; j++) prev[j] = j;
    for (var i = 1; i <= a.length; i++) {
      cur = [i];
      for (var k = 1; k <= b.length; k++) {
        cur[k] = Math.min(prev[k] + 1, cur[k - 1] + 1, prev[k - 1] + (a[i - 1] === b[k - 1] ? 0 : 1));
      }
      prev = cur;
    }
    return prev[b.length];
  }

  // troca de caracteres usada em domínios falsos: micros0ft, paypa1, rnicrosoft...
  function skeleton(label) {
    return label.toLowerCase()
      .replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd')
      .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a')
      .replace(/5/g, 's').replace(/7/g, 't').replace(/8/g, 'b').replace(/\$/g, 's')
      .replace(/[-_.]/g, '');
  }

  function plain(label) {
    return label.toLowerCase().replace(/[-_.]/g, '');
  }

  // Verifica se um host imita uma marca. Retorna {brand, kind} ou null.
  // Domínios da organização de quem analisa (configurados na tela). Viram "marcas" protegidas.
  var ORG = [];

  function normalizeDomain(d) {
    d = String(d || '').trim().toLowerCase()
      .replace(/^[a-z]+:\/\//, '').replace(/^www\./, '').replace(/[\/?#:].*$/, '').replace(/\.$/, '');
    return /^([a-z0-9-]+\.)+[a-z]{2,}$/.test(d) ? registrable(d) : '';
  }

  function setOrgDomains(list) {
    var seen = {};
    ORG = (list || []).map(normalizeDomain).filter(function (d) {
      if (!d || seen[d]) return false;
      seen[d] = true;
      return true;
    }).slice(0, 20).map(function (d) {
      var label = plain(mainLabel(d));
      return { name: d, keys: [label], domains: [d], org: true, tokenOnly: label.length < 5 };
    });
    return ORG.map(function (b) { return b.name; });
  }

  function allBrands() {
    return ORG.concat(BRANDS);
  }

  function brandLookalike(host) {
    if (!host || isIp(host)) return null;
    host = host.toLowerCase();
    var BR = allBrands();
    for (var b = 0; b < BR.length; b++) {
      if (inList(host, BR[b].domains)) return null; // é oficial
    }
    var reg = registrable(host);
    var sub = host.slice(0, host.length - reg.length).replace(/\.$/, '');
    var label = mainLabel(reg);
    var tokens = (label + '.' + sub).split(/[-_.]/).filter(Boolean);
    var plainHost = plain(label + sub);
    var skelHost = skeleton(label + sub);

    for (var i = 0; i < BR.length; i++) {
      var brand = BR[i];
      for (var k = 0; k < brand.keys.length; k++) {
        var key = brand.keys[k];
        var tokenHit = tokens.some(function (t) { return t === key || skeleton(t) === key; });
        if (brand.tokenOnly && key.length < 8) {
          if (tokenHit) return { brand: brand.name, org: !!brand.org, kind: tokens.indexOf(key) !== -1 ? 'nome' : 'troca' };
          continue;
        }
        if (plainHost.indexOf(key) !== -1) return { brand: brand.name, org: !!brand.org, kind: 'nome' };
        if (skelHost.indexOf(key) !== -1) return { brand: brand.name, org: !!brand.org, kind: 'troca' };
        if (key.length >= 6) {
          for (var t = 0; t < tokens.length; t++) {
            var d = levenshtein(tokens[t], key);
            if (d > 0 && d <= (key.length >= 8 ? 2 : 1)) return { brand: brand.name, org: !!brand.org, kind: 'digitacao' };
          }
        }
      }
    }
    return null;
  }

  // Sites populares (js/sites.js): só imitação por hífen, troca de caracteres ou erro de digitação.
  var SITE_INDEX = null;
  function siteIndex() {
    if (SITE_INDEX) return SITE_INDEX;
    SITE_INDEX = { byLabel: {}, all: [] };
    (global.FarolSites || []).forEach(function (s) {
      SITE_INDEX.byLabel[s.k] = s.d;
      SITE_INDEX.all.push(s);
    });
    return SITE_INDEX;
  }

  function siteLookalike(host) {
    var idx = siteIndex();
    if (!idx.all.length || !host || isIp(host)) return null;
    var reg = registrable(host.toLowerCase());
    for (var i = 0; i < idx.all.length; i++) if (idx.all[i].d.indexOf(reg) !== -1) return null; // é o próprio site
    var label = mainLabel(reg);
    var p = plain(label), sk = skeleton(label);
    if (idx.byLabel[label]) return null; // mesmo nome em outra extensão (.com.br, .net): sem como afirmar
    if (p !== label && idx.byLabel[p]) return { brand: idx.byLabel[p][0], kind: 'hifen', site: true };
    if (sk !== p && idx.byLabel[sk]) return { brand: idx.byLabel[sk][0], kind: 'troca', site: true };
    if (p.length >= 8) {
      for (var j = 0; j < idx.all.length; j++) {
        var k = idx.all[j].k;
        if (k.length >= 8 && Math.abs(k.length - p.length) <= 1 && levenshtein(p, k) === 1) return { brand: idx.all[j].d[0], kind: 'digitacao', site: true };
      }
    }
    return null;
  }

  function brandInText(text) {
    var BR = allBrands();
    var n = ' ' + norm(text).replace(/[^a-z0-9]+/g, ' ') + ' ';
    var squashed = n.replace(/ /g, '');
    for (var i = 0; i < BR.length; i++) {
      var brand = BR[i];
      for (var k = 0; k < brand.keys.length; k++) {
        var key = brand.keys[k];
        if (brand.tokenOnly || key.length < 6) {
          if (n.indexOf(' ' + key + ' ') !== -1) return brand;
        } else if (squashed.indexOf(key) !== -1) {
          return brand;
        }
      }
      if (n.indexOf(' ' + norm(brand.name).replace(/[^a-z0-9]+/g, ' ').trim() + ' ') !== -1 && brand.name.length >= 5) return brand;
    }
    return null;
  }

  // oficial = domínio da marca que não seja um webmail aberto a qualquer pessoa (ex.: "Microsoft" via hotmail.com não conta)
  function lookalike(host) {
    if (host && (endsWithDomain(String(host).toLowerCase(), 'b.br') || govOfficial(String(host).toLowerCase()))) return null;
    return brandLookalike(host) || siteLookalike(host);
  }

  function isOfficialFor(brand, domain) {
    return !!(domain && inList(domain, brand.domains) && !inList(domain, FREEMAIL));
  }

  function fileExt(name) {
    var m = /\.([a-z0-9-]{1,12})$/i.exec((name || '').trim());
    return m ? m[1].toLowerCase() : '';
  }

  function defang(url) {
    return (url || '')
      .replace(/^http/i, 'hxxp')
      .replace(/^(hxxps?:\/\/)?([^/?#]+)/i, function (_, scheme, host) {
        return (scheme || '') + host.replace(/\./g, '[.]');
      });
  }

  function trunc(s, n) {
    s = String(s || '');
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  // ---------- extração de links ----------
  var URL_IN_TEXT = /\bhttps?:\/\/[^\s<>"'`)\]}]+/gi;
  var DOMAIN_LIKE = /^(?:https?:\/\/)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)/i;

  function parseHtml(html) {
    if (!html || typeof DOMParser === 'undefined') return null;
    // DOMParser cria um documento inerte: scripts não rodam e imagens/recursos não são carregados.
    return new DOMParser().parseFromString(html, 'text/html');
  }

  function collectLinks(msg, doc) {
    var links = [];
    var seen = {};
    function add(href, text, source) {
      href = (href || '').trim();
      if (!href || href.charAt(0) === '#') return;
      if (/^(mailto|tel|cid):/i.test(href)) return;
      var key = href + '|' + text;
      if (seen[key]) return;
      seen[key] = true;
      if (links.length < 500) links.push({ href: href, text: text || '', source: source });
    }
    if (doc) {
      var anchors = doc.querySelectorAll('a[href], area[href]');
      for (var i = 0; i < anchors.length && i < 1000; i++) {
        add(anchors[i].getAttribute('href'), trunc((anchors[i].textContent || '').replace(/\s+/g, ' ').trim(), 200), 'html');
      }
    }
    var textSrc = (msg.text || '').slice(0, 1000000);
    var m;
    URL_IN_TEXT.lastIndex = 0;
    while ((m = URL_IN_TEXT.exec(textSrc)) && links.length < 500) {
      add(m[0].replace(/[.,;:!?]+$/, ''), '', 'texto');
    }
    return links;
  }

  // ---------- vocabulário de links ----------
  var GOV_OFFICIAL = ['gov.br', 'jus.br', 'leg.br', 'mp.br', 'mil.br', 'def.br', 'tc.br'];
  var GOV_STRONG = ['receitafederal', 'inss', 'fgts', 'detran', 'cnpj', 'simei', 'dasn', 'irpf', 'governo',
    'sefaz', 'pasep', 'empreendedor', 'simplesnacional', 'prefeitura', 'tribunal', 'ministerio', 'previdencia',
    'bolsafamilia', 'cadunico', 'restituicao', 'denatran', 'senatran', 'poupatempo', 'esocial', 'cnhdigital'];
  // curtos ou ambíguos: só contam como palavra inteira e junto de uma palavra de contexto
  var GOV_SHORT = ['mei', 'cpf', 'cnh', 'gov', 'ipva', 'iptu', 'dpvat', 'enem', 'receita', 'auxilio'];
  var GOV_CONTEXT = ['declarar', 'declaracao', 'nacional', 'central', 'portal', 'oficial', 'consulta', 'consultar',
    'regulariza', 'regularizar', 'regularizacao', 'emitir', 'emissao', 'guia', 'boleto', 'pendencia', 'pendencias',
    'servico', 'servicos', 'cadastro', 'atualiza', 'atualizar', 'federal', 'debito', 'debitos', 'multa', 'multas'];
  var GOV_FILLER = ['meu', 'minha', 'seu', 'sua', 'do', 'da', 'de', 'online', 'digital', 'br', 'brasil', 'app', 'www'];
  var BAIT_DOMAIN = ['login', 'signin', 'logon', 'verify', 'verifica', 'verificacao', 'secure', 'account', 'conta',
    'acesso', 'atualiza', 'atualizacao', 'atualizar', 'confirma', 'confirmar', 'validacao', 'validar', 'valida',
    'suporte', 'support', 'desbloqueio', 'desbloquear', 'premio', 'premiado', 'regulariza', 'regularizar', 'pendencia',
    'bloqueio', 'recuperar', 'recupera', 'senha', 'password', 'token', 'wallet', 'carteira', 'bonus', 'resgate',
    'resgatar', 'segundavia', 'cobranca', 'fatura', 'reembolso', 'sorteio', 'brinde', 'ganhador', 'promocao'];
  var PATH_LOGIN = /(^|[\/_.-])(login|signin|sign-in|logon|log-in|verify|verificar|verificacao|validar|validacao|account|conta|senha|password|passwd|wp-login|wp-admin|webscr|cmd=_login|auth|sso|update|atualizar|atualizacao|confirmar|desbloquear|resgatar)([\/_.?=-]|$)/i;
  var TRACK_HOST = /^(click|clicks|links?|track|trk|email|e|go|r|l|t|ct|url\d*|emails?)\./i;
  var TRACK_PATH = /^\/(click|c|ls\/click|track|tracking|r|redirect|out|wf\/click|ss\/c)\b/i;
  var ESP = ['mailerweb.com.br', 'sendgrid.net', 'list-manage.com', 'mailchimp.com', 'rdstation.com.br', 'rdstation.com',
    'mktoweb.com', 'hubspotlinks.com', 'hs-sites.com', 'exct.net', 'exacttarget.com', 'mandrillapp.com', 'mailgun.org',
    'sparkpostmail.com', 'sendinblue.com', 'brevo.com', 'sendibt3.com', 'beenvia.net', 'constantcontact.com', 'awstrack.me',
    'createsend.com', 'cmail19.com', 'mlsend.com', 'egoiapp.com', 'dinamize.com', 'emktsender.net', 'mailee.me', 'akna.com.br'];
  var REDIRECT_PARAMS = /^(url|u|redirect|redirect_uri|redirect_url|redir|target|dest|destination|next|continue|goto|to|link|out|r|q|returnurl|return|ref)$/i;

  function govOfficial(host) {
    return GOV_OFFICIAL.some(function (d) { return endsWithDomain(host, d); });
  }

  function hostWords(host) {
    var reg = registrable(host);
    var sub = host.slice(0, host.length - reg.length).replace(/\.$/, '');
    return norm(mainLabel(reg) + ' ' + sub.replace(/\./g, ' ')).replace(/[^a-z0-9 ]+/g, '');
  }

  // Domínio com cara de serviço público que não está em gov.br
  function govLookalike(host) {
    if (!host || isIp(host) || govOfficial(host)) return null;
    var reg = registrable(host);
    var sub = host.slice(0, host.length - reg.length).replace(/\.$/, '');
    var parts = norm(mainLabel(reg) + '.' + sub).split(/[.\-_]+/).filter(Boolean);
    var squashed = parts.join('');
    var strong = GOV_STRONG.filter(function (k) { return squashed.indexOf(k) !== -1; });
    var ctx = GOV_CONTEXT.filter(function (k) { return squashed.indexOf(k) !== -1; });
    ctx = ctx.filter(function (k) { return !ctx.some(function (o) { return o !== k && o.indexOf(k) !== -1; }); });
    var short = [];
    var strip = GOV_CONTEXT.concat(GOV_FILLER).sort(function (x, y) { return y.length - x.length; });
    parts.forEach(function (p) {
      var rest = p;
      strip.forEach(function (w) { rest = rest.split(w).join(' '); });
      rest.split(' ').filter(Boolean).forEach(function (frag) {
        if (GOV_SHORT.indexOf(frag) !== -1 && short.indexOf(frag) === -1) short.push(frag);
      });
    });
    if (strong.length) return strong.concat(short, ctx).slice(0, 4);
    if (short.length && ctx.length) return short.concat(ctx).slice(0, 4);
    return null;
  }

  function baitWords(host) {
    var squashed = hostWords(host).replace(/ /g, '');
    return BAIT_DOMAIN.filter(function (k) { return squashed.indexOf(k) !== -1; }).slice(0, 3);
  }

  function isOfficialHost(host) {
    if (endsWithDomain(host, 'b.br')) return true; // categoria do Registro.br exclusiva de bancos
    var BR = allBrands();
    for (var i = 0; i < BR.length; i++) if (inList(host, BR[i].domains) && !inList(host, FREEMAIL)) return true;
    return govOfficial(host);
  }

  function safeB64(s) {
    var t = s.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    if (t.length < 12 || t.length > 4000 || /[^A-Za-z0-9+/]/.test(t)) return '';
    while (t.length % 4) t += '=';
    try {
      var bin = atob(t);
      var printable = 0;
      for (var i = 0; i < bin.length; i++) {
        var c = bin.charCodeAt(i);
        if (c >= 32 && c < 127) printable++;
      }
      if (printable / bin.length < 0.9) return '';
      return bin;
    } catch (e) {
      return '';
    }
  }

  function safeDecodeURI(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  // Procura URLs e textos escondidos (parâmetros de redirecionamento, base64 no caminho)
  function findHidden(url) {
    var out = { urls: [], texts: [] };
    function take(raw, how) {
      if (!raw) return;
      var v = safeDecodeURI(raw).trim();
      var m = /^(https?:\/\/[^\s|"'<>]+)/i.exec(v);
      if (m) { out.urls.push({ url: m[1], how: how }); return; }
      if (/^(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+\//i.test(v)) { out.urls.push({ url: 'http://' + v.split(/[\s|]/)[0], how: how }); return; }
      var dec = safeB64(v);
      if (dec) {
        var m2 = /(https?:\/\/[^\s|"'<>]+)/i.exec(dec);
        if (m2) out.urls.push({ url: m2[1], how: 'base64' });
        out.texts.push(dec.slice(0, 200));
      }
    }
    url.searchParams.forEach(function (val, key) {
      if (REDIRECT_PARAMS.test(key) || /^https?%3a|^https?:/i.test(val) || val.length >= 16) take(val, 'parâmetro ' + key);
    });
    url.pathname.split(/[\/:]/).forEach(function (seg) {
      if (seg.length >= 16) take(seg, 'caminho');
    });
    return out;
  }

  function analyzeLink(link, depth) {
    depth = depth || 0;
    var flags = [];
    function flag(id, w, level, label) { flags.push({ id: id, w: w, level: level, label: label }); }
    var href = link.href;
    var lower = href.toLowerCase();
    if (/^(javascript|data|vbscript):/i.test(lower)) {
      flag('link-script', 22, 'alto', 'Link executa código ou embute conteúdo (' + lower.split(':')[0] + ':)');
      link.host = '';
      return flags;
    }
    var url;
    try {
      url = new URL(href);
    } catch (e) {
      return flags;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return flags;
    var host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (depth === 0) {
      link.host = host;
      link.reg = registrable(host);
      link.https = url.protocol === 'https:';
    }
    var reg = registrable(host);
    var label = mainLabel(reg);
    var official = isOfficialHost(host);

    // --- destino e identidade do domínio
    if (isIp(host)) flag('link-ip', 18, 'alto', 'Link aponta direto para um endereço IP');
    var authority = href.split('//')[1] ? href.split('//')[1].split(/[/?#]/)[0] : '';
    if (/@/.test(authority)) flag('link-at', 15, 'alto', 'Endereço com "@" que esconde o destino real');
    if (/[^\x00-\x7f]/.test(authority) || host.indexOf('xn--') !== -1) flag('link-puny', 12, 'medio', 'Domínio internacionalizado (pode imitar letras de outro alfabeto)');
    var look = lookalike(host);
    if (look) flag('link-brand', look.org ? 30 : 22, 'alto', look.org ? 'Link imita o domínio da sua organização (' + look.brand + ')' : (look.site ? 'Link imita ' + look.brand : 'Link usa o nome de ' + look.brand + ' em domínio não oficial'));
    var gov = govLookalike(host);
    if (gov && !look) flag('link-gov', 20, 'alto', 'Domínio com cara de serviço público (' + gov.join(', ') + ') fora do gov.br');
    if (!official && !gov && !look) {
      var bait = baitWords(host);
      if (bait.length) flag('link-bait-domain', 8, 'medio', 'Domínio com palavras de isca (' + bait.join(', ') + ')');
    }
    var short = inList(host, SHORTENERS);
    if (short) flag('link-short', 10, 'medio', 'Encurtador de link esconde o destino (' + short + ')');
    var free = inList(host, FREE_HOSTING);
    if (free) flag('link-freehost', 10, 'medio', 'Hospedagem gratuita, comum em páginas falsas (' + free + ')');
    if (!isIp(host) && SUSPICIOUS_TLDS.indexOf(tld(host)) !== -1) flag('link-tld', 7, 'medio', 'Extensão de domínio muito usada em golpes (.' + tld(host) + ')');
    if (url.port && url.port !== '80' && url.port !== '443') flag('link-port', 8, 'medio', 'Porta fora do padrão (:' + url.port + ')');

    // --- estrutura fora do padrão
    if (!isIp(host) && !official) {
      var subLevels = host.split('.').length - reg.split('.').length;
      if (subLevels >= 3) flag('link-subdomains', 3, 'baixo', 'Muitos subdomínios (' + subLevels + ' níveis antes de ' + reg + ')');
      if (label.length >= 20) flag('link-long-label', 3, 'baixo', 'Nome de domínio muito longo (' + label.length + ' caracteres)');
      if ((label.match(/-/g) || []).length >= 2) flag('link-hyphens', 3, 'baixo', 'Domínio com vários hífens (' + label + ')');
      if (/[a-z]/.test(label) && /\d/.test(label) && !look) flag('link-digits', 2, 'baixo', 'Domínio mistura letras e números (' + label + ')');
    }
    if (!official && PATH_LOGIN.test(url.pathname + url.search)) flag('link-path-login', 6, 'medio', 'Caminho do link fala em login, conta ou senha');
    var ext = fileExt(url.pathname);
    if (DANGEROUS_EXT.indexOf(ext) !== -1 || MACRO_EXT.indexOf(ext) !== -1 || ARCHIVE_EXT.indexOf(ext) !== -1 || ext === 'html' || ext === 'htm') {
      flag('link-file', 12, 'medio', 'Link baixa um arquivo .' + ext);
    }
    if (url.protocol === 'http:') flag('link-http', 3, 'baixo', 'Link sem HTTPS (conexão sem criptografia)');

    if (depth === 0) {
      if (href.length > 250) flag('link-long', 2, 'baixo', 'URL muito longa (' + href.length + ' caracteres)');
      if ((href.match(/%[0-9a-f]{2}/gi) || []).length > 15 || /%25[0-9a-f]{2}/i.test(href)) flag('link-encoded', 2, 'baixo', 'URL com muita codificação (%xx)');
      if (/[a-z0-9._%+-]+(@|%40)[a-z0-9.-]+\.[a-z]{2,}/i.test(url.search + url.pathname)) flag('link-email-param', 2, 'baixo', 'URL carrega um endereço de e-mail (rastreio individual)');

      // texto mostra um domínio e leva a outro
      if (link.text) {
        var shown = DOMAIN_LIKE.exec(link.text.trim());
        if (shown) {
          var shownReg = registrable(shown[1].toLowerCase());
          if (shownReg && reg && shownReg !== reg) flag('link-mismatch', 22, 'alto', 'Texto mostra ' + shownReg + ', mas o link leva para ' + reg);
        }
        if (/\b(do not click|don'?t click|nao clique|não clique)\b/i.test(link.text)) flag('link-honeypot', 3, 'baixo', 'Link-armadilha para robôs (honeypot), típico de envio em massa');
      }

      // rastreamento e plataformas de envio (contexto, sem pontos)
      var esp = inList(host, ESP);
      if (esp) flag('link-esp', 0, 'info', 'Plataforma de e-mail em massa (' + esp + ')');
      else if (TRACK_HOST.test(host) || TRACK_PATH.test(url.pathname)) flag('link-tracking', 0, 'info', 'Link de rastreamento de cliques');

      // destino escondido (redirecionador, base64)
      var hidden = findHidden(url);
      link.decoded = hidden.texts.slice(0, 3);
      if (hidden.texts.length) {
        flag('link-b64', 2, 'baixo', 'URL carrega dados codificados (base64)');
        if (hidden.texts.some(function (t) { return /honeypot/i.test(t); }) && !flags.some(function (f) { return f.id === 'link-honeypot'; })) {
          flag('link-honeypot', 3, 'baixo', 'Link-armadilha para robôs (honeypot), típico de envio em massa');
        }
      }
      var finals = hidden.urls.filter(function (h) {
        try { return registrable(new URL(h.url).hostname.toLowerCase()) !== reg; } catch (e) { return false; }
      });
      if (finals.length) {
        link.finalUrl = finals[0].url;
        link.finalHow = finals[0].how;
        var finalReg = registrable(new URL(finals[0].url).hostname.toLowerCase());
        var nested = analyzeLink({ href: finals[0].url, text: '' }, depth + 1);
        flag('link-redirect', nested.length ? 6 : 4, nested.length ? 'medio' : 'baixo', 'Redirecionador esconde o destino real (' + reg + ' → ' + finalReg + ')');
        nested.forEach(function (f) {
          var same = flags.some(function (x) { return x.id === f.id && x.label === f.label; });
          if (same) return;
          flags.push({ id: f.id + ':destino', w: f.w, level: f.level, label: 'Destino final: ' + f.label.charAt(0).toLowerCase() + f.label.slice(1) });
        });
      }
    }
    return flags;
  }

  // ---------- resumo dos links ----------
  function linkStats(links, senderDomain) {
    var senderReg = senderDomain ? registrable(senderDomain) : '';
    var st = { total: 0, https: 0, http: 0, other: 0, external: 0, redirects: 0, flagged: 0, domains: [] };
    var map = {};
    (links || []).forEach(function (l) {
      st.total++;
      if (!l.host) st.other++;
      else if (l.https) st.https++;
      else st.http++;
      if (l.finalUrl) st.redirects++;
      if ((l.flags || []).some(function (f) { return f.level !== 'info' && f.level !== 'ok'; })) st.flagged++;
      var regs = [];
      if (l.reg) regs.push({ reg: l.reg, final: false });
      if (l.finalUrl) {
        try { regs.push({ reg: registrable(new URL(l.finalUrl).hostname.toLowerCase()), final: true }); } catch (e) { /* ignora */ }
      }
      regs.forEach(function (x) {
        var d = map[x.reg];
        if (!d) {
          d = map[x.reg] = {
            reg: x.reg, count: 0, same: !!senderReg && x.reg === senderReg,
            official: isOfficialHost(x.reg), hidden: false, flagged: false
          };
          st.domains.push(d);
        }
        d.count++;
        if (x.final) d.hidden = true;
        if ((l.flags || []).some(function (f) { return f.level === 'alto' || f.level === 'medio'; })) d.flagged = true;
      });
    });
    st.domains.forEach(function (d) { if (!d.same) st.external++; });
    st.domains.sort(function (a, b) { return (b.flagged - a.flagged) || (a.same - b.same) || (b.count - a.count); });
    st.senderReg = senderReg;
    return st;
  }

  // ---------- autenticação ----------
  function parseAuth(msg) {
    var res = { spf: '', dkim: '', dmarc: '', source: '' };
    var ar = msg.getAll('authentication-results').concat(msg.getAll('arc-authentication-results'));
    if (ar.length) {
      var top = ar[0];
      var spf = /\bspf=([a-z]+)/i.exec(top);
      var dkim = /\bdkim=([a-z]+)/i.exec(top);
      var dmarc = /\bdmarc=([a-z]+)/i.exec(top);
      res.spf = spf ? spf[1].toLowerCase() : '';
      res.dkim = dkim ? dkim[1].toLowerCase() : '';
      res.dmarc = dmarc ? dmarc[1].toLowerCase() : '';
      res.source = 'Authentication-Results';
    }
    if (!res.spf) {
      var rs = msg.get('received-spf');
      var m = /^\s*([a-z]+)/i.exec(rs);
      if (m) {
        res.spf = m[1].toLowerCase();
        res.source = res.source || 'Received-SPF';
      }
    }
    return res;
  }

  // ---------- análise principal ----------
  function analyze(msg, extra) {
    extra = extra || {};
    setOrgDomains(extra.orgDomains || []);
    var indicators = [];
    function add(level, weight, title, evidence, id) {
      indicators.push({ id: id || title, level: level, weight: weight, title: title, evidence: evidence || '' });
    }

    var from = extractAddress(msg.get('from'));
    var replyTo = extractAddress(msg.get('reply-to'));
    var returnPath = extractAddress(msg.get('return-path'));
    var sender = extractAddress(msg.get('sender'));
    var fromReg = registrable(from.domain);
    var subject = msg.get('subject');
    var doc = parseHtml(msg.html);
    var bodyText = msg.text || (doc && doc.body ? (doc.body.textContent || '') : '');

    // 1) autenticação
    var auth = parseAuth(msg);
    if (!auth.source) {
      add('info', 5, 'Sem resultado de autenticação (SPF/DKIM/DMARC)',
        'O arquivo não traz Authentication-Results. Exporte o e-mail original com todos os cabeçalhos.', 'auth-missing');
    } else {
      if (auth.spf === 'fail') add('alto', 22, 'SPF falhou', 'spf=fail · o servidor que enviou não é autorizado pelo domínio', 'spf');
      else if (auth.spf === 'softfail') add('medio', 10, 'SPF com falha leve', 'spf=softfail', 'spf');
      else if (auth.spf === 'none' || auth.spf === 'neutral' || auth.spf === 'permerror' || auth.spf === 'temperror') add('baixo', 5, 'SPF sem validação', 'spf=' + auth.spf, 'spf');
      else if (auth.spf === 'pass') add('ok', 0, 'SPF aprovado', 'spf=pass', 'spf');

      if (auth.dkim === 'fail') add('medio', 12, 'Assinatura DKIM inválida', 'dkim=fail · a mensagem pode ter sido alterada', 'dkim');
      else if (auth.dkim === 'none' || !auth.dkim) add('baixo', 4, 'Sem assinatura DKIM', 'dkim=' + (auth.dkim || 'ausente'), 'dkim');
      else if (auth.dkim === 'pass') add('ok', 0, 'DKIM aprovado', 'dkim=pass', 'dkim');

      if (auth.dmarc === 'fail') add('alto', 22, 'DMARC falhou', 'dmarc=fail · o remetente não passou na política do próprio domínio', 'dmarc');
      else if (auth.dmarc === 'none' || !auth.dmarc) add('baixo', 4, 'DMARC sem resultado', 'dmarc=' + (auth.dmarc || 'ausente'), 'dmarc');
      else if (auth.dmarc === 'pass') add('ok', 0, 'DMARC aprovado', 'dmarc=pass', 'dmarc');
    }

    // 2) remetente
    if (!from.address) {
      add('medio', 10, 'Remetente ausente ou ilegível', msg.get('from') || '(sem cabeçalho From)', 'from-missing');
    } else {
      var look = lookalike(from.domain);
      if (look && look.org) {
        add('alto', 50, 'Domínio do remetente imita o da sua organização (' + look.brand + ')', from.domain, 'from-lookalike');
      } else if (look) {
        var titles = {
          nome: 'Domínio do remetente usa o nome de ' + look.brand + ' sem ser oficial',
          troca: 'Domínio do remetente imita ' + look.brand + ' trocando caracteres',
          hifen: 'Domínio do remetente imita ' + look.brand + ' com um hífen a mais',
          digitacao: 'Domínio do remetente é parecido com ' + look.brand + ' (erro de digitação proposital)'
        };
        add('alto', look.kind === 'nome' ? 24 : 30, titles[look.kind], from.domain, 'from-lookalike');
      }
      var fromGov = !look ? govLookalike(from.domain) : null;
      if (fromGov) add('alto', 20, 'Remetente com cara de serviço público (' + fromGov.join(', ') + ') fora do gov.br', from.domain, 'from-gov');
      if (from.domain.indexOf('xn--') !== -1) add('medio', 12, 'Domínio do remetente internacionalizado', from.domain + ' · pode usar letras de outros alfabetos', 'from-puny');

      var nameBrand = from.name ? brandInText(from.name) : null;
      var isFree = inList(from.domain, FREEMAIL);
      if (nameBrand && !isOfficialFor(nameBrand, from.domain)) {
        add('alto', 24, 'Nome de exibição se passa por ' + nameBrand.name,
          '“' + trunc(from.name, 60) + '” enviando de ' + from.domain, 'from-display-brand');
      }
      var addrInName = /([a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,}))/i.exec(from.name || '');
      if (addrInName && registrable(addrInName[2].toLowerCase()) !== fromReg) {
        add('alto', 20, 'Nome de exibição mostra outro endereço',
          'mostra ' + addrInName[1] + ', mas envia de ' + from.address, 'from-display-addr');
      }
      if (isFree && !nameBrand) {
        var nName = ' ' + norm(from.name) + ' ';
        var nWords = ' ' + nName.replace(/[^a-z0-9]+/g, ' ') + ' ';
        var role = ROLE_WORDS.filter(function (r) { return nWords.indexOf(' ' + r.trim() + ' ') !== -1; })[0];
        if (role) add('medio', 12, 'Conta gratuita se apresentando como setor/cargo',
          '“' + trunc(from.name, 60) + '” usando ' + from.domain, 'from-free-role');
      }

      if (replyTo.domain && registrable(replyTo.domain) !== fromReg) {
        var rtFree = inList(replyTo.domain, FREEMAIL);
        add(rtFree ? 'alto' : 'medio', rtFree ? 18 : 14, 'Resposta vai para outro domínio',
          'From: ' + from.domain + ' → Reply-To: ' + replyTo.address, 'reply-to');
        var rtLook = lookalike(replyTo.domain);
        if (rtLook) add('alto', 15, 'Reply-To imita ' + rtLook.brand, replyTo.domain, 'reply-to-look');
      }
      if (returnPath.domain && registrable(returnPath.domain) !== fromReg) {
        add('baixo', 5, 'Return-Path de outro domínio',
          returnPath.domain + ' (comum em plataformas de envio, mas confira)', 'return-path');
      }
      if (sender.domain && registrable(sender.domain) !== fromReg) {
        add('baixo', 4, 'Cabeçalho Sender diferente do From', sender.address, 'sender');
      }
    }

    // 3) estrutura
    var msgId = msg.get('message-id');
    if (!msgId) add('baixo', 4, 'Sem Message-ID', 'servidores legítimos quase sempre incluem', 'msgid');
    if (/^\s*(re|res|fw|fwd|enc|tr)\s*:/i.test(subject) && !msg.get('in-reply-to') && !msg.get('references')) {
      add('baixo', 6, 'Finge ser resposta ou encaminhamento', 'Assunto “' + trunc(subject, 60) + '” sem In-Reply-To/References', 'fake-reply');
    }
    var dateStr = msg.get('date');
    if (dateStr) {
      var d = new Date(dateStr);
      if (!isNaN(d) && d.getTime() - Date.now() > 36 * 3600 * 1000) add('baixo', 4, 'Data no futuro', dateStr, 'date-future');
    }

    // 4) links
    var links = collectLinks(msg, doc).concat((extra.links || []).map(function (l) {
      return { href: l.href, text: l.text || '', source: l.source, origin: l.origin || '' };
    }));
    var linkFlagGroups = {};
    links.forEach(function (link) {
      link.flags = analyzeLink(link);
      link.defanged = defang(link.href);
      link.flags.forEach(function (f) {
        var g = linkFlagGroups[f.id];
        if (!g) {
          linkFlagGroups[f.id] = g = { flag: f, count: 0, example: link };
        }
        g.count++;
      });
    });
    if (fromReg) {
      var unaligned = links.filter(function (l) {
        return l.reg && l.reg !== fromReg && !isOfficialHost(l.host || l.reg) &&
          !l.flags.some(function (f) { return f.id === 'link-esp' || f.id === 'link-tracking'; });
      });
      var regsOut = unaligned.map(function (l) { return l.reg; }).filter(function (r, i, a) { return a.indexOf(r) === i; });
      if (regsOut.length) {
        add('baixo', 3, 'Links levam para fora do domínio do remetente', fromReg + ' → ' + regsOut.slice(0, 3).join(', ') + (regsOut.length > 3 ? '…' : ''), 'link-unaligned');
      }
    }
    var qrLinks = links.filter(function (l) { return l.source === 'qr'; });
    if (qrLinks.length) {
      add('alto', 18, 'Link escondido em QR code (quishing)',
        trunc(qrLinks[0].defanged, 80) + ' · em ' + qrLinks[0].origin + (qrLinks.length > 1 ? '  (+' + (qrLinks.length - 1) + ')' : ''), 'qr-link');
    }
    Object.keys(linkFlagGroups).forEach(function (id) {
      var g = linkFlagGroups[id];
      var ev = (g.example.text ? '“' + trunc(g.example.text, 40) + '” → ' : '') + trunc(g.example.defanged, 90);
      if (g.count > 1) ev += '  (+' + (g.count - 1) + ' link' + (g.count > 2 ? 's' : '') + ')';
      add(g.flag.level, g.flag.w, g.flag.label, ev, id);
    });

    // 5) HTML perigoso
    if (doc) {
      var forms = doc.querySelectorAll('form');
      var pwd = doc.querySelectorAll('input[type="password" i]');
      if (pwd.length) add('alto', 25, 'Campo de senha dentro do e-mail', pwd.length + ' campo(s) de senha no HTML', 'html-password');
      else if (forms.length) {
        var action = forms[0].getAttribute('action') || '(sem action)';
        add('alto', 18, 'Formulário dentro do e-mail', 'envia para ' + trunc(defang(action), 80), 'html-form');
      }
      var active = doc.querySelectorAll('script, iframe, object, embed, frame, frameset');
      if (active.length) {
        add('medio', 10, 'Conteúdo ativo no HTML', active.length + ' elemento(s): ' +
          Array.prototype.slice.call(active, 0, 4).map(function (e) { return '<' + e.tagName.toLowerCase() + '>'; }).join(' '), 'html-active');
      }
      var imgs = Array.prototype.slice.call(doc.querySelectorAll('img[src]')).filter(function (im) { return /^https?:/i.test(im.getAttribute('src') || ''); });
      var pixels = imgs.filter(function (im) {
        var w = im.getAttribute('width'), h = im.getAttribute('height'), src = im.getAttribute('src') || '';
        return (w && h && +w <= 3 && +h <= 3) || /\/(view|open|pixel|track|o)\b|\.gif(\?|$)/i.test(src);
      });
      if (pixels.length) add('baixo', 2, 'Pixel de rastreio: avisa o remetente quando o e-mail é aberto', pixels.length + ' imagem(ns) · ' + trunc(defang(pixels[0].getAttribute('src')), 70), 'html-pixel');
      else if (imgs.length) add('info', 0, 'Imagens remotas carregam do servidor do remetente ao abrir o e-mail', imgs.length + ' imagem(ns) · ' + trunc(defang(imgs[0].getAttribute('src')), 70), 'html-remote-img');
      var refresh = doc.querySelector('meta[http-equiv="refresh" i]');
      if (refresh) add('medio', 10, 'Redirecionamento automático no HTML', trunc(refresh.getAttribute('content'), 80), 'html-refresh');
    }

    // 6) anexos
    var attachments = msg.attachments.map(function (a) {
      var name = a.filename || '';
      var ext = fileExt(name);
      var flags = [];
      var lowerName = name.toLowerCase();
      var dbl = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv)\.[a-z0-9]{2,5}$/i.exec(lowerName);
      if (a.isMessage) flags.push({ id: 'att-msg', level: 'info', label: 'E-mail anexado' });
      else if (DANGEROUS_EXT.indexOf(ext) !== -1) flags.push({ id: 'att-exec', level: 'alto', w: 30, label: 'Arquivo executável/script (.' + ext + ')' });
      else if (MACRO_EXT.indexOf(ext) !== -1) flags.push({ id: 'att-macro', level: 'alto', w: 20, label: 'Documento com macro (.' + ext + ')' });
      else if (HTML_EXT.indexOf(ext) !== -1) flags.push({ id: 'att-html', level: 'alto', w: 22, label: 'Página HTML/SVG anexada (comum para roubar senha)' });
      else if (ARCHIVE_EXT.indexOf(ext) !== -1) flags.push({ id: 'att-archive', level: 'medio', w: 10, label: 'Arquivo compactado (.' + ext + ') pode esconder executável' });
      if (dbl && dbl[0].split('.').pop() !== dbl[1]) flags.push({ id: 'att-double', level: 'alto', w: 20, label: 'Extensão dupla (' + dbl[0] + ')' });
      if (/[\u202e\u202d\u200e\u200f]/.test(name)) flags.push({ id: 'att-rlo', level: 'alto', w: 25, label: 'Nome usa caractere que inverte o texto (RLO)' });
      return {
        filename: name.replace(/[\u202a-\u202e\u2066-\u2069\u200e\u200f]/g, function (c) {
          return '[U+' + c.charCodeAt(0).toString(16).toUpperCase() + ']';
        }),
        contentType: a.contentType,
        size: a.bytes.length,
        bytes: a.bytes,
        isMessage: a.isMessage,
        inline: !!a.contentId && a.disposition !== 'attachment',
        flags: flags
      };
    });
    // anexos HTML: procura formulário/senha dentro deles (lidos como texto inerte)
    attachments.forEach(function (a) {
      if (HTML_EXT.indexOf(fileExt(a.filename)) === -1 && a.contentType !== 'text/html') return;
      if (a.bytes.length > 3000000 || typeof DOMParser === 'undefined') return;
      var adoc = parseHtml(new TextDecoder('utf-8', { fatal: false }).decode(a.bytes));
      if (!adoc) return;
      if (adoc.querySelector('input[type="password" i]')) a.flags.push({ id: 'att-html-pwd', level: 'alto', w: 25, label: 'Anexo HTML pede senha' });
      else if (adoc.querySelector('form')) a.flags.push({ id: 'att-html-form', level: 'alto', w: 15, label: 'Anexo HTML com formulário' });
      if (adoc.querySelector('script')) a.flags.push({ id: 'att-html-script', level: 'medio', w: 8, label: 'Anexo HTML com script' });
    });

    if (msg.attachedMessages && msg.attachedMessages.length) {
      add('info', 0, 'Há ' + msg.attachedMessages.length + ' e-mail(s) anexado(s)',
        'Se este é um relato de usuário, analise o anexo: ' + msg.attachedMessages.map(function (m) { return m.name; }).join(', '), 'attached-msg');
    }

    var attGroups = {};
    attachments.forEach(function (a) {
      a.flags.forEach(function (f) {
        if (!f.w) return;
        var g = attGroups[f.id] = attGroups[f.id] || { f: f, names: [] };
        g.names.push(a.filename);
      });
    });
    Object.keys(attGroups).forEach(function (k) {
      var g = attGroups[k];
      add(g.f.level, g.f.w, g.f.label, g.names.slice(0, 3).join(', ') + (g.names.length > 3 ? ' (+' + (g.names.length - 3) + ')' : ''), k);
    });

    // 6b) rota (cabeçalhos Received)
    var route = global.FarolRoute ? global.FarolRoute.parse(msg) : null;
    if (route) {
      if (route.outOfOrder) add('medio', 8, 'Horários fora de ordem na rota', route.outOfOrder, 'route-order');
      if (route.origin && route.origin.ip) {
        add('info', 0, 'Origem provável do envio', route.origin.ip + (route.origin.host ? ' (' + route.origin.host + ')' : ''), 'route-origin');
      }
    }

    // 7) linguagem de engenharia social
    var haystack = ' ' + norm(subject + ' \n ' + bodyText.slice(0, 200000)).replace(/\s+/g, ' ') + ' ';
    var hitGroups = [];
    var hitTerms = [];
    Object.keys(KEYWORDS).forEach(function (group) {
      var terms = KEYWORDS[group].filter(function (t) {
        if (t.length <= 4) return haystack.indexOf(' ' + t + ' ') !== -1 || haystack.indexOf(' ' + t + ',') !== -1 || haystack.indexOf(' ' + t + '.') !== -1;
        return haystack.indexOf(t) !== -1;
      });
      if (terms.length) {
        hitGroups.push(GROUP_LABEL[group]);
        hitTerms = hitTerms.concat(terms.slice(0, 2).map(function (t) {
          // mostra a palavra inteira encontrada ("sera bloquead" -> "sera bloqueada")
          var i = haystack.indexOf(t);
          var end = i + t.length;
          while (end < haystack.length && /[a-z0-9]/.test(haystack[end])) end++;
          return haystack.slice(i, end).trim();
        }));
      }
    });
    if (hitGroups.length) {
      var wKw = hitGroups.length >= 3 ? 14 : hitGroups.length === 2 ? 9 : 4;
      add(hitGroups.length >= 2 ? 'medio' : 'baixo', wKw, 'Linguagem de pressão (' + hitGroups.join(', ') + ')',
        hitTerms.slice(0, 6).map(function (t) { return '“' + t + '”'; }).join(' · '), 'keywords');
    }

    // ---------- pontuação ----------
    var score = 0;
    indicators.forEach(function (i) { if (i.level !== 'ok') score += i.weight; });
    score = Math.max(0, Math.min(100, Math.round(score)));
    var verdict = score >= THRESHOLDS.phishing ? 'phishing' : score >= THRESHOLDS.suspeito ? 'suspeito' : 'seguro';

    var techniques = {};
    if (global.FarolMitre) {
      indicators.forEach(function (i) {
        // falta de SPF/DKIM/DMARC não é, sozinha, evidência de falsificação
        var weakAuth = (i.id === 'spf' || i.id === 'dmarc' || i.id === 'dkim') && i.level === 'baixo';
        i.mitre = weakAuth ? [] : global.FarolMitre.forIndicator(i.id);
        if (i.level !== 'ok') i.mitre.forEach(function (t) { techniques[t.id] = t; });
      });
    }

    var order = { alto: 0, medio: 1, baixo: 2, info: 3, ok: 4 };
    indicators.sort(function (a, b) { return order[a.level] - order[b.level] || b.weight - a.weight; });

    return {
      score: score,
      route: route,
      linkStats: linkStats(links, from.domain),
      techniques: Object.keys(techniques).sort().map(function (k) { return techniques[k]; }),
      verdict: verdict,
      indicators: indicators,
      auth: auth,
      summary: {
        subject: subject,
        from: from,
        replyTo: replyTo,
        returnPath: returnPath,
        to: msg.get('to'),
        cc: msg.get('cc'),
        date: dateStr,
        messageId: msgId,
        xMailer: msg.get('x-mailer') || msg.get('user-agent')
      },
      links: links,
      attachments: attachments,
      bodyText: bodyText,
      warnings: msg.warnings
    };
  }

  /*
   * Análise de um arquivo que não é e-mail: imagem com QR code ou PDF.
   * Só há links para julgar, então o veredito vem do pior alerta encontrado:
   * qualquer alerta alto = Phishing, qualquer médio = Suspeito.
   */
  function analyzeLinks(links, extra) {
    extra = extra || {};
    setOrgDomains(extra.orgDomains || []);
    var indicators = [];
    function add(level, weight, title, evidence, id) {
      indicators.push({ id: id || title, level: level, weight: weight, title: title, evidence: evidence || '' });
    }
    var list = (links || []).slice(0, 200).map(function (l) {
      return { href: l.href, text: l.text || '', source: l.source, origin: l.origin || '' };
    });
    var groups = {};
    list.forEach(function (link) {
      link.flags = analyzeLink(link);
      link.defanged = defang(link.href);
      link.flags.forEach(function (f) {
        var g = groups[f.id] = groups[f.id] || { flag: f, count: 0, example: link };
        g.count++;
      });
    });
    Object.keys(groups).forEach(function (id) {
      var g = groups[id];
      add(g.flag.level, g.flag.w, g.flag.label, trunc(g.example.defanged, 90) + (g.count > 1 ? '  (+' + (g.count - 1) + ')' : ''), id);
    });
    var hasHigh = indicators.some(function (i) { return i.level === 'alto'; });
    var hasMed = indicators.some(function (i) { return i.level === 'medio'; });
    var score = 0;
    indicators.forEach(function (i) { score += i.weight; });
    score = Math.min(100, score);
    var techniques = {};
    if (global.FarolMitre) indicators.forEach(function (i) {
      i.mitre = global.FarolMitre.forIndicator(i.id);
      i.mitre.forEach(function (t) { techniques[t.id] = t; });
    });
    var order = { alto: 0, medio: 1, baixo: 2, info: 3, ok: 4 };
    indicators.sort(function (a, b) { return order[a.level] - order[b.level] || b.weight - a.weight; });
    return {
      mode: 'arquivo',
      linkStats: linkStats(list, ''),
      score: score,
      verdict: hasHigh ? 'phishing' : hasMed ? 'suspeito' : 'seguro',
      indicators: indicators,
      techniques: Object.keys(techniques).sort().map(function (k) { return techniques[k]; }),
      links: list,
      attachments: [],
      route: null,
      auth: { spf: '', dkim: '', dmarc: '' },
      summary: { subject: '', from: { name: '', address: '', domain: '' }, replyTo: { address: '' }, returnPath: { address: '' }, to: '', date: '', messageId: '' },
      bodyText: '',
      warnings: []
    };
  }

  // Junta achados de fontes externas (consulta online) e recalcula pontuação e veredito
  function addFindings(result, list) {
    (list || []).forEach(function (f) {
      var ind = { id: f.id, level: f.level, weight: f.weight || 0, title: f.title, evidence: f.evidence, source: f.source, link: f.link, online: true };
      ind.mitre = global.FarolMitre && f.level !== 'ok' ? global.FarolMitre.forIndicator(f.id) : [];
      result.indicators.push(ind);
    });
    var techniques = {};
    result.indicators.forEach(function (i) { if (i.level !== 'ok') (i.mitre || []).forEach(function (t) { techniques[t.id] = t; }); });
    result.techniques = Object.keys(techniques).sort().map(function (k) { return techniques[k]; });
    var score = 0;
    result.indicators.forEach(function (i) { if (i.level !== 'ok') score += i.weight || 0; });
    result.score = Math.max(0, Math.min(100, Math.round(score)));
    if (result.mode === 'arquivo') {
      if (result.verdict !== 'neutro') {
        var hi = result.indicators.some(function (i) { return i.level === 'alto'; });
        var me = result.indicators.some(function (i) { return i.level === 'medio'; });
        result.verdict = hi ? 'phishing' : me ? 'suspeito' : 'seguro';
      }
    } else {
      result.verdict = result.score >= THRESHOLDS.phishing ? 'phishing' : result.score >= THRESHOLDS.suspeito ? 'suspeito' : 'seguro';
    }
    var order = { alto: 0, medio: 1, baixo: 2, info: 3, ok: 4 };
    result.indicators.sort(function (a, b) { return order[a.level] - order[b.level] || b.weight - a.weight; });
    return result;
  }

  global.FarolAnalyzer = {
    addFindings: addFindings,
    isFreemail: function (d) { return !!inList(String(d || '').toLowerCase(), FREEMAIL); },
    isOfficialHost: isOfficialHost,
    analyzeLinks: analyzeLinks,
    analyze: analyze,
    defang: defang,
    registrable: registrable,
    parseHtml: parseHtml,
    normalizeDomain: normalizeDomain,
    analyzeLink: analyzeLink,
    govLookalike: govLookalike,
    brandLookalike: lookalike,
    THRESHOLDS: THRESHOLDS
  };
})(typeof window !== 'undefined' ? window : globalThis);
