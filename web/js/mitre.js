/*
 * Farol — mapeamento dos indicadores para técnicas do MITRE ATT&CK (Enterprise).
 * Mapeamento conservador: só onde a técnica descreve o que o indicador observou.
 */
(function (global) {
  'use strict';

  var T = {
    'T1566': 'Phishing',
    'T1566.001': 'Phishing: Spearphishing Attachment',
    'T1566.002': 'Phishing: Spearphishing Link',
    'T1598': 'Phishing for Information',
    'T1598.002': 'Phishing for Information: Spearphishing Attachment',
    'T1598.003': 'Phishing for Information: Spearphishing Link',
    'T1204.001': 'User Execution: Malicious Link',
    'T1204.002': 'User Execution: Malicious File',
    'T1656': 'Impersonation',
    'T1672': 'Email Spoofing',
    'T1583.001': 'Acquire Infrastructure: Domains',
    'T1608.005': 'Stage Capabilities: Link Target',
    'T1588.004': 'Obtain Capabilities: Digital Certificates',
    'T1036.002': 'Masquerading: Right-to-Left Override',
    'T1036.007': 'Masquerading: Double File Extension',
    'T1027.006': 'Obfuscated Files or Information: HTML Smuggling'
  };

  var LINK = ['T1566.002', 'T1204.001'];
  var MAP = {
    'spf': ['T1672'],
    'dmarc': ['T1672'],
    'from-lookalike': ['T1583.001', 'T1656'],
    'from-puny': ['T1583.001'],
    'from-display-brand': ['T1656'],
    'from-display-addr': ['T1656'],
    'from-free-role': ['T1656'],
    'reply-to': ['T1656'],
    'reply-to-look': ['T1583.001'],
    'keywords': ['T1566'],
    'link-mismatch': LINK,
    'link-ip': LINK,
    'link-at': LINK,
    'link-puny': LINK.concat('T1583.001'),
    'link-short': LINK,
    'link-tld': LINK,
    'link-file': LINK,
    'link-script': LINK,
    'link-brand': LINK.concat('T1583.001'),
    'link-freehost': LINK.concat('T1608.005'),
    'qr-link': LINK,
    'link-gov': LINK.concat('T1583.001', 'T1656'),
    'from-gov': ['T1656', 'T1583.001'],
    'link-bait-domain': LINK.concat('T1583.001'),
    'link-path-login': ['T1598.003'],
    'link-redirect': LINK,
    'link-port': LINK,
    'net-new-domain': ['T1583.001'],
    'net-young-domain': ['T1583.001'],
    'net-new-cert': ['T1588.004'],
    'net-gsb': LINK,
    'net-vt': LINK,
    'net-urlhaus': ['T1566.002', 'T1204.002'],
    'net-urlscan': LINK,
    'html-form': ['T1598'],
    'html-password': ['T1598'],
    'html-refresh': LINK,
    'att-exec': ['T1566.001', 'T1204.002'],
    'att-macro': ['T1566.001', 'T1204.002'],
    'att-archive': ['T1566.001'],
    'att-html': ['T1566.001'],
    'att-html-pwd': ['T1598.002'],
    'att-html-form': ['T1598.002'],
    'att-html-script': ['T1027.006'],
    'att-double': ['T1036.007'],
    'att-rlo': ['T1036.002']
  };

  function info(id) {
    return {
      id: id,
      name: T[id] || id,
      url: 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/'
    };
  }

  // A severidade "ok" (SPF aprovado etc.) nunca recebe técnica.
  function forIndicator(indicatorId) {
    return (MAP[String(indicatorId).split(':')[0]] || []).map(info);
  }

  global.FarolMitre = { forIndicator: forIndicator, info: info, TECHNIQUES: T, MAP: MAP };
})(typeof window !== 'undefined' ? window : globalThis);
