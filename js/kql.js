/*
 * Farol — consultas KQL para Microsoft Defender XDR (Advanced Hunting) e Microsoft Sentinel
 * Tabelas: EmailEvents, EmailUrlInfo, UrlClickEvents, EmailAttachmentInfo, DeviceFileEvents.
 * Todos os valores vindos do e-mail são escapados como literal de string KQL.
 */
(function (global) {
  'use strict';

  var LOOKBACK = '30d';
  var MAX_ITEMS = 25;

  // Literal de string KQL com aspas duplas: escapa barra invertida, aspas e quebras de linha.
  function str(v) {
    return '"' + String(v)
      .replace(/\\/g, '\\\\')
      .replace(/"/g, '\\"')
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n')
      .replace(/[\u0000-\u001f\u2028\u2029]/g, '') + '"';
  }

  function list(values) {
    return 'dynamic([' + values.map(str).join(', ') + '])';
  }

  function uniq(arr) {
    var seen = {};
    return arr.filter(function (x) {
      if (!x || seen[x]) return false;
      seen[x] = true;
      return true;
    }).slice(0, MAX_ITEMS);
  }

  function isIPv4(s) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(s || ''); }

  function build(result) {
    var s = result.summary;
    var queries = [];
    var sender = (s.from.address || '').toLowerCase();
    var mailFrom = (s.returnPath.address || '').toLowerCase();
    var originIp = result.route && result.route.origin && isIPv4(result.route.origin.ip) ? result.route.origin.ip : '';

    // 1) quem mais recebeu
    var cond = [];
    if (sender) cond.push('SenderFromAddress =~ ' + str(sender));
    if (mailFrom && mailFrom !== sender) cond.push('SenderMailFromAddress =~ ' + str(mailFrom));
    if (originIp) cond.push('SenderIPv4 == ' + str(originIp));
    if (s.subject && s.subject.length >= 6) cond.push('Subject == ' + str(s.subject.slice(0, 250)));
    if (cond.length) {
      queries.push({
        id: 'recebidos',
        title: 'Quem mais recebeu este e-mail',
        desc: 'Mesmo remetente, mesmo servidor de origem ou mesmo assunto nos últimos ' + LOOKBACK.replace('d', ' dias') + '.',
        query: [
          'EmailEvents',
          '| where Timestamp > ago(' + LOOKBACK + ')',
          '| where ' + cond.join('\n    or '),
          '| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderMailFromAddress,',
          '    SenderIPv4, Subject, DeliveryAction, DeliveryLocation, ThreatTypes, NetworkMessageId',
          '| order by Timestamp desc'
        ].join('\n')
      });
    }

    // domínios de links suspeitos (ou de todos, se nenhum for suspeito)
    var flagged = result.links.filter(function (l) { return l.flags && l.flags.length && l.host; });
    var source = flagged.length ? flagged : result.links.filter(function (l) { return l.host; });
    var hosts = uniq(source.map(function (l) { return l.host; }));
    var urls = uniq(source.map(function (l) { return l.href; }).filter(function (u) { return u.length < 2000; }));

    if (hosts.length) {
      queries.push({
        id: 'cliques',
        title: 'Alguém clicou nos links',
        desc: 'Cliques registrados pelo Safe Links nos domínios ' + (flagged.length ? 'suspeitos' : 'encontrados') + ' deste e-mail.',
        query: [
          'UrlClickEvents',
          '| where Timestamp > ago(' + LOOKBACK + ')',
          '| where Url has_any (' + list(hosts) + ')',
          '| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, IPAddress, NetworkMessageId',
          '| order by Timestamp desc'
        ].join('\n')
      });
      queries.push({
        id: 'mesmos-links',
        title: 'Outros e-mails com os mesmos links',
        desc: 'Mensagens que carregam os mesmos domínios, mesmo vindas de outro remetente.',
        query: [
          'EmailUrlInfo',
          '| where Timestamp > ago(' + LOOKBACK + ')',
          '| where UrlDomain in~ (' + list(hosts) + ')' + (urls.length ? '\n    or Url in~ (' + list(urls) + ')' : ''),
          '| join kind=inner (',
          '    EmailEvents',
          '    | where Timestamp > ago(' + LOOKBACK + ')',
          '    | project NetworkMessageId, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction',
          ') on NetworkMessageId',
          '| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, DeliveryAction, NetworkMessageId',
          '| order by Timestamp desc'
        ].join('\n')
      });
    }

    var hashes = uniq(result.attachments.map(function (a) { return a.sha256; }).filter(function (h) { return /^[0-9a-f]{64}$/.test(h || ''); }));
    if (hashes.length) {
      queries.push({
        id: 'anexos-email',
        title: 'O anexo chegou para mais alguém',
        desc: 'Mesmo arquivo (SHA-256) em outras caixas de e-mail.',
        query: [
          'EmailAttachmentInfo',
          '| where Timestamp > ago(' + LOOKBACK + ')',
          '| where SHA256 in~ (' + list(hashes) + ')',
          '| project Timestamp, RecipientEmailAddress, SenderFromAddress, FileName, FileType, SHA256, NetworkMessageId',
          '| order by Timestamp desc'
        ].join('\n')
      });
      queries.push({
        id: 'anexos-endpoint',
        title: 'O anexo foi salvo ou aberto em algum computador',
        desc: 'Mesmo arquivo em endpoints com Defender for Endpoint.',
        query: [
          'DeviceFileEvents',
          '| where Timestamp > ago(' + LOOKBACK + ')',
          '| where SHA256 in~ (' + list(hashes) + ')',
          '| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessAccountUpn, SHA256',
          '| order by Timestamp desc'
        ].join('\n')
      });
    }
    return queries;
  }

  global.FarolKQL = { build: build, str: str };
})(typeof window !== 'undefined' ? window : globalThis);
