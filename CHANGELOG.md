# Changelog

## 1.1.0 — 2026-12-10

### Novidades
- **Consultas KQL** prontas para Microsoft Defender XDR e Microsoft Sentinel: quem mais recebeu, quem clicou (Safe Links), outros e-mails com os mesmos links, anexo em outras caixas e em endpoints.
- **MITRE ATT&CK**: cada indicador aponta a técnica correspondente. O relatório lista as técnicas observadas, e elas também saem no JSON e no TXT.
- **Quishing**: lê QR codes em imagens do corpo, em imagens anexadas e em páginas de PDF anexados. Links clicáveis dentro de PDFs também entram na análise.
- **Rota do e-mail**: saltos dos cabeçalhos Received com IP, país (base local DB-IP Lite), protocolo, tempo entre saltos e alerta de horário fora de ordem.
- **Avaliação de acurácia**: `npm run avaliar` mede precisão, recall e falso positivo em bases rotuladas (pastas .eml ou mbox).
- **Repositório**: testes automatizados (`npm test`), GitHub Actions (testes, build da extensão, CodeQL), Dependabot e licença MIT.

### Mudanças
- A CSP passou de `connect-src 'none'` para `connect-src 'self'` e ganhou `worker-src 'self'`. A página só busca arquivos do próprio Farol (base de IP, PDF.js e fontes do PDF.js) e continua sem acessar nenhum domínio externo.
- A extensão passou a ser montada por `npm run build:extensao` (pasta `dist/extensao-chrome`).

## 1.0.0 — 2026-12-10
- Primeira versão: triagem heurística no navegador, site em três páginas, extensão do Chrome e revisão de segurança.
