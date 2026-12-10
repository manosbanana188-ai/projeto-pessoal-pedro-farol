# Changelog

## 1.3.0 — 2026-12-10
- **Imagem com QR code ou PDF direto na análise**: além do .eml, a página aceita PNG, JPG, WebP, GIF e PDF, e dá para colar um print com Ctrl+V. O Farol lê os QR codes e os links e analisa os destinos. Sem o e-mail em volta, o veredito vem do pior alerta (alto = Phishing, médio = Suspeito).
- **Pix**: quando o QR é uma cobrança Pix (BR Code), o relatório mostra recebedor, cidade, valor, chave ou URL da cobrança dinâmica. A URL também é analisada.
- **Mais marcas**: Banco Inter, C6, PicPay, PagBank, Sicredi, Sicoob, Magalu, Americanas, Casas Bahia, Shopee, iFood, Drogasil/Droga Raia, Detran, INSS, Vivo, Claro e Sem Parar.
- **Sites populares** (lista top-sites, MIT, baseada no Moz Top 500): domínios que imitam um desses sites com hífen a mais, troca de caracteres ou erro de digitação passam a ser acusados.

## 1.2.0 — 2026-12-10
- **Domínios da organização**: na página de análise você cadastra os domínios da sua empresa (e de clientes). O Farol passa a acusar domínios que os imitam no remetente (+50), no Reply-To e nos links (+30), como `rd-saude.com.br` imitando `rdsaude.com.br`. A lista fica salva só no navegador.
- Quando nenhum domínio está cadastrado e o veredito não é Phishing, o relatório mostra uma dica para cadastrá-los.
- Motivo: uma simulação de phishing com SPF e DKIM válidos, imitando o domínio do cliente, saía como Seguro (9/100).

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
