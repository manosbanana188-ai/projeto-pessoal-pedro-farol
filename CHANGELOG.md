# Changelog

## 1.6.0 — 2026-12-10
- **Consulta online automática (opcional)**: depois da análise local, uma tela de contagem mostra o Farol consultando a internet. O resultado volta para o relatório e para a pontuação.
  - **Registro (RDAP / Registro.br)**: idade do domínio, com +25 se tiver menos de 30 dias e +10 se tiver menos de 6 meses. Mostra também o titular e o CNPJ dos `.br` e acusa domínio inexistente.
  - **Certificados (crt.sh)**: primeiro certificado HTTPS emitido há menos de 14 dias, e quem emitiu.
  - **DNS**: se o domínio está no ar, se recebe e-mail, a política DMARC do remetente e o logotipo verificado (BIMI).
  - **Hospedagem (Team Cymru)**: provedor (ASN) e país do IP.
  - **Popularidade (Tranco)**: ranking entre os sites mais acessados.
  - **Reputação, com chave de API**: Google Safe Browsing (+40), VirusTotal (+35 com 2 ou mais antivírus) e URLhaus (+35).
  - **urlscan.io sob demanda**: abre a página num navegador isolado e devolve o veredito, as marcas imitadas e um link para o relatório, com confirmação em dois cliques e aviso de que conta como clique.
- Nova aba **Internet** com a tabela por domínio: idade, titular, certificados, DNS, hospedagem e reputação, em cores.
- Função de servidor `web/api/` (Vercel) e `functions/api/` (Cloudflare Pages) com:
  - lista fixa de hosts consultados, sem acesso ao site suspeito;
  - validação de entrada, bloqueio de IP privado, checagem de origem e limite de consultas;
  - chaves só no servidor.
- `b.br` (categoria exclusiva de bancos) passa a contar como domínio verificado.
- Novo indicador "Links levam para fora do domínio do remetente" (+3).
- `npm run serve` sobe o site com as funções. `npm run serve:simulado` faz o mesmo com respostas simuladas, sem internet.

## 1.5.0 — 2026-12-10
- **Triagem em lote**: selecione ou arraste vários `.eml` de uma vez, ou um arquivo `.mbox`, até 300 e-mails. O Farol analisa todos e monta uma tabela com veredito, pontuação, links, links sem HTTPS, domínios diferentes do remetente e os principais alertas de cada e-mail.
  - **Filtros**: veredito, "com link sem HTTPS", "com links para outros domínios", "com redirecionador", "com anexo" e busca por assunto, remetente ou domínio.
  - **Ordenação**: mais suspeitos primeiro.
  - Clique numa linha para abrir o relatório completo e voltar ao lote.
  - E-mails encaminhados como anexo entram no lote automaticamente.
  - **Exportar CSV**, já protegido contra injeção de fórmula no Excel.
- **Raio-X dos links** em cada relatório: total de links, com HTTPS, sem HTTPS, domínios diferentes do remetente, redirecionadores e links com alerta, além da lista de domínios marcados como "do remetente", "oficial", "externo" ou "escondido".

## 1.4.0 — 2026-12-10
- **Análise de links muito mais completa**:
  - **Redirecionadores**: decodifica destinos escondidos em base64 no caminho ou em parâmetros (`?url=`, `?redirect=`, `?u=`…) e analisa o destino final, marcado como "Destino final".
  - **Cara de serviço público fora do gov.br**: domínios com MEI, CPF, CNPJ, Receita, Detran, INSS, IPVA, CNH… junto de "declarar", "consulta", "regularizar", "nacional", "portal"… Vale para links e para o remetente.
  - **Palavras de isca no domínio**: login, atualizar, desbloqueio, senha, premio, segunda via…
  - **Estrutura fora do padrão**: porta incomum, muitos subdomínios, nome longo, vários hífens, letras misturadas com números, caminho pedindo login, URL longa ou muito codificada, e-mail do destinatário dentro da URL.
  - **Contexto**: link-armadilha para robôs (honeypot), rastreamento de cliques, plataforma de envio em massa, pixel de rastreio e imagens remotas.
- A aba Links mostra HTTPS ou HTTP em cada link, o destino final decodificado e os dados escondidos, e ordena os links do mais suspeito para o menos suspeito.
- Motivo: um golpe do MEI (`declararmeumei.com.br` → `centralmeinacional.com.br`) passava sem alertas nos links.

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
