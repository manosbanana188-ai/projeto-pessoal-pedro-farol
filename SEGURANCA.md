# Farol: revisão de segurança

Esta revisão cobre o próprio app, ou seja, como ele lida com um arquivo que pode ser malicioso. A detecção de phishing está descrita no README.

## Modelo de ameaça

O arquivo analisado é **hostil por definição**. Ele pode trazer HTML com scripts, links falsos, anexos executáveis e cabeçalhos malformados ou gigantes, feitos para travar ou enganar a ferramenta. O app precisa:

1. nunca executar nem renderizar nada do e-mail;
2. nunca enviar o e-mail para fora do navegador;
3. não travar com entrada malformada;
4. não induzir o analista a clicar em algo perigoso.

## Controles aplicados

| # | Risco | Controle | Onde |
|---|-------|----------|------|
| 1 | XSS: o HTML do e-mail rodar dentro do app | Nenhum `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` ou `new Function`. Todo conteúdo entra como `textContent` via `createElement`. | `js/app.js` (helper `el()`) |
| 2 | HTML do e-mail carregar recursos (pixel de rastreio, CSS remoto) | O HTML é lido com `DOMParser` em documento **inerte**: scripts não rodam e imagens não são baixadas. Ele nunca é anexado à página. | `js/analyzer.js` (`parseHtml`) |
| 3 | Injeção de script ou vazamento de dados | **CSP restritiva**: `default-src 'none'; script-src 'self'; connect-src 'self'; worker-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'`. Sem scripts inline, sem estilos inline, sem `eval`. A página só busca arquivos do próprio site (base de IP, PDF.js e fontes do PDF.js). Mesmo que surja um XSS, ele não consegue enviar dados para outro domínio. | meta nas 3 páginas + cabeçalhos HTTP |
| 4 | Clique acidental em link malicioso | Links são exibidos **desarmados** (`hxxp://dominio[.]com`) como texto puro, nunca como `<a>`. | `defang()` |
| 5 | Execução de anexo | Anexos só têm nome, tipo, tamanho e SHA-256 calculados. Nunca são abertos, salvos ou pré-visualizados. Anexos HTML são lidos como texto inerte só para procurar formulários. | `analyzer.js` |
| 6 | Nome de arquivo enganoso (RLO, `fatura‮fdp.exe`) | Caracteres de controle bidirecional são trocados por `[U+202E]` na tela e geram alerta. | `analyzer.js` |
| 7 | Travamento por entrada gigante ou malformada (DoS) | Limite de 15 MB por arquivo, 300 partes MIME, 8 níveis de aninhamento, 1.500 cabeçalhos, 2 MB de texto por tipo, 500 links e 2.000 caracteres no parser de endereço. As regex não têm quantificadores aninhados (sem ReDoS). Erros de parsing caem num aviso, não numa tela quebrada. | `parser.js` (`LIMITS`), `analyzer.js` |
| 8 | Charset inválido derrubar o parser | `TextDecoder` com `fatal: false` e fallback para UTF-8. | `decodeBytes()` |
| 9 | Privacidade: e-mail sensível guardado | Nenhum conteúdo de e-mail vai para `localStorage`, IndexedDB, cookies ou servidor. O histórico fica em memória e some ao fechar a aba. A única coisa salva no navegador é a lista de domínios da organização que você mesmo cadastra. | `app.js` |
| 10 | Cadeia de suprimentos (CDN comprometida) | Zero dependências externas. Fontes (SIL OFL) e todo o JS são servidos do próprio domínio. | `fonts/` |
| 11 | Clickjacking | `frame-ancestors 'none'` e `X-Frame-Options: DENY` nos cabeçalhos HTTP. | `_headers`, `vercel.json`, `hospedagem/` |
| 12 | Downgrade/MITM | HSTS e redirecionamento para HTTPS (Apache/nginx). | `hospedagem/` |
| 13 | Vazamento por Referer | `Referrer-Policy: no-referrer`. | meta + cabeçalhos |
| 14 | Recursos do navegador desnecessários | `Permissions-Policy` desliga câmera, microfone, localização, pagamento, USB, serial, bluetooth e leitura da área de transferência. | cabeçalhos |
| 15 | MIME sniffing | `X-Content-Type-Options: nosniff`. | cabeçalhos |
| 16 | Nome de download com caracteres perigosos | O nome do relatório exportado é saneado (`[a-zA-Z0-9_-]`, até 60 caracteres). | `baseName()` |
| 17 | Extensão com poder demais | Manifest V3 **sem nenhuma permissão**: não lê abas, páginas, e-mails nem histórico. Sem content scripts e sem host permissions. CSP da extensão: `script-src 'self'; object-src 'none'`. | `extensao-chrome/manifest.json` |
| 18 | PDF malicioso explorando o leitor | PDF.js (versão atual, sem CDN) roda num **worker** separado, com `isEvalSupported: false`, sem fontes embutidas (`disableFontFace`), sem XFA, sem WebAssembly e sem o sandbox de scripts do PDF. Lê no máximo 4 PDFs e 5 páginas por PDF, com tempo limite. A CSP impede que o PDF.js faça qualquer conexão externa. | `js/qr.js` |
| 19 | Imagem maliciosa (QR), inclusive enviada ou colada direto | A imagem é decodificada pelo próprio navegador (`createImageBitmap`) e lida como pixels pelo jsQR. Há limite de 24 imagens, 8 MB por imagem e 1.800 px por lado. A URL extraída do QR passa pelas mesmas regras dos links e aparece desarmada. | `js/qr.js` |
| 20 | Injeção na consulta KQL | Todo valor vindo do e-mail (assunto, endereços, domínios, URLs, hashes) vira literal de string KQL com escape de `\`, `"` e quebras de linha. Um assunto como `oi" or 1==1 //` continua sendo só texto. Hashes são validados como hexadecimais de 64 caracteres. Há teste automatizado para isso. | `js/kql.js`, `tests/regras.test.mjs` |
| 21 | Vazamento por consulta de reputação | O país do IP vem de uma base local (DB-IP Lite, CC BY 4.0), sem nenhuma API externa. Os links para o MITRE ATT&CK são links comuns, com `rel="noopener noreferrer"` e `Referrer-Policy: no-referrer`. | `js/route.js`, `data/` |
| 22 | Cabeçalho Received forjado | A rota marca saltos com horário fora de ordem e explica que os cabeçalhos abaixo do seu servidor podem ser forjados. A "origem" é o primeiro IP público, uma pista e não uma prova. | `js/route.js` |
| 23 | Regressão silenciosa | 19 testes automatizados (parser, regras, KQL, ATT&CK, rota e vereditos), CodeQL e Dependabot no GitHub Actions. | `tests/`, `.github/` |

## Consulta online (opcional)

Ligada por padrão quando o site está hospedado com a função; o usuário desliga na própria página e a escolha fica salva no navegador. A tela de privacidade muda o texto conforme a opção.

| # | Risco | Controle |
|---|---|---|
| 24 | Vazar o conteúdo do e-mail | O navegador envia só domínios, até 10 URLs e o IP de origem. Corpo, cabeçalhos e anexos nunca saem. |
| 25 | SSRF / servidor usado para acessar o site do golpe | A função só fala com uma lista fixa de hosts (RDAP, Registro.br, crt.sh, DNS da Cloudflare, Tranco, Safe Browsing, VirusTotal, URLhaus, urlscan). O domínio do e-mail vai só como parâmetro para esses serviços, e há teste automatizado garantindo que nenhuma outra chamada acontece. IPs privados e de metadados de nuvem (169.254.x) são recusados. |
| 26 | Abuso da função (uso das suas chaves por terceiros) | Checagem de origem (só o próprio site ou `ALLOWED_ORIGINS`), limite de 40 consultas a cada 10 min por IP, corpo de no máximo 20 KB, no máximo 6 domínios, 10 URLs e 3 IPs por pedido. Para produção com tráfego real, ative também o Firewall/Rate Limiting da Vercel ou da Cloudflare, porque o limite em memória vale por instância. |
| 27 | Chaves expostas | As chaves ficam só em variáveis de ambiente do servidor e nunca vão para o navegador. Sem chave, a fonte é ignorada. |
| 28 | Resposta de terceiro maliciosa | Cada resposta é reduzida a campos simples com tamanho limitado e exibida com `textContent`. Os links para relatórios externos usam `rel="noopener noreferrer"`. |
| 29 | Clique acidental no link (urlscan) | O urlscan nunca roda sozinho: precisa de dois cliques ("Escanear" › "Confirmar: visitar o link"), com aviso de que conta como clique. Isso importa em simulações de phishing e em links com token do destinatário. O envio é `unlisted`. |
| 30 | Travamento | Cada fonte tem tempo limite de 5 a 12 s. A tela de contagem tem o botão "Ver resultado sem esperar" e um corte automático em 35 s. A análise local já está pronta antes da consulta começar. |

O operador do site (você) e os serviços consultados passam a ver os domínios investigados, e a Vercel e a Cloudflare guardam logs de acesso da função. Isso precisa estar claro para quem usa o site.

## Testes feitos

- `npm test`: 19 testes automatizados, incluindo escape de KQL, RLO, multipart aninhado, cabeçalho gigante e arquivo binário.
- QR code lido em imagem do corpo e em página de PDF anexado (amostra 05), além do link clicável dentro do PDF.
- Rota com origem pública, país e horário fora de ordem (amostra 01).

- 5 e-mails de exemplo (`amostras/`): phishing → 100, boleto suspeito → 45, reunião legítima → 0, relato com e-mail anexado → oferece analisar o anexo (100), quishing → 65.
- Arquivo binário aleatório renomeado para .eml: mostra erro e não trava.
- Arquivo `.msg`: mostra uma mensagem orientando a salvar como .eml.
- Console sem erros e **nenhuma requisição externa** durante as análises (verificado no Chromium).
- Funciona via `https://`, via `file://` (abrindo o index.html direto) e como extensão.
- Layout sem rolagem horizontal em 390 px (celular).

## Riscos residuais (o que o app NÃO resolve)

- **Falso negativo**: um golpe com domínio próprio, SPF/DKIM/DMARC válidos, sem links ou com links "limpos" e texto neutro pode sair como Seguro. É triagem heurística, não sandbox. Quando o golpe imita o domínio da própria organização (caso comum em simulações), cadastrar os domínios da organização resolve: o Farol passa a acusar a imitação.
- **Falso positivo**: newsletters e boletos legítimos podem pontuar como Suspeito (Return-Path de plataforma de envio, palavras como "fatura").
- **Cabeçalhos forjáveis**: o `Authentication-Results` mais alto é o confiável, já que foi o seu servidor que adicionou. Num .eml montado à mão, ele pode ser inventado.
- **País por IP é aproximado**: a base gratuita erra em parte dos IPs e é atualizada todo mês. O país é contexto, não pontua.
- **QR distorcido ou muito pequeno** pode não ser lido, e PDFs com imagens JPEG 2000 ou JBIG2 não são decodificados (o WebAssembly fica desligado de propósito).
- **Nada de reputação online**: o app não consulta VirusTotal, URLhaus nem WHOIS de propósito, porque isso exporia o conteúdo. Use os SHA-256 e as URLs desarmadas do botão "Copiar IOCs" para consultar manualmente.
- **GitHub Pages** não permite cabeçalhos HTTP customizados. A CSP via `<meta>` cobre quase tudo, mas `frame-ancestors` (anti-clickjacking) só funciona como cabeçalho. Prefira Netlify, Cloudflare Pages ou Vercel.
