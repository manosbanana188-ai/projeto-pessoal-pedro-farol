# Farol: triagem de e-mails reportados como phishing

[![CI](https://github.com/SEU-USUARIO/farol/actions/workflows/ci.yml/badge.svg)](https://github.com/SEU-USUARIO/farol/actions/workflows/ci.yml)
[![CodeQL](https://github.com/SEU-USUARIO/farol/actions/workflows/codeql.yml/badge.svg)](https://github.com/SEU-USUARIO/farol/actions/workflows/codeql.yml)
![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-16212B)

**Você manda o e-mail. O Farol diz se é isca.**

O Farol recebe o arquivo `.eml` de um e-mail reportado e devolve um **veredito** (Seguro, Suspeito ou Phishing), uma **pontuação de 0 a 100** e o **trecho exato do e-mail que sustenta cada indicador**. Tudo roda no navegador: nenhum byte do e-mail sai da máquina.

![Demonstração do Farol](docs/demo.gif)

> Demo: **https://SEU-PROJETO.pages.dev**. Troque `SEU-USUARIO` e `SEU-PROJETO` acima depois de publicar.

## O que ele faz

| | |
|---|---|
| **Triagem** | Mais de 50 verificações, com imitação de marcas brasileiras, dos sites mais populares e **dos domínios da sua organização**: SPF/DKIM/DMARC, domínios que imitam marcas (`micros0ft`, `gooogle`), nome de exibição falso, Reply-To desviado, links que mentem o destino, formulários de senha, anexos perigosos, extensão dupla, RLO, linguagem de pressão. |
| **Quishing** | Lê QR codes em imagens do corpo, imagens anexadas e páginas de PDF, e analisa o link escondido. Também aceita **só a imagem do QR, um print colado com Ctrl+V ou um PDF solto**, e reconhece cobranças **Pix** (recebedor, valor, chave). |
| **Rota do e-mail** | Cada servidor dos cabeçalhos `Received`, com IP, país (base local), protocolo, tempo entre saltos e alerta de horário fora de ordem. |
| **Consulta online** (opcional) | Depois da análise local, uma tela de contagem enquanto o Farol consulta idade e titular do domínio (RDAP/Registro.br), certificados (crt.sh), DNS, hospedagem, popularidade (Tranco) e reputação (Safe Browsing, VirusTotal, URLhaus). urlscan.io sob demanda. Só domínios, links e IP de origem saem do navegador. |
| **MITRE ATT&CK** | Cada indicador aponta a técnica: T1566.002, T1656, T1036.007, T1672… |
| **Caça (KQL)** | Consultas prontas para Microsoft Defender XDR e Sentinel: quem mais recebeu, quem clicou, outros e-mails com os mesmos links, onde o anexo apareceu. |
| **Triagem em lote** | Vários `.eml` ou um `.mbox` de uma vez (até 300): tabela com veredito, links sem HTTPS, domínios externos e alertas, com filtros, busca e exportação CSV. Cada relatório também traz o **Raio-X dos links**. |
| **Saída** | IOCs desarmados, relatório TXT para o chamado, JSON para SIEM/SOAR e CSV do lote. |

Como funciona, passo a passo: [`web/como-funciona.html`](web/como-funciona.html). Revisão de segurança: [`SEGURANCA.md`](SEGURANCA.md).

## Estrutura

```
farol/
├── web/                  ← o site (é só publicar esta pasta)
│   ├── index.html · analisar.html · como-funciona.html
│   ├── js/               parser, motor de regras, ATT&CK, KQL, rota, QR, interface
│   ├── vendor/           jsQR e PDF.js (locais, sem CDN)
│   ├── data/             base IP→país (DB-IP Lite, CC BY 4.0)
│   └── _headers, vercel.json   cabeçalhos de segurança
├── extensao/             manifest e service worker da extensão do Chrome
├── scripts/              build da extensão, HTML único, base de IP, amostras, avaliação
├── tests/                testes automatizados (node:test)
├── amostras/             5 e-mails fictícios de exemplo
├── hospedagem/           configs para Apache (.htaccess) e nginx
└── .github/              CI, CodeQL e Dependabot
```

## Rodar localmente

```bash
npm install          # só para os testes e a avaliação
npm test             # 19 testes: parser, regras, KQL, ATT&CK, rota e vereditos
npm run serve        # abre o site em http://localhost:8080
```

Também dá para abrir `web/index.html` direto no navegador. Nesse modo, a leitura de QR em PDF e o país por IP ficam desligados, porque o navegador bloqueia esses arquivos quando a página é aberta direto do disco (`file://`). Hospedado ou na extensão, tudo funciona.

## Publicar

### Cloudflare Pages com deploy automático (recomendado)
1. Suba este repositório no GitHub.
2. Na Cloudflare: **Workers & Pages › Create › Pages › Connect to Git** e escolha o repositório.
3. Configure **Build command:** vazio e **Build output directory:** `web`.
4. Pronto. Cada push na `main` publica sozinho, e o `_headers` aplica a CSP e os demais cabeçalhos de segurança.

### Outras opções
- **Netlify:** arraste a pasta `web/` em app.netlify.com/drop.
- **Vercel:** importe o repositório e defina *Root Directory* = `web`. O `vercel.json` aplica os cabeçalhos.
- **Hospedagem compartilhada:** copie `hospedagem/.htaccess` para `web/` e envie o conteúdo para `public_html/`.
- **nginx:** use `hospedagem/nginx.conf`.

## Consulta online (Vercel ou Cloudflare)

A consulta online usa uma função do próprio site (`web/api/` na Vercel, `functions/api/` na Cloudflare Pages). Ela já funciona sem configurar nada com as fontes abertas: Registro.br/RDAP, crt.sh, DNS, hospedagem e Tranco. As fontes de reputação precisam de chave, e todas têm plano gratuito:

| Variável de ambiente | Serviço | Onde conseguir |
|---|---|---|
| `VT_API_KEY` | VirusTotal | Crie conta em virustotal.com › seu perfil › API key (gratuito: 4 consultas/min) |
| `GSB_API_KEY` | Google Safe Browsing | Google Cloud Console › ative a *Safe Browsing API* › Credenciais › Chave de API (uso não comercial) |
| `URLHAUS_AUTH_KEY` | URLhaus (abuse.ch) | auth.abuse.ch › conta gratuita › Auth-Key |
| `URLSCAN_API_KEY` | urlscan.io | urlscan.io › conta gratuita › Settings › API |
| `ALLOWED_ORIGINS` (opcional) | — | Outros endereços autorizados a usar a função, separados por vírgula (ex.: seu domínio próprio) |

**Na Vercel:** *Project › Settings › Environment Variables*, adicione as chaves e faça *Redeploy*. **Na Cloudflare Pages:** *Settings › Variables and Secrets*, e mantenha a pasta `functions/` na raiz do repositório.

Fontes sem chave aparecem como "sem chave configurada" e simplesmente não entram na análise. Na extensão e no HTML aberto direto do computador não existe a função, então a consulta online fica desligada e o Farol funciona só com o que está no e-mail.

Para testar localmente: `npm run serve` (consultas reais) ou `npm run serve:simulado` (respostas simuladas, sem internet).

## Extensão do Chrome

```bash
npm run build:extensao     # gera dist/extensao-chrome
```

Abra `chrome://extensions`, ative o **Modo do desenvolvedor**, clique em **Carregar sem compactação** e escolha `dist/extensao-chrome`. A extensão não pede nenhuma permissão. O GitHub Actions também gera o zip pronto para a Chrome Web Store a cada push (aba *Actions › artefato farol-extensao-chrome*).

## Medir a acurácia

```bash
npm run avaliar -- --phishing <pasta-ou-mbox> --legitimos <pasta-ou-mbox> --saida AVALIACAO.md
```

Aceita pastas de `.eml`, arquivos no formato do corpus SpamAssassin e arquivos **mbox**. Bases públicas comuns:

- **Phishing:** corpus de phishing de José Nazario (mbox).
- **Legítimos:** SpamAssassin Public Corpus (pastas `easy_ham` e `hard_ham`).

A saída mostra precisão, recall, F1 e taxa de falso positivo em dois critérios (só Phishing, ou Phishing + Suspeito), além dos indicadores mais frequentes em cada grupo. Publique o resultado aqui no README. A avaliação roda no Node, então não inclui a leitura de QR em imagens e PDFs.

> **Resultados:** ainda não publicados. Rode o comando acima e cole a tabela aqui.

## Como baixar o .eml

| Cliente | Caminho |
|---|---|
| **Gmail** | ⋮ › *Fazer download da mensagem*, ou *Mostrar original* e copiar o texto |
| **Outlook (novo/web)** | … › *Salvar como* / *Baixar* |
| **Outlook clássico** | Só salva `.msg`. Abra o e-mail no Outlook web e baixe de lá |
| **Thunderbird** | Arquivo › Salvar como › Arquivo |

Quando um usuário **encaminha como anexo**, o Farol detecta o e-mail anexado e oferece um botão para analisá-lo.

## Personalizar
- **Domínios da sua organização:** cadastre na própria página de análise. O Farol acusa qualquer domínio que os imite, que é o truque mais comum em golpes direcionados e em simulações de phishing.
- **Marcas monitoradas:** lista `BRANDS` em `web/js/analyzer.js` (Microsoft, Google, bancos, Correios, gov.br…).
- **Pesos e limites:** cada `add('alto', 22, …)` no analyzer; os limites de veredito ficam em `THRESHOLDS`.
- **Técnicas ATT&CK:** mapa em `web/js/mitre.js`.
- **Consultas KQL:** `web/js/kql.js` (o período padrão é de 30 dias).
- **Base de IP:** atualize todo mês com `npm pack @ip-location-db/dbip-country` e depois `python3 scripts/build-geoip.py <csv-ipv4-num> web/data/geoip-v4.bin`.
- **Amostras:** `python3 scripts/gerar-amostras.py` (requer `pip install qrcode reportlab`).

## Limitações
É uma triagem heurística: ajuda a priorizar, mas não substitui a análise humana nem uma sandbox. Veja "Riscos residuais" em [`SEGURANCA.md`](SEGURANCA.md).

## Créditos
- Fontes Archivo e IBM Plex (SIL OFL 1.1)
- [jsQR](https://github.com/cozmo/jsQR) e [PDF.js](https://mozilla.github.io/pdf.js/) (Apache 2.0)
- <a href="https://db-ip.com">IP Geolocation by DB-IP</a> (CC BY 4.0)
- Técnicas: [MITRE ATT&CK®](https://attack.mitre.org/)
- Lista de sites populares: pacote `top-sites` (MIT), baseado no Moz Top 500

Licença MIT.
