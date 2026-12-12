# Vuln Scanner — Fases 1 a 3 + crawler controlado

Análise **não destrutiva** de cabeçalhos HTTP, cookies e reflexão em parâmetros GET (Reflected XSS).
Não é uma avaliação completa de segurança.

> **Aviso ético:** use somente em aplicações próprias, laboratórios locais ou sistemas com
> autorização explícita de auditoria.

## Instalação (Linux, Python >= 3.10)

```bash
cd vuln-scanner
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
Em Debian/Ubuntu pode ser necessário `sudo apt install python3-venv`.

## Uso

```bash
python cli.py --help
python cli.py scan --help
python cli.py scan https://seu-dominio.example
python cli.py scan http://127.0.0.1:5000 --allow-local
python cli.py scan http://127.0.0.1:5000 --allow-local --module headers
python cli.py scan "http://127.0.0.1:5000/busca?q=teste" --allow-local --module xss
python cli.py scan "http://127.0.0.1:5000/busca?q=teste" --allow-local --module all   # padrão
python cli.py scan http://127.0.0.1:5000 --allow-local --output report.json
python cli.py scan http://seu-dominio.example --allow-redirect-origin https://seu-dominio.example
python cli.py scan https://seu-dominio.example -v --log-file scan.log --no-color
```
Destinos locais/privados **exigem** `--allow-local`; sem a opção são bloqueados.
Não há laboratório incluído. Para um teste rápido: `python3 -m http.server 5000 --bind 127.0.0.1`.

Códigos de saída: `0` analisado (mesmo com achados), `1` análise não realizada, `2` argumentos/URL
inválidos, `3` erro ao gravar saída/log, `130` interrompido.

## Testes

```bash
python -m pytest -q
```
Usam apenas servidores locais e respostas simuladas. O teste de TLS requer `openssl`.

## Arquitetura

| Arquivo | Responsabilidade |
|---|---|
| `cli.py` | argumentos, execução, códigos de saída |
| `config.py` | limites, portas e endereços bloqueados |
| `core/models.py` | `Finding`, `Evidence`, `ScanReport` (dataclasses) |
| `core/runner.py` | registro de módulos, isolamento de falhas, consolidação |
| `core/headers_check.py` | CSP, nosniff, clickjacking, Referrer-Policy, HSTS, X-XSS-Protection, cookies |
| `core/reflection_check.py` | probes GET, codificação, classificação |
| `core/html_context.py` | contexto HTML/JavaScript e extração de formulários |
| `core/scorer.py` | pontuação, severidade, `most_vulnerable_target` |
| `core/reporter.py` | terminal e JSON |
| `utils/validators.py` | validação de URL e proteção SSRF |
| `utils/http_client.py` | GET com IP fixado, limites e redirecionamentos |
| `core/sensitive_actions.py` | avaliação por sinais de rotas/formulários com possível alteração de estado |
| `utils/helpers.py` | `clean_text` e `decode_body` (genéricos, sem dependência de `core/`) |
| `utils/url_utils.py`, `utils/logger.py` | URLs/origens e logs |

Novo módulo: classe com `name` e `analyze(FetchResult) -> ModuleResult`, registrada em
`AVAILABLE_MODULES` (`core/runner.py`). Novo formato de relatório: função que recebe `ScanReport`.

## Módulo xss

Cada parâmetro (inclusive repetidos) recebe um marcador exclusivo com `" ' < > & \` e espaço; os
demais são preservados. Formulários só são enviados se forem GET, no escopo e sem indício de ação
sensível; POST nunca é enviado. Reflexão potencial é repetida com um segundo probe.
**Nenhum achado é CONFIRMED**, pois nenhum JavaScript é executado.

| Opção | Padrão |
|---|---|
| `--max-requests` (total, compartilhado; antes 10) | 30 |
| `--max-params` | 15 |
| `--probes-per-param` | 2 |
| `--max-forms` / `--max-fields` | 5 / 10 |
| `--max-html-bytes` | 524288 |
| `--max-scan-time` (segundos) | 60 |

O módulo padrão é `all`, que **envia requisições com probes**. Para o comportamento passivo das
fases anteriores, use `--module headers`.

## Segurança do scanner

- Somente `http`/`https`, somente GET; crawling opcional e restrito à mesma origem (módulo `crawl`).
- Todos os IPs resolvidos são validados e a conexão é feita ao IP validado (anti DNS rebinding);
  `Host`, SNI e verificação do certificado usam o nome original.
- Link-local, metadados de nuvem, multicast, reservados, portas de serviços sensíveis e formas
  incomuns de IP são bloqueados mesmo com `--allow-local`.
- Redirecionamentos só na mesma origem (outras exigem autorização e são revalidados).
  A promoção HTTP→HTTPS também é outra origem.
- Timeout de conexão/leitura, prazo total por requisição, limites de requisições, redirecionamentos
  e corpo. TLS sempre verificado; não há opção para ignorar.
- Valores de cookies e de parâmetros de URL são ocultados; o relatório JSON é criado com modo 0600.
  Outros valores de cabeçalhos aparecem como recebidos: trate o relatório como sensível.

## Pontuação

`score = impacto x (0,6 + 0,2·exploração + 0,2·exposição) + contexto`, multiplicado pela confiança
(HIGH 1,0; MEDIUM 0,85; LOW 0,6). INFORMATIONAL máx. 0,9; LOW máx. 3,9.
Geral: maior risco + bônus (máx. 1,0) por outras causas independentes, sem mudar a faixa de
severidade. `most_vulnerable_target` exige risco >= 4,0 com confiança >= MEDIUM; em empate é `null`.
Exploração varia por causa; exposição é 1,0 em respostas com campo de senha ou cookie de
sessão/autenticação e 0,7 nas demais. Os valores são heurísticos (não são CVSS).

## Problemas conhecidos e limitações

- Analisa só a URL informada e seus formulários GET; sem autenticação, e normalmente há um único alvo/rota.
- Não envia cookies entre redirecionamentos: fluxos que dependem disso aparecem como loop.
- Ignora proxies do ambiente (`HTTP_PROXY`/`HTTPS_PROXY`); em redes que exigem proxy, falhará.
- Cookies são classificados pelo nome (heurística). Prefixos `__Host-`/`__Secure-` não são validados.
- CSP: `script-src-elem`/`script-src-attr`/`style-src` não são avaliados a fundo; a validação de
  sintaxe é parcial. `<meta http-equiv>` de CSP é considerado; `<meta name="referrer">` não.
- Exploração é um valor fixo por causa; exposição é inferida só por campo de senha no HTML
  ou cookie de sessão/autenticação na resposta (1,0; senão 0,7).
- Respostas 4xx/5xx rebaixam achados confirmados; respostas não HTML pulam verificações de documento.
- IPs públicos que sirvam recursos internos não são identificáveis pela política de endereços.
- `http.client` limita a 100 cabeçalhos; respostas acima disso são tratadas como inválidas.
- A resolução DNS que excede o prazo é abandonada em uma thread em segundo plano.

## Limitações do módulo xss

- Sem execução de JavaScript, DOM XSS, XSS armazenado, POST, cabeçalhos, cookies ou segmentos de caminho.
- Analisadores de HTML e JavaScript são heurísticos; SVG/MathML, `style`, `srcdoc`, template strings,
  regex e comentários JavaScript não são avaliados a fundo.
- Esquemas como `javascript:` não são enviados; controle do início de URL é só POTENTIAL/LOW.
- Palavras sensíveis são heurística: um GET que altera estado com nome neutro pode ser sondado.
- Palavras-chave de ações sensíveis são heurística: um GET que altera estado com nome neutro e sem outros sinais pode ser sondado.
- O limite de tempo é verificado antes de cada envio; a requisição em curso pode excedê-lo.
- No máximo 25 reflexões por resposta; campos com `form=` fora do `<form>` são ignorados.

## Etapa 4.1 — estabilização (resumo)

- **Configuração central:** `ScanConfig` é a fonte única; os padrões da CLI vêm dele.
  Novos: `--request-interval`, `--allow-route`, `--block-route` (padrões glob sobre o caminho).
- **Saída:** o JSON (`--output`) é gravado e conferido **antes** da saída no terminal, de forma
  atômica (temporário + `os.replace`, modo 0600). Com `| head`, a CLI encerra sem traceback e o
  JSON permanece íntegro. A mensagem "Relatório JSON salvo" vai para o stderr.
- **Redirecionamentos após probes:** na mesma origem o destino é analisado (a cadeia original fica em
  `redirect_chain`); se o probe não aparece no destino, o resultado é inconclusivo; outra origem
  nunca amplia o escopo. Cada salto é revalidado (SSRF, portas, metadados).
- **Sobrecarga:** HTTP 429/503 interrompe os probes restantes (marcados como não testados).
- **Ações sensíveis:** pontuação por sinais (rota, parâmetros, texto de botões, `aria-label`/`title`,
  `data-confirm`, CSRF, senha/arquivo, método/destino redefinidos). Limite: 3 pontos. Palavras fortes
  (excluir, logout, pagar...) valem 3 na rota ou no botão; fracas (atualizar, salvar...) valem 1 e só
  bloqueiam combinadas com outros sinais. `--allow-route` anula só os sinais semânticos;
  `--block-route` sempre bloqueia e vence a lista de permitidas.

## Regras arquiteturais (testadas em `tests/test_architecture.py`)

- Sem ciclos de importação; `utils/` nunca importa `core/`; a raiz só contém `cli.py` e `config.py`.
- `reflection_check` mantém `sensitive_words`, `url_sensitivity` e `form_sensitivity` como wrappers
  de `core/sensitive_actions.py`. Depende de `headers_check` (CSP e exposição), em um só sentido.

## Módulo crawl (crawler controlado)

```bash
python cli.py scan http://127.0.0.1:8000 --module crawl --allow-local --output crawl.json
python cli.py scan http://127.0.0.1:8000 --module all --allow-local     # crawl + headers + xss nas páginas descobertas
```

- Mesma origem estrita (esquema + host + porta); subdomínios, outras portas, `http`/`https` trocados e esquemas
  `mailto:`, `javascript:`, `data:`, `tel:`, `blob:` são rejeitados e registrados com o motivo.
- Somente GET. Formulários são **mapeados e nunca enviados** (nem GET); formulários com ação fora do escopo são
  registrados como rejeitados, sem requisição.
- Três identidades separadas: página (rota + nomes de parâmetros: controla visitas e ciclos), URL de análise
  (rota + pares nome/valor) e inventário de parâmetros.
- Limites (`--crawl-depth`, `--crawl-pages`, `--crawl-links-per-page`, `--crawl-forms`, `--crawl-requests`,
  `--crawl-duration`, `--crawl-delay`, `--crawl-concurrency` (somente 1)); `--crawl-requests` nunca ultrapassa o
  orçamento global `--max-requests`. Em HTTP 429/503 o crawl para, registra `Retry-After` e não retenta.
- Valores de parâmetros com nomes sensíveis (token, senha, sessão…) e campos de senha/CSRF são omitidos do relatório.
- No modo `all`, `headers` e `xss` reutilizam as respostas das páginas visitadas; achados de cabeçalhos repetidos entre
  páginas são consolidados e parâmetros já testados em outra página não são testados de novo.
- Não faz: autenticação, XSS armazenado, DOM XSS, envio de POST, execução de JavaScript.

## Módulo dom (DOM XSS, análise estática)

```bash
python cli.py scan http://127.0.0.1:8000 --module dom --allow-local --output dom.json
python cli.py scan http://127.0.0.1:8000 --module all --allow-local   # inclui as páginas do crawler
```

- Coleta scripts inline e externos **da mesma origem** (via `classify_url`, cliente HTTP e orçamento global);
  outros domínios, `javascript:`/`data:` e tipos não JavaScript são registrados como ignorados e nunca requisitados.
- Tokenizador (`core/js_tokens.py`) + parser leve (`core/js_parser.py`) em Python puro, sem dependências.
- Rastreia source → variáveis → sink: `let/const/var`, reatribuição, concatenação, template strings, destructuring,
  `URLSearchParams`/`URL`, métodos de string e funções locais. Em handlers de `message`, só `event.data` é source.
- Sinks de HTML, de execução JS, de navegação (só com valor sem prefixo constante) e de script. `textContent`,
  `innerText` e `createTextNode` são seguros; `setTimeout` com função não é sink.
- Sanitização por comportamento (bibliotecas conhecidas por nome qualificado exato; `.replace` global com entidades),
  nunca pelo nome (`sanitize`, `escape`…). Sanitização inadequada ao contexto mantém o finding.
- Nunca CONFIRMED. Confiança: ALTA fluxo direto; MÉDIA rastreamento parcial/cookie/referrer/origin checada; BAIXA chamada
  não analisada ou sanitização parcial. Limites: `--dom-scripts`, `--dom-script-size`, `--dom-total-size`, `--dom-time`,
  `--dom-findings`, `--dom-ast-nodes`.
- Limitações: sem execução/navegador; sem fluxos entre arquivos, `eval` indireto, propriedades computadas, closures complexas,
  manipuladores `onclick="..."` em atributos HTML; código minificado pode ser rastreado de forma incompleta.

## Próxima etapa

Autenticação e demais recursos da Etapa 4 (não iniciados; aguardam autorização).
