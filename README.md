# Vuln Scanner — Fases 1 e 2

Análise **não destrutiva** de cabeçalhos HTTP de segurança e cookies.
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
| `core/scorer.py` | pontuação, severidade, `most_vulnerable_target` |
| `core/reporter.py` | terminal e JSON |
| `utils/validators.py` | validação de URL e proteção SSRF |
| `utils/http_client.py` | GET com IP fixado, limites e redirecionamentos |
| `utils/url_utils.py`, `utils/logger.py` | URLs/origens e logs |

Novo módulo: classe com `name` e `analyze(FetchResult) -> ModuleResult`, registrada em
`AVAILABLE_MODULES` (`core/runner.py`). Novo formato de relatório: função que recebe `ScanReport`.

## Segurança do scanner

- Somente `http`/`https`, somente GET; sem crawling.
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

- Analisa só a URL informada; sem autenticação, e normalmente há um único alvo/rota.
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

## Próxima etapa

Fase 3 — Reflected XSS e Output Encoding (não iniciada).
