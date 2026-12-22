# IP Intelligence

Ferramentas independentes para enriquecer endereços IPv4 e IPv6 com dados do [IPinfo](https://ipinfo.io/):

| Componente | Quando usar | Resultado |
|---|---|---|
| [CLI Go](go/) | Analisar eventos em lote e comparar duas amostras | Relatórios CSV e JSON |
| [API Rust](rust/) | Consultar um IP por vez a partir de outro serviço | JSON com cache em memória |

## Ambiente e estrutura

Na raiz, revise o [`mise.toml`](mise.toml), execute `mise trust` e `mise install`. Com o mise ativado no shell, `go version` deve mostrar **1.27.5** e `rustc --version`, **1.100.1**. Sem ativação, use `mise exec --` antes de cada comando.

- `go/cmd/ip-intel` inicia a CLI. `go/internal` separa a execução (`app`), leitura (`input`), cliente HTTP (`ipinfo`), classificação offline (`openasn`) e saída (`report`).
- `rust/src/main.rs` inicia a API. `lib.rs` monta o serviço; `config`, `router`, `handlers`, `ip`, `provider`, `openasn` e `singleflight` separam configuração, rotas, validação, consultas e classificação offline.

## Experimente sem token

Com Go 1.27.5 ou superior, execute na raiz do repositório:

```sh
cd go
go build -o ip-intel ./cmd/ip-intel
printf 'ip\n8.8.8.8\n1.1.1.1\n::ffff:8.8.8.8\n127.0.0.1\n' > exemplo.csv
./ip-intel -input exemplo.csv -dry-run
```

O resultado indica **2 IPs únicos, 1 lote e 1 linha inválida**. O endereço mapeado em IPv6 conta como outro evento de `8.8.8.8`. O loopback é descartado. `-dry-run` não envia dados nem grava relatórios.

## Consultas ao IPinfo

Configure `IPINFO_TOKEN` no ambiente do processo. A CLI e o serviço enviam ao IPinfo somente os endereços consultados, sem as demais colunas dos eventos. Use dados autorizados e mantenha entradas, relatórios e credenciais fora do Git.

O padrão [Lite](https://ipinfo.io/developers/lite-api) fornece ASN e país. `core`, `plus` e `max` selecionam o endpoint pago; a assinatura do token determina os campos disponíveis. Escolha o plano correspondente à assinatura. Consulte a documentação de [lotes](https://ipinfo.io/developers/batch-enrichment-api) e [Max](https://ipinfo.io/developers/max-api) para cobertura e limites.

### CLI Go

Dentro de `go/`, com o token configurado:

```sh
./ip-intel -input exemplo.csv -out report-lite
./ip-intel -input eventos.csv -control controle.txt -plan max -out report-max -max-ips 20000
./ip-intel -help
```

Use um evento por linha: TXT com um IP ou CSV separado por vírgulas com cabeçalho `ip`, `clientIp` ou `httpRequest.clientIp`. Num CSV, uma coluna opcional `timestamp` ou `@timestamp` habilita a análise por tempo descrita abaixo. Repetições contam para a frequência. `attack_*` identifica a amostra de entrada e `control_*` a comparação opcional. Esses nomes não indicam uma classificação automática.

A CLI deduplica a união das amostras antes de consultar. `-max-ips` limita os IPs enviados ao IPinfo (padrão 10.000); acima dele a execução para antes de qualquer consulta, e `-dry-run` apenas avisa. `-batch` define o tamanho do lote (padrão 100, máximo 1.000) e `-pause` controla o intervalo (padrão 250 ms). Cada IP pode consumir cota individualmente. Respostas 429 ou 5xx permitem até duas novas tentativas, que podem consumir cota adicional. Não há cache entre execuções.

| Arquivo | Conteúdo |
|---|---|
| `ips.csv` | Frequências, status, instante, plano, ASN, localização, operadora, prefixo e indicadores por IP |
| `groups.csv` | IPs únicos e eventos por dimensão e amostra |
| `summary.json` | Agregações, cobertura e contagem de linhas inválidas |

Use um diretório por execução: arquivos de mesmo nome são substituídos. Em falha definitiva do provedor, a CLI interrompe os lotes, grava resultados parciais e termina com código 1. IPs sem resposta válida aparecem como `unavailable`. Verifique o código de saída antes de processar os arquivos.

#### IPs presentes nas duas amostras

Com `-control`, `summary.json` registra em `overlap` quantos IPs estão nas duas amostras e quantos eventos de controle eles somam; `-dry-run` mostra o mesmo. Um atacante que cai na regra do controle distorce as razões entre as amostras. `-exclude-overlap` tira esses IPs do controle, inclusive de `windows.csv`, e mantém a amostra de entrada intacta. A execução falha se o controle ficar vazio.

A opção também remove clientes legítimos que dividem o IP com o atacante, como em redes móveis com CGNAT, então o controle filtrado parece mais separado do ataque do que é. Compare o resultado com e sem a opção.

#### Análise por tempo (opcional)

Quando o CSV de entrada ou de controle tem a coluna `timestamp` (ou `@timestamp`), a CLI aceita três formatos: RFC 3339 (`2026-12-21T14:05:06Z`), o formato do CloudWatch Logs Insights em UTC (`2026-12-21 14:05:06.000`) e época Unix em segundos ou milissegundos, como o campo `timestamp` dos logs do AWS WAF. Linhas com data inválida contam como inválidas. TXT e CSV sem a coluna seguem como antes.

Com datas, o relatório ganha:

- `windows.csv`: uma linha por janela e amostra, com `events`, `unique_ips`, `events_with_asn`, `distinct_asns`, `top_asn`, `top_asn_event_share`, `top3_event_share` e `top10_event_share`. As fatias são calculadas sobre os eventos com ASN, que vem do IPinfo quando houver e do OpenASN nos demais casos. `-window hour` (padrão) ou `-window day` define a janela, sempre em UTC.
- Em `ips.csv`, as colunas `first_seen`, `last_seen`, `active_hours` (horas distintas com evento) e `max_events_per_hour`. Um IP com muitas horas ativas e pico baixo é o padrão que passa por limite de taxa.
- Em `summary.json`, `window` e `time_range` com a primeira e a última data de cada amostra. `-dry-run` também mostra esse intervalo.

Se só uma das amostras tiver datas, a outra não aparece em `windows.csv` e as colunas de tempo dos IPs refletem apenas os eventos datados.

#### Classificação offline com OpenASN (opcional)

`-openasn DIR` classifica cada IP localmente com o [OpenASN](https://github.com/openasn/openasn) (dados CC0, perfil `core-v1`): `residential_isp`, `mobile`, `business`, `hosting`, `vpn`, `enterprise_gateway`, `education`, `government` ou `unknown`. O OpenASN também tem `private` e `cgnat`, mas a CLI descarta esses endereços na leitura, então eles nunca aparecem nem podem ser usados em `-skip-verdicts`. Nenhum IP sai da máquina e não há consumo de cota. Baixe uma versão semanal fixa, que não é reescrita:

```sh
mkdir -p ~/openasn && cd ~/openasn
for f in openasn-ipv4.bin openasn-ipv6.bin SHA256SUMS; do
  curl -fsSLO "https://github.com/openasn/openasn/releases/download/v2026.12.20/$f"
done
sha256sum -c --ignore-missing SHA256SUMS
```

Com `SHA256SUMS` no diretório, a CLI confere os dois artefatos e recusa o carregamento se não baterem. Com `-dry-run`, imprime a distribuição de vereditos das duas amostras sem token nem rede. Na execução normal, acrescenta ao fim de `ips.csv` as colunas `openasn_verdict`, `openasn_sources` (regras separadas por `|`), `openasn_asn` e `openasn_asn_match` (ASN do OpenASN igual ao do IPinfo), e a `groups.csv` as dimensões `openasn_verdict`, `openasn_asn_match` e `openasn_verdict_by_ipinfo_{hosting,vpn,mobile}`. `summary.json` registra `openasn_build`, as contagens de `openasn_asn_match` e `openasn_agreement`: para `hosting`, `vpn` e `mobile`, quantos IPs únicos cada fonte marcou (`both`, `ipinfo_only`, `openasn_only`, `neither`) e quantos não têm o campo no IPinfo (`ipinfo_unknown`, comum no plano Lite).

Para economizar cota, `-skip-verdicts` deixa de enviar ao IPinfo os IPs com os vereditos listados (exige `-openasn`):

```sh
./ip-intel -input eventos.csv -control controle.txt -plan max -openasn ~/openasn -skip-verdicts hosting,vpn -out report-max
```

Os IPs pulados continuam no relatório com `status` `skipped_openasn`, campos do IPinfo vazios ou `unknown` e as colunas do OpenASN. `summary.json` registra `skipped_ips` e `skip_verdicts`. `-max-ips` passa a contar só os IPs consultados, e `-dry-run` mostra quantos seriam consultados e quantos pulados antes de gastar cota. Se nenhum IP sobrar para consulta, a execução não exige token.

Numa avaliação com listas públicas de origem conhecida (base `v2026.12.20`), `hosting,vpn` pulou 91% dos IPs de AWS EC2, 86% dos servidores do Mullvad e 58% das saídas Tor, e 4,4% das sondas RIPE Atlas domésticas, que ficam sem os dados do IPinfo. Não pule `residential_isp` nem `business`: é ali que estão Tor em conexão doméstica, proxy residencial e VPN em hospedagens pequenas, que só o IPinfo indica.

Para usar só o OpenASN, sem token e sem nenhuma consulta, use `-offline`. Todos os IPs saem com `status` e `plan` iguais a `offline`, e `-max-ips` não se aplica:

```sh
./ip-intel -input eventos.csv -control controle.txt -openasn ~/openasn -offline -out report-offline
```

Todo relatório traz em `summary.json` o bloco `asn_concentration`, que costuma separar as amostras melhor que o veredito. Para cada amostra (`attack` e `control`): `distinct_asns`, `ips_with_asn`, `events_with_asn`, a fatia dos 3 e dos 10 maiores ASNs em eventos (`top3_event_share`, `top10_event_share`) e em IPs (`top3_ip_share`, `top10_ip_share`), e os 20 ASNs com mais eventos. Cada um traz `event_share`, `ip_share`, `other_event_share` (a fatia do mesmo ASN na outra amostra) e `event_share_ratio`, a razão entre as duas fatias, `null` quando o ASN não aparece na outra amostra. O ASN vem do IPinfo quando houver e do OpenASN nos demais casos; `asn_source` conta quantos IPs vieram de cada fonte e quantos ficaram sem ASN. A concentração muda em poucos dias: compare janelas curtas contra uma linha de base, não uma lista fixa de ASNs.

Para comparar um relatório já gerado sem consultar o IPinfo, use `-from-report` com um `ips.csv` da CLI e um `-out` diferente do diretório dele:

```sh
./ip-intel -from-report report-max/ips.csv -openasn ~/openasn -out compare-max
```

Para experimentar o fluxo sem um relatório real, gere um `ips.csv` mínimo no formato da CLI:

```sh
mkdir -p exemplo-report
printf '%s\n' \
  'ip,attack_events,control_events,status,observed_at,plan,asn,as_name,as_domain,as_type,country_code,region,city,carrier,prefix_bucket,is_hosting,is_mobile,is_anonymous,is_vpn,is_proxy,is_tor,is_relay,is_res_proxy,privacy_service,proxy_last_seen,proxy_percent_days_seen' \
  '8.8.8.8,3,0,ok,2026-12-01T00:00:00Z,max,AS15169,Google LLC,google.com,hosting,US,,,,8.8.8.0/24,true,false,false,false,false,false,false,false,,,' \
  '1.1.1.1,1,2,ok,2026-12-01T00:00:00Z,max,AS13335,Cloudflare,cloudflare.com,hosting,US,,,,1.1.1.0/24,true,false,false,false,false,false,false,false,,,' \
  > exemplo-report/ips.csv
./ip-intel -from-report exemplo-report/ips.csv -openasn ~/openasn -out exemplo-compare
```

O modo grava `ips.csv` (colunas originais mais as do OpenASN), `groups.csv` só com as dimensões do OpenASN e `summary.json` com a mesma comparação e `asn_concentration`. Relatórios gerados com `-openasn` ou `-offline` já têm as colunas do OpenASN e são recusados. Não exige token nem acessa a rede. IPs com `status` diferente de `ok` entram como `ipinfo_unknown`. A classificação do OpenASN reflete a base baixada, não a data do relatório: para relatórios antigos, prefira a versão semanal mais próxima de `observed_at`.

O OpenASN não detecta proxy residencial nem Tor ou iCloud Private Relay (fontes Tier B, fora desta integração). `residential_isp` é ausência de evidência de infraestrutura, não prova de usuário legítimo. `unknown` cobre backbone tier-1 e ASNs mistos de propósito. Não bloqueie `mobile` só pelo veredito. `asn_bad_asn` indica apenas presença numa lista de hospedagem, não abuso.

Para conferir o leitor contra o painel oficial, rode em `go/` com o [`spotchecks.yml`](https://github.com/openasn/openasn/blob/main/spotchecks.yml) sem alterações: `OPENASN_DIR=~/openasn OPENASN_SPOTCHECKS=caminho/spotchecks.yml go test -count=1 -run Spotchecks -v ./internal/openasn/`.

### API Rust

Use Rust 1.100.1 com compilador C e CMake para o backend TLS. Configure `IPINFO_TOKEN` e uma `SERVICE_API_KEY` aleatória de pelo menos 32 caracteres ASCII visíveis, compartilhada com o cliente. Exemplo em Bash, a partir da raiz:

```bash
cd rust
export SERVICE_API_KEY="$(openssl rand -hex 32)"
cargo run --locked --release
```

Em outro terminal com a mesma chave:

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS -H "Authorization: Bearer $SERVICE_API_KEY" http://127.0.0.1:8080/v1/ips/8.8.8.8
```

O [contrato OpenAPI 3.1](openapi.yaml) descreve parâmetros, respostas e exemplos. `GET /healthz` retorna `ok` sem consultar o provedor. `GET /v1/ips/{ip}` retorna IP, plano, horário, dados de rede e localização e indicadores de privacidade. `GET /v1/ips/{ip}/openasn` responde só com a classificação local descrita em [OpenASN na API](#openasn-na-api-opcional).

| HTTP | Significado |
|---|---|
| 400 | Endereço inválido ou fora dos intervalos aceitos |
| 401 | Chave ausente ou inválida |
| 404 | Em `/v1/ips/{ip}/openasn`, OpenASN não configurado |
| 429 | Cota local do consumidor esgotada |
| 502 | Falha do provedor ou dados indisponíveis |
| 503 | Capacidade local esgotada, circuito aberto ou limite do provedor atingido |

| Variável | Padrão |
|---|---|
| `IPINFO_PLAN` | `lite` |
| `LISTEN_ADDR` | Tem prioridade sobre `PORT`; sem ambos, `127.0.0.1:8080` |
| `PORT` | Quando definida, escuta em `0.0.0.0:PORT` |
| `CACHE_TTL_SECONDS` | `21600` |
| `CACHE_MAX_ENTRIES` | `50000` |
| `MAX_CONCURRENT_LOOKUPS` | `16` |
| `REQUESTS_PER_MINUTE` | `600` por chave, por processo |
| `OPENASN_DIR` | Vazio (desativado); na imagem Docker, `/usr/share/openasn` |
| `ADDITIONAL_API_KEYS` | `[]` — array JSON de até 100 chaves distintas, com as mesmas regras da principal |

Use uma chave adicional por consumidor e guarde o array como segredo. A janela de 60 segundos começa no início do serviço e reinicia na primeira chamada após expirar. Toda consulta autenticada conta, inclusive em cache e com IP inválido. `GET /metrics` exige a chave principal e expõe contadores Prometheus de consultas, consultas ao endpoint do OpenASN, falhas, cache, chamadas agrupadas, rejeições e tentativas HTTP, além da soma e contagem de latências. `ipintel_provider_attempts_total` inclui retentativas e não mede o saldo faturado pelo provedor. As métricas não incluem IPs ou credenciais.

A API repete uma vez erros de conexão e respostas 5xx sem `Retry-After`, com espera variável de 50 a 199 ms. Não repete 429. Após cinco falhas consecutivas de comunicação, HTTP ou decodificação, o serviço suspende novas consultas externas por 30 segundos e admite uma tentativa de recuperação. Resultados já em cache continuam disponíveis.

### OpenASN na API (opcional)

Com `OPENASN_DIR` apontando para o diretório baixado em [Classificação offline com OpenASN](#classificação-offline-com-openasn-opcional), a API carrega a base na memória ao iniciar. Se `SHA256SUMS` estiver no diretório, os dois artefatos precisam conferir. Base ausente ou inválida impede a inicialização.

- `GET /v1/ips/{ip}` acrescenta o objeto `openasn` ao resultado do IPinfo. Sem a base, o campo é `null`. Uma falha do IPinfo continua retornando erro.
- `GET /v1/ips/{ip}/openasn` usa só a base local: não consulta o IPinfo, não gasta a cota dele e funciona quando ele está fora do ar. Exige a mesma autenticação e conta em `REQUESTS_PER_MINUTE`.

```sh
curl -fsS -H "Authorization: Bearer $SERVICE_API_KEY" http://127.0.0.1:8080/v1/ips/8.8.8.8/openasn
```

O objeto traz `verdict`, `sources`, `asn`, `category`, `network_role`, `signals`, `lookup_status` e `built_at`, a data da base. `asn` fica vazio quando só uma faixa de VPN ou datacenter cobre o IP. Valem as mesmas limitações da CLI: a base não detecta proxy residencial, Tor nem relay. `IPINFO_TOKEN` continua obrigatório para iniciar o serviço.

A imagem Docker já inclui a base `v2026.12.20`. Num teste local, a base elevou a memória do processo de cerca de 7 para 20 MiB. Para atualizar, troque a versão e os dois `--checksum` no [Dockerfile](Dockerfile) e publique uma nova imagem. Para desativar, defina `OPENASN_DIR` vazio. Fora da imagem, troque os arquivos e reinicie o serviço.

### Consultas simultâneas

Na API, chamadas para o mesmo IP normalizado compartilham uma requisição HTTP e uma vaga de concorrência. Se um cliente desconectar, os demais continuam. Quando o último sai, a busca pendente é descartada. Erros são compartilhados só durante a chamada; apenas sucessos entram no cache local.

No Go, o mesmo cliente agrupa lotes simultâneos com o mesmo conjunto de IPs, independentemente da ordem, inclusive nas retentativas. Cada chamador pode cancelar sua espera; a operação compartilhada tem prazo de 90 segundos. A CLI processa lotes sequencialmente e já deduplica as entradas antes de enviá-las. Nenhum dos mecanismos agrupa processos ou réplicas diferentes.

## Implantar a API

O [Dockerfile](Dockerfile) usa a raiz do repositório como contexto. O builder roda na arquitetura da máquina de build. O [script de compilação](docker/build.sh) usa `cargo build` para a arquitetura nativa e `cargo zigbuild` para cruzar entre `linux/amd64` e `linux/arm64`. O mise fornece Rust, Zig e cargo-zigbuild nas versões do projeto. O `rust-version` em `rust/Cargo.toml` é o mínimo compatível.

A camada de dependências usa `Cargo.lock` e é reutilizada em alterações restritas ao código. O alvo GNU usa a glibc 2.41 do Debian trixie. A etapa final apenas copia o binário e o pacote de certificados, sem executar comandos da arquitetura de destino. Não precisa de QEMU para construir a imagem. O serviço roda sem root.

Cadastre `IPINFO_TOKEN` e `SERVICE_API_KEY` no ambiente de execução, nunca no build. Use TLS e limite o acesso ao serviço. Evite registrar URLs com IPs ou cabeçalhos de autorização.

**Railway:** selecione a raiz do repositório e use [`railway.toml`](railway.toml). Deixe `LISTEN_ADDR` ausente para usar a porta fornecida pela plataforma. O health check é `GET /healthz`.

**VPS via Uirapuru:** o Dalaran é ARM64. Na máquina de desenvolvimento, a partir da raiz, valide o build com `docker buildx build --platform linux/arm64 --load -t ip-intelligence:arm64 .`. Para publicar para AMD64 e ARM64 no GHCR, registre as alterações em um commit, autentique o Docker no registry e execute em Bash:

```bash
bash docker/publish.sh ghcr.io/lucaswilliameufrasio/ip-intelligence
```

A imagem recebe a tag do SHA completo. O [workflow de publicação](.github/workflows/release.yml) usa o mesmo script em execução manual na `main` ou por tag `vX.Y.Z` (nesse caso acrescenta a tag de versão). A VPS apenas baixa e executa a imagem. O pacote GHCR tem visibilidade própria: autorize a leitura pelo cluster quando privado.

Se o primeiro push ao GHCR foi feito fora do Actions, confira em **Package settings → Manage Actions access** se o repositório tem acesso de escrita ao pacote. O workflow usa o `GITHUB_TOKEN` do repositório.

1. O [`uirapuru.toml`](uirapuru.toml) usa o target `default` e não cria rota pública. O hub exige o nome de um cluster existente: se o seu não se chama `default`, ajuste `cluster`. `TAG` aponta para uma imagem publicada. Para atualizar ou reverter, escolha o SHA publicado da versão desejada.
2. Configure as duas variáveis `secure` no hub e conceda acesso à imagem se o pacote for privado. Ajuste `IPINFO_PLAN` conforme a assinatura. Para distribuir chaves por consumidor, declare também `ADDITIONAL_API_KEYS = { kind = "secure" }` em `[service.env]` e grave o array JSON no hub.
3. Valide com `uirapuru-validate uirapuru.toml`. Confira o plano no hub e acione o deploy manual. O [Compose](compose.uirapuru.yaml) expõe a porta 8080 na rede interna, sem publicar uma porta no host.

Se precisar de acesso pelo gateway, acrescente `gateway = "nome-do-gateway"` em `[target.default]` e inclua uma rota no fim do arquivo, usando seu domínio:

```toml
[[service.route]]
host = "ip-intelligence.example.com"
path_prefix = "/"
port = 8080
edge = "required"
```

## Como interpretar

Indicadores ausentes são `null` na API e `unknown` nos CSVs. Não equivalem a `false`. Textos ausentes ficam vazios. Os prefixos `/24` e `/48` são agrupamentos analíticos, não rotas BGP. Os filtros de endereços descartam faixas privadas e especiais conhecidas, mas não verificam roteabilidade.

A classificação reflete o momento da consulta, não necessariamente o do evento. IPs compartilhados, ASN, país, VPN ou proxy não identificam uma pessoa nem comprovam abuso.

## Validação local

Os testes usam servidores HTTP locais e dados sintéticos. Não exigem credenciais do IPinfo.

```sh
(cd go && gofmt -l . && go vet ./... && go test -race ./... && go build -o ip-intel ./cmd/ip-intel)
(cd rust && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo build --locked --release)
```

Para medir o comportamento com 16 clientes locais e um provedor simulado, execute `cargo test --locked --release local_load -- --ignored --nocapture` em `rust/`. O resultado inclui também os custos do gerador de carga e do simulador no mesmo processo. Não representa a capacidade da VPS.

Referência de 15/12/2026: API `28727a9`, Linux AMD64, Ryzen 9 7900, Rust 1.100.1 em release, quatro workers Tokio e provedor HTTP local com atraso de 20 ms. Medianas de três execuções em loop fechado, sem erros. RSS observado ao fim dos cenários: 8,8 a 9,4 MiB para o processo inteiro. O limite por chave foi elevado apenas no teste.

| Cenário | Consultas por execução | Chamadas ao provedor | req/s | p95 |
|---|---:|---:|---:|---:|
| 12 IPs pré-aquecidos, sem contar o aquecimento | 1.536 | 0 | 68.139 | 0,334 ms |
| 16 rajadas de 16 consultas, um novo IP por rajada | 256 | 16 | 735 | 21,866 ms |

### Verificação opcional com o IPinfo real

Na raiz, com `IPINFO_TOKEN` e `IPINFO_PLAN` da assinatura no ambiente, execute `python3 scripts/check-ipinfo.py`. O script faz até duas consultas reais a `8.8.8.8` (individual e lote), sem retentativas, e verifica IP, ASN e país. Repita com as credenciais do outro plano para comparar Lite e pago. Essa verificação consome cota e não faz parte dos testes locais.
