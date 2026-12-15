# IP Intelligence

Ferramentas independentes para enriquecer endereços IPv4 e IPv6 com dados do [IPinfo](https://ipinfo.io/):

| Componente | Quando usar | Resultado |
|---|---|---|
| [CLI Go](go/) | Analisar eventos em lote e comparar duas amostras | Relatórios CSV e JSON |
| [API Rust](rust/) | Consultar um IP por vez a partir de outro serviço | JSON com cache em memória |

## Ambiente e estrutura

Na raiz, revise o [`mise.toml`](mise.toml), execute `mise trust` e `mise install`. Com o mise ativado no shell, `go version` deve mostrar **1.27.5** e `rustc --version`, **1.100.1**. Sem ativação, use `mise exec --` antes de cada comando.

- `go/cmd/ip-intel` inicia a CLI. `go/internal` separa a execução (`app`), leitura (`input`), cliente HTTP (`ipinfo`) e saída (`report`).
- `rust/src/main.rs` inicia a API. `lib.rs` monta o serviço; `config`, `router`, `handlers`, `ip`, `provider` e `singleflight` separam configuração, rotas, validação e consultas.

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

Use um evento por linha: TXT com um IP ou CSV separado por vírgulas com cabeçalho `ip`, `clientIp` ou `httpRequest.clientIp`. Repetições contam para a frequência. `attack_*` identifica a amostra de entrada e `control_*` a comparação opcional. Esses nomes não indicam uma classificação automática.

A CLI deduplica a união das amostras antes de consultar. `-max-ips` limita os IPs únicos (padrão 10.000), `-batch` define o tamanho do lote (padrão 100, máximo 1.000) e `-pause` controla o intervalo (padrão 250 ms). Cada IP pode consumir cota individualmente. Respostas 429 ou 5xx permitem até duas novas tentativas, que podem consumir cota adicional. Não há cache entre execuções.

| Arquivo | Conteúdo |
|---|---|
| `ips.csv` | Frequências, status, instante, plano, ASN, localização, operadora, prefixo e indicadores por IP |
| `groups.csv` | IPs únicos e eventos por dimensão e amostra |
| `summary.json` | Agregações, cobertura e contagem de linhas inválidas |

Use um diretório por execução: arquivos de mesmo nome são substituídos. Em falha definitiva do provedor, a CLI interrompe os lotes, grava resultados parciais e termina com código 1. IPs sem resposta válida aparecem como `unavailable`. Verifique o código de saída antes de processar os arquivos.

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

`GET /healthz` retorna `ok` sem consultar o provedor. `GET /v1/ips/{ip}` retorna `ip`, `plan`, `observed_at`, `asn`, `as_name`, `as_domain`, `as_type`, `country_code`, `region`, `city`, `carrier`, indicadores `is_*`, `privacy_service`, `proxy_last_seen` e `proxy_percent_days_seen`.

| HTTP | Significado |
|---|---|
| 400 | Endereço inválido ou fora dos intervalos aceitos |
| 401 | Chave ausente ou inválida |
| 502 | Falha do provedor ou dados indisponíveis |
| 503 | Capacidade local esgotada ou limite do provedor atingido |

| Variável | Padrão |
|---|---|
| `IPINFO_PLAN` | `lite` |
| `LISTEN_ADDR` | Tem prioridade sobre `PORT`; sem ambos, `127.0.0.1:8080` |
| `PORT` | Quando definida, escuta em `0.0.0.0:PORT` |
| `CACHE_TTL_SECONDS` | `21600` |
| `CACHE_MAX_ENTRIES` | `50000` |
| `MAX_CONCURRENT_LOOKUPS` | `16` |

### Consultas simultâneas

Na API, chamadas para o mesmo IP normalizado compartilham uma requisição HTTP e uma vaga de concorrência. Se um cliente desconectar, os demais continuam. Quando o último sai, a busca pendente é descartada. Erros são compartilhados só durante a chamada; apenas sucessos entram no cache local.

No Go, o mesmo cliente agrupa lotes simultâneos com o mesmo conjunto de IPs, independentemente da ordem, inclusive nas retentativas. Cada chamador pode cancelar sua espera; a operação compartilhada tem prazo de 90 segundos. A CLI processa lotes sequencialmente e já deduplica as entradas antes de enviá-las. Nenhum dos mecanismos agrupa processos ou réplicas diferentes.

## Implantar a API

O [Dockerfile](Dockerfile) usa a raiz do repositório como contexto. O builder roda na arquitetura da máquina de build. O [script de compilação](docker/build.sh) usa `cargo build` para a arquitetura nativa e `cargo zigbuild` para cruzar entre `linux/amd64` e `linux/arm64`. O mise fornece Rust, Zig e cargo-zigbuild nas versões do projeto. O `rust-version` em `rust/Cargo.toml` é o mínimo compatível.

A camada de dependências usa `Cargo.lock` e é reutilizada em alterações restritas ao código. O alvo GNU usa a glibc 2.41 do Debian trixie. A etapa final apenas copia o binário e o pacote de certificados, sem executar comandos da arquitetura de destino. Não precisa de QEMU para construir a imagem. O serviço roda sem root.

Cadastre `IPINFO_TOKEN` e `SERVICE_API_KEY` no ambiente de execução, nunca no build. Use TLS e limite o acesso ao serviço. Evite registrar URLs com IPs ou cabeçalhos de autorização.

**Railway:** selecione a raiz do repositório e use [`railway.toml`](railway.toml). Deixe `LISTEN_ADDR` ausente para usar a porta fornecida pela plataforma. O health check é `GET /healthz`.

**VPS via Uirapuru:** o Dalaran é ARM64. Na máquina de desenvolvimento, a partir da raiz, valide o build com `docker buildx build --platform linux/arm64 --load -t ip-intelligence:arm64 .`. Para publicar no GHCR, registre as alterações em um commit, autentique o Docker no registry e execute em Bash:

```bash
TAG=$(git rev-parse HEAD)
docker buildx build --platform linux/arm64 --push -t "ghcr.io/lucaswilliameufrasio/ip-intelligence:$TAG" .
```

Para servir também hosts x86-64 com a mesma tag, use `--platform linux/amd64,linux/arm64` no comando de publicação. A VPS apenas baixa e executa a imagem.

1. O [`uirapuru.toml`](uirapuru.toml) usa o target `default` e não cria rota pública. O hub exige o nome de um cluster existente: se o seu não se chama `default`, ajuste `cluster`. Troque `latest` pela tag publicada.
2. Configure as duas variáveis `secure` no hub e conceda acesso à imagem se o pacote for privado. Ajuste `IPINFO_PLAN` conforme a assinatura.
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
