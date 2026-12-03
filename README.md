# Remnawave DNS Guard RU agent

Multiple checkers are supported by the backend. Every checker probes every enabled IP independently, including auto-excluded addresses. To add a node, deploy this agent with the existing `CONTROL_PLANE_URL` and shared `AGENT_TOKEN`, and a **unique, stable `AGENT_ID`** (for example `ru-spb-provider-2`). It registers automatically; no DNS Guard configuration or restart is needed. Never run independent nodes with the same default `ru-1` ID. Per-checker state and outcomes appear in the panel. Failure threshold on any healthy checker can exclude an IP; recovery requires the success threshold on every currently healthy connected checker. A disconnected checker does not itself count as a target failure. The existing wire protocol is unchanged.


Standalone Go worker for [DNS Guard backend](https://github.com/mitetenov/remnawave-dns-guard-backend).
The [frontend](https://github.com/mitetenov/remnawave-dns-guard-frontend) is maintained separately.

## Run with Docker Hub images

For a new checker, download `docker-compose.yaml` and `.env`. For a bridge, also follow the [NGINX bridge setup](#nginx-bridge) before starting Compose.

```sh
umask 077
mkdir -p /opt/remnawave-dns-guard-agent
cd /opt/remnawave-dns-guard-agent
curl -fsSLo docker-compose.yaml https://raw.githubusercontent.com/mitetenov/remnawave-dns-guard-agent/main/docker-compose.yaml
curl -fsSLo .env https://raw.githubusercontent.com/mitetenov/remnawave-dns-guard-agent/main/.env.example
chmod 600 .env
# Fill CONTROL_PLANE_URL and AGENT_TOKEN before starting.
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose logs --tail=100 agent
```

The Compose file uses `mitetenov/remnawave-dns-guard-agent:latest` directly.
For reproducible deployment or rollback, replace the tag in `image:` with a
`sha-<full commit SHA>` tag. The published image targets Linux AMD64.

The worker loads settings through `env_file: .env`; the path is relative to
`docker-compose.yaml`. Compose checks that the file exists, and the worker
validates required values at startup. Preserve the existing `.env` when updating
an installation instead of downloading the example over it.

## Независимые маршруты из панели

Агент **1.4.0+** получает настройки на странице «Агенты → нужный агент». Два независимых переключателя:

- **Напрямую:** агент → VLESS-нода → тестовый HTTPS-сайт.
- **Через SOCKS5:** агент → SOCKS5 → VLESS-нода → тестовый HTTPS-сайт.

Новый агент проверяет напрямую. В поле панели введите только `IP:PORT:LOGIN:PASS`, например `192.0.2.10:1080:login:password`, затем включите SOCKS5-маршрут. Форма сама преобразует ввод в SOCKS5 URL и экранирует специальные символы учётных данных. Перезапуск не нужен. Выключение маршрута сохраняет URL; удаление URL выключает только SOCKS5. Оба переключателя выключены — агент продолжает опрашивать панель без проб.

Оба маршрута выполняют полноценные независимые Xray-пробы с сохранением TLS/REALITY/SNI/XHTTP/ALPN. Отказ VLESS в любом включённом маршруте проваливает общий чек. Сбой SOCKS5 пропускает только его результат: прямая проверка и её серия продолжают учитываться. Если нет достоверных результатов, чек неопределённый и не считается ни успехом, ни отказом ноды. DNS-решения принимаются по существующим порогам пула. В результатах IP панель показывает оба маршрута отдельно.

Кнопка «Проверить прокси» проверяет аутентификацию и HTTPS с самого агента, включая при выключенных маршрутах. Агент **1.5.0+** также проверяет введённый прокси до сохранения: отдельное задание выполняется параллельно рабочим пробам и отправляет результат через отдельный endpoint. Его успех, ошибка или устаревший ответ не меняют рабочий URL, контроль здоровья и серии VLESS-проверок. Ответ появляется после следующего poll (тайм-аут панели — 60 секунд). На странице агента сохранённые данные и поле ввода отображаются открытым текстом в формате `IP:PORT:LOGIN:PASS`; в базе панели URL остаётся зашифрованным. Панель показывает задержку и внешний IP, если доступен стандартный Cloudflare trace из CONTROL_URLS. Прокси также проверяется до/после его проб; прямой контроль проверяется отдельно. Возвращение прокси требует новых VLESS-результатов для восстановления DNS: старые пропущенные пробы не становятся успешными автоматически.

Связь агента с панелью остаётся прямой, токен не передаётся прокси. SOCKS5 разрешает домены контрольных запросов удалённо. Приватный/локальный прокси должен быть доступен из контейнера агента (`127.0.0.1` — сам контейнер). При ротации IP разные соединения могут использовать разные выходы. Контрольный HTTPS не доказывает доступность конкретного IP/порта ноды: такая ошибка определяется как недоступность VLESS по выбранному маршруту.

Сначала обновите агент до 1.5.0+, затем backend/frontend. Агент 1.4 сохраняет обычные маршруты и проверку сохранённого прокси; проверка до сохранения требует 1.5.0+. Обновлённый агент со старым backend сохраняет прежний прямой протокол. Новые backends не разрешают включать SOCKS5 для старого агента. Смена маршрутов/URL отзывает старые задания и серии только этого агента. Одновременно запускаются не более четырёх Xray-процессов.

## RU probe worker

Run on a Linux Docker host with a Russian egress connection. The worker polls
the backend with its dedicated bearer token, validates leased jobs, and runs up
to four separate Xray processes concurrently. Auto-excluded targets remain
assigned by the backend and are probed normally. No incoming public ports,
Remnawave token, or Cloudflare token are needed.

Required environment: `CONTROL_PLANE_URL=https://guard.example.com` and
`AGENT_TOKEN` (at least 32 characters, matching backend). Optional settings:
`AGENT_ID=ru-1`, `XRAY_BIN=/usr/local/bin/xray`, comma-separated `CONTROL_URLS`
and `PROBE_URLS`. Defaults are documented in the [backend contract](https://github.com/mitetenov/remnawave-dns-guard-backend/blob/main/CONTRACT.md). Both URL
lists are explicit operator-configured allowlists of one to four HTTPS URLs.
URLs cannot contain credentials or fragments. `ALLOW_INSECURE_HTTP=true` permits
a private/plain-HTTP backend endpoint for development only; control and tunneled
probe URLs must remain HTTPS. Production direct requests validate all DNS
answers as public, connect to a validated address, and preserve certificate
verification and SNI. No redirects are followed, and bearer tokens are sent
only to the configured backend.

Direct-route batches check direct controls before polling and again before
posting results. The first URL in `CONTROL_URLS` is preferred. If it fails or
takes longer than 150 ms, the agent starts the remaining requests in parallel.
The first 2xx/3xx response confirms connectivity and cancels outstanding
requests. If this connection goes unhealthy, direct results are skipped; independent SOCKS5 results remain
usable. SOCKS5 health checks apply only to that route. If neither route has
valid evidence, the result is inconclusive rather than a target failure. Target
results are never submitted based solely on a tunnel-independent TCP connection.
Each target must carry an HTTP(S) request through its exact IPv4 VLESS or Hysteria2 outbound.
The backend heartbeat freshness is 90 seconds, and the normal bounded batch
takes at most approximately 40 seconds after the initial heartbeat without a
proxy. SOCKS5 adds two bounded connectivity checks and reports; batches remain
within the 90-second heartbeat freshness window.

Direct and SOCKS5 probes share a worker queue with a combined limit of four
Xray processes. A slow probe on one route does not block idle workers from
starting the other route. A zero `poll_after_seconds` hint refills completed
batches immediately; idle or paused polls wait at least one second. Updated
backends normally request a ten-second wait only when no jobs were issued.
Direct connections alternate validated IPv6/IPv4 addresses with a bounded
fallback race, so a blackholed first address cannot use the entire deadline.

Supported profiles: VLESS over TCP/RAW or XHTTP, using TLS or REALITY; Hysteria2 over UDP/QUIC with TLS. TCP maps to
Xray `network: raw`; contract `public_key` maps to the current REALITY `password`
key. TLS certificate verification stays enabled. XHTTP supports `auto`,
`packet-up`, `stream-up`, and `stream-one`; Vision flow is supported only for
TCP/RAW. UUID, public IPv4, port, SNI/host, REALITY key, short ID, fingerprint,
path, and mode are validated. There is no raw configuration or command endpoint.

Agent **1.1.0+** accepts optional `xhttp_extra` (a JSON object up to 16 KiB)
and passes it unchanged to `xhttpSettings.extra`. Supported fields follow the
pinned Xray v26.10.21 `SplitHTTPConfig`: padding/obfuscation, headers, upload/post
parameters and xmux. Unknown fields and non-null `downloadSettings` are rejected:
a separate download connection could bypass the job IP. Outer path/host/mode
keep their upstream Xray precedence. Legacy profiles omit `xhttp_extra`.
Upgrade the agent before the backend/frontend; updated backends lease profiles
with extra only to stable agents >=1.1.0. Pure config tests cover all eight
XHTTP TLS/REALITY modes with padding, headers and xmux.

Agent **1.2.0+** accepts optional TLS `alpn` as an ordered list and passes it
to `tlsSettings.alpn`. Empty/missing lists keep Xray defaults. Protocol IDs are
bounded printable ASCII strings; `fromMitm` and nonempty REALITY ALPN are rejected.
Updated backends lease profiles with ALPN only to stable workers >=1.2.0.
Pure config tests include Firefox + XHTTP packet-up + GET/header upload
extra + `h2,http/1.1`, using synthetic credentials and addresses. TLS certificate
verification remains enabled.

Agent **1.8.0+** supports VLESS TCP/RAW ClientHello fragmentation. The optional
`vless_fragment` profile field carries `packets: "tlshello"`, `length` and
`delay` into the target outbound's Xray `streamSettings.finalmask.tcp`.

## Hysteria2

Агент **1.6.0+** проверяет Hysteria2 через закреплённый Xray v26.10.21.
Профиль использует `protocol: "hysteria2"`, `transport: "udp"`, `security: "tls"`,
`port`, `server_name` и необязательный `password` (в том числе `логин:пароль`).
Обфускация Salamander задаётся через `obfs: "salamander"` и `obfs_password`.
Поле `pin_sha256` — SHA-256 сертификата из 64 hex-символов, если требуется
закрепить сертификат. ALPN — `h3`. UUID, REALITY, flow и XHTTP для Hysteria2 не применяются.

Агент **1.7.0+** передаёт необязательный `hysteria_congestion` (`bbr`, `reno`
или `brutal`) в настройки QUIC Xray. Это позволяет сохранить алгоритм из
параметра `fm` ссылки Remnawave. Без поля применяются настройки Xray по умолчанию.

Пробы используют точный IPv4 задания; SNI и пароли сохраняются. Через SOCKS5
требуется поддержка UDP ASSOCIATE и работающая передача UDP. HTTPS-проверка
самого прокси подтверждает только TCP; она не гарантирует работу UDP.
Для самоподписанного сертификата нужен SHA-256: закреплённый Xray не принимает
отключение проверки через `insecure=1` без `pinSHA256`. Контрольные HTTPS-запросы
агента и соединение с панелью сохраняют проверку сертификатов.

Обновите все активные агенты до 1.6.0+, затем backend и frontend.
Backend не выдаёт Hysteria2-задания старым агентам. Поля нового протокола
не добавляются в VLESS-профили, поэтому прежние VLESS-пулы совместимы со старыми агентами.

Xray configs are private temporary files (0600); each process is terminated and
waited for, with forced kill fallback, before its config is deleted. Only
enumerated reasons are submitted to the backend; Xray stdout/stderr are suppressed.
The worker handles SIGTERM/SIGINT and reaps its Xray child processes itself.
A read-only root filesystem is supported when `/tmp` is writable (e.g. a tmpfs);
no persistent volume is needed.

`dns-guard-agent --healthcheck` verifies an authenticated backend poll
completed within 180 seconds. This verifies worker progress; RU control-health
status is reported separately in the backend/UI. The healthcheck never polls or
leases extra jobs. Network failures are retried at the next polling interval.

## Request failure logs

Failed direct control checks and backend API requests emit one JSON record per
request to the container log. Successful requests are quiet. A failed control
is logged even when another control succeeds and the agent remains healthy.
After the first successful control, unfinished alternatives are canceled;
their diagnostics may report cancellation instead of a later timeout.

```json
{"event":"request_failed","time":"2026-10-22T12:29:13Z","kind":"control","method":"GET","url":"https://ya.ru","duration_ms":5000,"phase":"dns","reason":"timeout"}
```

`kind` distinguishes `control` and `backend`; `phase` identifies DNS resolution,
TCP connection, TLS handshake, HTTP response, response-body parsing, or address
policy rejection. `reason` distinguishes timeouts, DNS lookup failures, refused
or reset connections, certificate failures, and invalid backend responses.
`http_status` is included when a response was received, for example 403 or 503.
The logs omit URL credentials, query strings, fragments, headers, request/response
bodies, and raw error text. Existing backend error codes and control-health
decisions are unchanged.

On the RU host, inspect failures with:

```sh
docker compose logs --timestamps --since 1h agent
```

## Build and checks

Build context is the repository root:

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dns-guard-agent ./cmd/agent
docker build --platform linux/amd64 -t dns-guard-agent .
```

Go 1.27.3 builds a static worker with no third-party Go dependencies. The
multi-stage build downloads only the official Linux AMD64 Xray archive and
checks the official `.dgst` SHA2-256 value before extracting only `xray`.
The default is pinned to `XRAY_VERSION=v26.10.21`. Override with a deliberately reviewed release via
`--build-arg XRAY_VERSION=v...`; prereleases are not selected automatically.

The Alpine Go toolchain is shared with the backend build. Xray is downloaded in
an independent stage containing only its downloader and the reviewed version;
worker source changes reuse this stage. The stable Xray binary is copied before
the worker in independent `COPY --link` layers. BuildKit caches Go compilation
on the same builder, while CI exports ordinary layers with `type=gha,mode=max`;
cache-mount contents themselves are not exported by that layer cache. Tests and
documentation are excluded from the build context.

The Go suite keeps isolated profile/schema, protocol and allowlist checks, release checksum tests with injected downloads, heartbeat file checks and local in-process fake HTTP/TLS adapters. SOCKS5 tests use a local in-process proxy/TLS adapter to verify credentials, remote DNS and failed egress. Child-process and native Xray runtime test harnesses are not part of CI.
The runtime starts from `scratch` and contains only the static worker, official
static Xray executable, CA certificates, and writable temporary directory. It
has no shell or package manager and runs as numeric UID/GID `10001:10001`.
Production images and Xray downloads are AMD64-only. Native developer builds can
run on other hosts for local tests, but no ARM images are published. The agent
has no Python runtime, package installer, UI, or listener.

Official sources:

- Stable release: https://github.com/XTLS/Xray-core/releases/tag/v26.10.21
- Transport: https://xtls.github.io/en/config/transport.html
- REALITY: https://xtls.github.io/en/config/transports/reality.html
- RAW: https://xtls.github.io/en/config/transports/raw.html
- XHTTP: https://xtls.github.io/en/config/transports/xhttp.html

## CI

Every push and pull request verifies modules, formatting, vet, golangci-lint, unit/race tests, production builds and Compose, then builds the AMD64 Docker image. The build downloads and verifies the pinned Xray archive but does not execute native runtime integration tests. After validation main publishes the existing latest and sha-<full commit SHA> tags. PRs do not publish or deploy.

Repository variables: `DOCKERHUB_USERNAME`, `DOCKERHUB_IMAGE`.
Repository secret: `DOCKERHUB_TOKEN` with Read & Write permissions.
Backend and agent have independent unit tests; neither service requires the other checkout for CI.

Go checks use Go 1.27.3, module verification/tidy, gofmt, vet, golangci-lint v2.15.0, unit/race tests and production builds. CI uses Ubuntu 26.04; Actions are pinned to reviewed release commits. Dependabot checks Go, Actions and Docker weekly. PR image validation never publishes; publication remains gated on the existing checks.

<a id="nginx-bridge"></a>

## Диагностика моста NGINX (агент 1.9+)

1. Обновите backend, панель и сетевые чекеры. На чекере укажите стабильный `AGENT_ID`, по которому узнаете сеть пользователя. Для проверки входа должен быть включён прямой маршрут чекера.
   Для линии «Чекер → нода» нужен сетевой чекер версии **1.10+**. Он подключается напрямую к настроенному IPv4 и порту конечного сервера по TCP или проверяет ответ QUIC по UDP. Для Salamander используется пароль обфускации из профиля пула. На самом мосту достаточно версии 1.9.
2. Запустите ещё один экземпляр агента на хосте NGINX с теми же `CONTROL_PLANE_URL` и `AGENT_TOKEN`, уникальным `AGENT_ID` (например, `bridge-msk-01`) и **`AGENT_ROLE=bridge`**. Укажите роль до первого запуска. Такой агент опрашивает отдельную очередь. Разместите его с тем же исходящим маршрутом к серверу, которым пользуется NGINX. Если NGINX использует отдельный network namespace или policy routing, обеспечьте тот же маршрут для агента.
3. В карточке узла откройте **Настроить диагностику**. Укажите ID агента моста, входной порт NGINX и публичный IPv4 с портом конечного сервера из `proxy_pass`. Сохраните. Интервал берётся из настроек пула. **Проверить сейчас** ставит участки в очередь вместе с обычной проверкой пула. Индикатор выполнения этого действия отслеживает сквозные проверки.
4. Для VLESS/XHTTP по TCP используется установление соединения с рабочим портом на каждом участке. Сквозная проверка отдельно проверяет профиль и HTTPS-запрос через туннель.

Для моста скачайте `docker-compose.bridge.yaml` рядом с основным `docker-compose.yaml` и добавьте строку `COMPOSE_FILE=docker-compose.bridge.yaml` в существующий `.env`. После этого обычные команды Compose запускают один сервис `agent` в роли `bridge` с лимитами **0,5 CPU и 64 МиБ**. Для чекеров основной файл задаёт 2 CPU и 512 МиБ.

```sh
curl -fsSLo docker-compose.bridge.yaml https://raw.githubusercontent.com/mitetenov/remnawave-dns-guard-agent/main/docker-compose.bridge.yaml
docker compose config --quiet
docker compose pull
docker compose up -d
```

Агент 1.11+ отправляет до четырёх результатов диагностики одним запросом, если backend объявил поддержку в ответе на опрос. С более ранним backend агент продолжает отправлять результаты по одному.

При раскатке через Ansible сохраните действующий ключ backend в Ansible Vault один раз. На всех мостах используйте один шаблон `.env.j2` и стабильные имена хостов в inventory.

```jinja2
CONTROL_PLANE_URL={{ dns_guard_url }}
AGENT_TOKEN={{ vault_dns_guard_agent_token }}
COMPOSE_FILE=docker-compose.bridge.yaml
AGENT_ROLE=bridge
AGENT_ID=bridge-{{ inventory_hostname }}
```

### Hysteria2 по UDP

На входе NGINX должен сам отвечать на диагностическую датаграмму. Пример для **того же UDP-порта**, что используют клиенты, находится в [конфигурации stream](examples/nginx/hysteria-stream.conf) и [модуле njs](examples/nginx/bridge.js). Нужны модули NGINX stream и stream-js. Перенесите `bridge.js` по пути из `js_import`, укажите исходящие IP сетевых чекеров в `geo`, используйте существующий upstream и интегрируйте `js_preread` и выбор назначения в действующий `server`. Сохраните его параметры пересылки. Перед перезагрузкой проверьте конфигурацию через `nginx -t`. На контрольную датаграмму с разрешённого адреса отвечает локальный обработчик. Обычные пакеты передаются штатному upstream.

На втором участке агент моста отправляет на рабочий UDP-порт сервера запрос согласования версии QUIC и проверяет идентификаторы соединения в ответе. Для Salamander используется пароль обфускации из сохранённого Hysteria2-профиля пула. Таймаут означает отсутствие ответа на эту пробу. При отключённом на сервере согласовании версий этот участок может показывать таймаут при успешной сквозной проверке.

Документация протоколов и модулей: [NGINX stream-js](https://nginx.org/en/docs/stream/ngx_stream_js_module.html#js_preread), [QUIC Version Negotiation](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2.1), [Hysteria2](https://v2.hysteria.network/docs/developers/Protocol/).
