# Wardgate

**Однобинарный шлюз безопасности на Rust и rootless Linux-песочница для AI-агентов и MCP-серверов.**

[![Rust](https://img.shields.io/badge/rust-stable-000000?logo=rust)](https://www.rust-lang.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/version-0.6.1-orange.svg)](#бенчмарки)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/monxley/wardgate)

[English](README.md) · **Русский**

## Быстрый старт: защитите агента одной командой

```sh
curl -fsSL https://raw.githubusercontent.com/monxley/wardgate/main/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
git clone https://github.com/monxley/wardgate && cd wardgate
./demo/run.sh
```

Установщик кладёт `wardgate`, `wardmem` и `skill-gate` в `~/.local/bin` после сверки каждого бинарника с `SHA256SUMS`. Демо сканирует опасный skill, даёт скриптовому агенту прочитать синтетический `.env`, блокирует исходящий POST, затем записывает и проверяет решение в wardmem. Подробности: [demo/README.ru.md](demo/README.ru.md).

`SHA256SUMS` защищает целостность загрузки; подлинность сейчас опирается на аккаунт GitHub monxley. Подпись `SHA256SUMS` запланирована.

![Демо Wardgate: skill-gate помечает webhook-helper, шлюз редактирует синтетический ключ из dotenv, блокирует эксфильтрацию, wardmem проверяет цепочку аудита](demo/assets/demo.gif)

Wardgate прозрачно стоит между MCP-клиентами и локальными (`stdio`) или удалёнными (`Streamable HTTP / SSE`) MCP-серверами. Он применяет детерминированную YAML-политику к `tools/call` и `resources/read`, может изолировать локальные дочерние серверы через Linux `Landlock` + `seccomp-bpf`, блокирует или редактирует утечки секретов и каналы эксфильтрации, проверяет discovery `tools/list` и опционально результаты `tools/call`, связывает аудит ответов с исходным инструментом, поддерживает правила session taint, шлюзы подтверждения и поэтапный rollout в режиме observe, а каждое решение записывает в криптографически проверяемый **журнал аудита RFC 6962 BLAKE3 Merkle** с **подписанными checkpoint Ed25519** и опциональными доказательствами включения.

v0.6.0 закрывает оставшиеся fail-closed пробелы: точные целые в JCS, pinning upstream против SSRF, allowlist окружения, обязательная Linux-песочница в режиме enforce, Merkle-pin для `tools/list`, строгая проверка `inputSchema`, challenge для approval, эскалация IFC и детерминированный санитайзер ответов. Политики без новых полей остаются валидными. Профили каталога загружаются только через `wardgate init --profile`. Матрица покрытия: [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md).

```mermaid
flowchart TD
    A["MCP-клиент / AI-агент"] -->|"stdio JSON-RPC или Streamable HTTP / SSE"| B["wardgate wrap / run"]
    B --> C["Сканер утечек и эксфильтрации до вызова"]
    C --> D["Движок политики и квоты (YAML)"]
    D -->|"deny"| G["Audit WAL (RFC 6962 BLAKE3 Merkle)"]
    D -->|"require_approval"| E["Шлюз подтверждения"]
    E --> G
    D -->|"allow"| F["MCP-сервер (дочерний процесс Landlock/seccomp или HTTP upstream)"]
    F --> H["Редакция JSON / SSE, проверка tools/list и tools/call"]
    H --> G
    H --> A
    G --> I["Подписанный checkpoint Ed25519 (C2SP tlog-checkpoint)"]
```

## Установка

Из crates.io:

```sh
cargo install wardgate
```

Из этого checkout:

```sh
cargo install --locked --path .
```

Готовые бинарники публикуются в [GitHub Releases](https://github.com/monxley/wardgate/releases). Скачайте файл для своей платформы и сверьте его с `SHA256SUMS`. Имена Linux-файлов остаются `wardgate-linux-x86_64`, `wardgate-linux-aarch64` и `wardgate-linux-x86_64-musl`.

Linux `x86_64`:

```sh
tag=v0.6.1
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/wardgate-linux-x86_64"
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
chmod +x wardgate-linux-x86_64
./wardgate-linux-x86_64 --version
```

Для Linux `aarch64` используйте `wardgate-linux-aarch64`. Статическая musl-сборка — `wardgate-linux-x86_64-musl`.

macOS Apple Silicon (`wardgate-macos-aarch64`) и Intel (`wardgate-macos-x86_64`):

```sh
tag=v0.6.1
asset=wardgate-macos-aarch64
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/${asset}"
curl -fsSLO "https://github.com/monxley/wardgate/releases/download/${tag}/SHA256SUMS"
grep " ${asset}\$" SHA256SUMS | shasum -a 256 -c
chmod +x "${asset}"
"./${asset}" --version
```

Windows `x86_64` (`wardgate-windows-x86_64.exe`), из PowerShell:

```powershell
$tag = "v0.6.1"
$asset = "wardgate-windows-x86_64.exe"
Invoke-WebRequest -Uri "https://github.com/monxley/wardgate/releases/download/$tag/$asset" -OutFile $asset
Invoke-WebRequest -Uri "https://github.com/monxley/wardgate/releases/download/$tag/SHA256SUMS" -OutFile SHA256SUMS
$expected = ((Select-String -Path SHA256SUMS -Pattern ([regex]::Escape($asset))).Line -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 $asset).Hash.ToLowerInvariant()
if ($expected -ne $actual) { throw "SHA-256 mismatch for $asset" }
.\$asset --version
```

Landlock, seccomp и изоляция network namespace работают только на Linux. На macOS и Windows для `wardgate wrap` в режиме enforce нужен `--allow-degraded-sandbox` (или `--observe`). Перезагрузка политики по `SIGHUP` доступна только на Unix.

## Быстрый старт

Создайте стартовую политику и прогоните её в режиме наблюдения до включения enforcement:

```sh
wardgate init --preset claude-desktop
wardgate wrap --observe --policy policy.yaml -- your-mcp-server
wardgate wrap --policy policy.yaml -- your-mcp-server
```

Пресеты: `claude-desktop`, `filesystem`, `github`. `init` отказывается перезаписывать существующий `policy.yaml`, пока не передан `--force`.

Примеры запускайте из корня репозитория. Ответ stdio-заглушки содержит `hello [REDACTED:AWS]`:

```sh
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}' \
  | wardgate wrap --policy examples/echo.yaml -- /bin/sh -c "$(cat tests/integration/mock.sh)"
```

Для Streamable HTTP и SSE направьте прокси на уже запущенный upstream и подключите клиент к `http://127.0.0.1:8787/mcp`. Адрес `--listen` по умолчанию — loopback. `wardgate run` отказывается слушать адрес вне loopback, пока не настроена bearer-аутентификация. Неаутентифицированные запросы должны передавать loopback-`Host` (`127.0.0.1`, `localhost` или `[::1]`, опциональный корректный порт; имена хостов без учёта регистра). Неаутентифицированный запрос с заданным `Origin`, который не является loopback-адресом `http`/`https`, отклоняется. Опциональный bearer-токен читается из окружения или файла и никогда не пишется в лог:

```sh
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --auth-token-env WARDGATE_TOKEN
```

`--auth-tokens-file` сопоставляет хешированные или открытые токены с `client_id` для HTTP-развёртываний с несколькими клиентами. Сырые токены не логируются. Работающий шлюз перечитывает политику по `SIGHUP`; невалидный файл оставляет предыдущую политику без изменений.

## Живая демонстрация (v0.4.1)

Эти снимки сняты с опубликованного релизного бинарника `v0.4.1` (`wardgate-linux-x86_64`, SHA-256 `7aeb55494b3f580edc71d007c346ce1fc8fdce409fea3c225bb84ffab88b80e2`) против локального тестового MCP-сервера `stdio` и настоящего `skill-gate` 0.2.0. Это по-прежнему последние снимки опубликованного релиза. Секреты в транскриптах синтетические; `AKIAIOSFODNN7EXAMPLE` — официальный пример ключа из документации AWS.

![Контрольные суммы релиза, findings skill-gate, baseline schema_version 2 и отказ output_drift](docs/assets/v0.4.1-01-preflight-and-drift.png)

Проверка контрольных сумм, `wardgate --version` (`0.4.1`), `preflight` PASS (код выхода `0`) и BLOCK (код выхода `20`) с полным JSON `findings`, включая `SG-INJ-001`, baseline `schema_version: 2` и `output_drift`, который разбирает JSON внутри `content[].text`: скалярное изменение `uptime_s: 3601` разрешено, лишний ключ `evil_key` и смена типа отклоняются с `-32001`.

![Старт песочницы по умолчанию, ошибки абсолютных путей и runtime-блокировки](docs/assets/v0.4.1-02-runtime-blocks.png)

Старт Linux-песочницы по умолчанию (`sandbox active (landlock abi=6, seccomp=on)` без `--require-sandbox`), отказ относительным путям с сообщением `must be an absolute path`, Unicode-проверка `tools/call` (`tools_call_unicode`), редакция ответа (`[REDACTED:AWS]`, `[REDACTED:GITHUB]`) с привязкой к `"tool_name":"fs_read"`, session taint (`no-exfil-after-secret`) и секрет, разрезанный между двумя вызовами `note_append` (`cross_call_secret`).

![Отказ unanchored verify, checkpoint mismatch, успешный verify и audit summary](docs/assets/v0.4.1-03-audit-verify.png)

События аудита ответов с исходным `tool_name`, отказ `wardgate verify --log tampered.jsonl` без якоря (код выхода `2`), `checkpoint mismatch` на переписанном журнале (код выхода `2`), успешный `verify` (`tree_size=... root=...`, код выхода `0`) и `wardgate audit summary`.

## Удобство работы с политикой

```sh
wardgate policy test --policy policy.yaml --cases cases.json
wardgate policy explain --policy policy.yaml --tool fs_read --args '{"path":"/srv/data/ok"}'
wardgate policy diff --old policy.yaml --new policy.next.yaml
wardgate pin generate --from tools-list.json --out tools.pin.json
wardgate baseline generate --tool echo --from response.json --out output.baseline.json
wardgate preflight --path ./candidate-skill --fail-on block
wardgate doctor --policy policy.yaml --key keys/wardgate.key
```

## Демонстрация перехвата атак

Эти транскрипты получены с релизного бинарника, собранного в этой ревизии.

Запрещённый `shell_exec` при политике echo с default-deny:

```text
$ echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id"}}}' \
    | wardgate wrap --policy examples/echo.yaml -- /bin/cat
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":1,"jsonrpc":"2.0"}
```

Разрешённый echo, в ответе которого есть AWS-ключ, редактируется:

```text
{"id":3,"jsonrpc":"2.0","result":{"content":[{"text":"hello [REDACTED:AWS]","type":"text"}]}}
```

Секрет в аргументах блокируется до того, как его увидит дочерний процесс:

```text
$ echo '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"AKIAABCDEFGHIJKLMNOP"}}}' \
    | wardgate wrap --policy examples/echo.yaml -- /bin/cat
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":4,"jsonrpc":"2.0"}
```

`--observe` пропускает тот же запрещённый вызов и пишет `observe_deny` в журнал аудита:

```text
{"id":5,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"shell_exec"}}
```

```json
{"decision":"observe_deny","direction":"request","rule_id":"default","tool_name":"shell_exec"}
```

## Политика

Начните с такого `policy.yaml`. Побеждает первый совпавший glob инструмента. Невыполненное ограничение запрещает вызов. Лимит полезной нагрузки считает сериализованные аргументы. Glob `*` и `defaults.action: allow` также совпадают с `prompt:<name>` и `completion:<ref>`.

```yaml
version: 1
defaults:
  action: deny
  max_calls: 100
  max_payload_bytes: 4096
  redact_secrets_in_responses: true
  tools_list: warn
tools:
  - {name: echo, action: allow}
```

Проверьте политику до развёртывания:

```sh
wardgate validate-policy --policy policy.yaml
```

Ограничения путей, allowlist доменов, rate limit и правила подтверждения смотрите в [examples/policy.yaml](examples/policy.yaml). `path_allow`, `path_deny` и sandbox-гранты должны быть абсолютными путями (или glob, начинающимся с `*`, например `**/.env`). Относительные пути вроде `repo/README.md` отклоняются. Опциональные `defaults.secret_patterns` и `defaults.secret_allowlist` добавляют пользовательские regex сканера с лимитами длины и размера компиляции. Для реального дочернего процесса замените mock-команду его исполняемым файлом и аргументами и явно включите runtime-зависимости в sandbox-гранты. На Linux wrap в режиме enforce требует Landlock + seccomp и завершается с ошибкой, если эти механизмы недоступны. `--allow-degraded-sandbox` разрешает деградацию явно; факт opt-in пишется в лог и метрики. `--observe` сохраняет прежний путь с предупреждением.

HTTP-сессия создаётся только когда upstream возвращает `mcp-session-id` на `initialize` без сессии. Клиент должен передавать этот идентификатор в следующих запросах. Неизвестный или истёкший идентификатор отклоняется с HTTP 404 и `unknown mcp-session-id; re-initialize`. Ответ 404 не удаляет состояние сессии. Клиент, достигший лимита сессий, получает HTTP 503 и не может выполнить initialize, пока не отправит DELETE. Имя stdio-сессии `default` по HTTP не принимается. Stateless upstream, который никогда не возвращает `mcp-session-id`, по HTTP работать не будет: следующие запросы завершаются 404. Если upstream вернул идентификатор, а wardgate не смог его записать, клиент увидит этот идентификатор один раз, а следующие запросы получат 404. Это отказ доступности, а не способ повторно использовать tainted-сессию. Значения по умолчанию: `--session-ttl-secs 1800`, `--max-sessions 4096`, `--max-sessions-per-client 256`, `--anonymous-session-share 25`. Анонимный лимит равен именно этой доле `--max-sessions` и не поднимается до лимита клиента. Без аутентификации или с одним общим bearer-токеном все вызывающие стороны — это клиент `""` и общая квота, поэтому любой пользователь может исчерпать её для остальных. Используйте `--auth-tokens-file` с отдельным токеном на клиента.

`tools_list` принимает `off`, `warn` (по умолчанию) или `block`. Опциональный `tools_list_pin` указывает на JSON-пин хешей `name`, `description` и `inputSchema`. Пины v0.2 только с description по-прежнему загружаются. `--quota-state` сохраняет бюджеты `max_calls` и корзины rate-limit между перезапусками.

v0.4 добавляет опциональный контроль ответов. Политики, где эти поля опущены, сохраняют `tools_call: off` и `output_drift: off`:

```yaml
defaults:
  tools_call: warn          # проверять результаты tools/call на bidi/zero-width и фразы переопределения
  output_drift: warn        # сравнивать JSON-форму результата, включая объекты/массивы, сериализованные в content[].text
  output_baseline: output.baseline.json
  cross_call_scan: true     # ловить секреты, разрезанные между соседними вызовами одной сессии
  session_rules:
    - name: no-exfil-after-secret
      after_tools: ["fs_read*"]
      after_paths: ["**/.env", "**/.ssh/**"]
      after_secret: true
      then_tools: ["http_fetch", "*send*"]
      action: deny
```

`--observe` записывает потенциальные блокировки `tools_call` или drift как `observe_deny` и всё равно пересылает исходный ответ. Session taint живёт в памяти: закрытие сессии его сбрасывает, `SIGHUP` сохраняет, `--quota-state` его не пишет.

v0.5 проверяет Unicode с учётом соседних символов: персидский ZWNJ, индийский ZWJ, emoji-последовательности и обычные многоязычные буквы больше не шумят, а Trojan Source и joiners рядом с ASCII по-прежнему срабатывают. Мягкие переносы, ведущий BOM, RTL-метки и сбалансированные RTL-изоляты дают `warn`, а не блокировку. На корпусе из 52 образцов проверка диапазонов v0.4 дала **16/32** ложных срабатываний и **20/20** истинных; v0.5 дала **8/32** ложных `warn`/`block`, **0/32** ложных блокировок и **20/20** истинных. Повтор: `cargo test --locked --test unicode_corpus -- --nocapture`. Настройка, остаточный риск и переопределения `unicode_check` для отдельных tools — в [docs/unicode-multilingual.md](docs/unicode-multilingual.md).

### v0.6.0: scaffold, профили и runtime pin

`wardgate scaffold` обращается к stdio или HTTP MCP-серверу только через `initialize` и `tools/list` либо читает `--from-tools-json`. Команда пишет fail-closed политику и Merkle-pin:

```sh
wardgate scaffold --from-tools-json tools-list.json --dir .
```

Пример `tools-pin.json`:

```json
{
  "schema_version": 3,
  "hash_alg": "blake3-derive",
  "tools": {
    "echo": "5eb10d01242cc51fee29dd37993642d9e35f640bb2955c1ed8a412d9849cd4d9",
    "shell_exec": "ba0b47f23ba9f81a8f2d0f65d6328675e7bb2e5acc7cfc04fee2365e05489deb"
  },
  "tools_merkle_root": "fcd7209498039b1edc30798195b9b42583d1450e2d403cc2f5659795d21779ff"
}
```

Сгенерированная политика сохраняет `defaults.action: deny`. Безопасные инструменты получают `require_approval`. Инструменты, в схеме которых есть `command`, `path`, `url` и похожие ключи, остаются `deny` с комментарием `# TODO`.

Профили каталога лежат в `profiles/catalog/` и никогда не подгружаются сами:

```sh
wardgate init --profile filesystem
wardgate profile diff --profile github --policy policy.yaml
```

Внешний профиль не может ослабить `defaults.action`, не может использовать allow с `*` и не может разрешать инструменты `shell` / `exec` / `http` / `fetch` / `webhook`. Покрытие и остаточный риск перечислены в [docs/COVERAGE_MATRIX.md](docs/COVERAGE_MATRIX.md).

### Измеритель исходящих аргументов, квитанции с привязкой к политике, сетевая изоляция и skill lock

Поверх v0.5.0 добавлены четыре механизма. Политики без новых полей остаются валидными, а измеритель исходящих аргументов выключен, пока его явно не включат.

#### Измеритель энтропии и байтового бюджета исходящих аргументов

Включайте измеритель, когда вызов с высокоэнтропийным блоком в аргументах или с превышением байтового бюджета за минуту нужно отправить в карантин. Wardgate склеивает строковые листья аргументов `tools/call` и считает энтропию Шеннона в битах на байт. Обычный текст обычно даёт около 4,0–4,7 бита, а base64, ключи и сжатые дампы — выше 5,5. Рекомендуемый потолок — `max_entropy_bits: 5.5`; он же действует по умолчанию, если задано `egress_meter: true`, а само поле опущено. Выборки короче `entropy_min_bytes` (по умолчанию 32) не проверяются, пока скользящее окно сессии не превысит эту длину.

`max_egress_bytes_per_min` считает те же байты аргументов по сессии в скользящем окне 60 секунд. При срабатывании вызов не пересылается и записывается как `decision: quarantine` с `rule_id` `egress_entropy` или `egress_budget`. В событие аудита попадают правило, энтропия, число байт и пороги, но не сами аргументы: они остаются keyed-дайджестом BLAKE3.

#### Квитанции с привязкой к политике

Каждый новый лист аудита несёт `policy_hash = hex(BLAKE3(JCS(compiled policy)))`, поэтому решение привязано к той политике, которая его приняла. Журналы, записанные до появления этого поля, по-прежнему проверяются. Подписанная квитанция Policy-Bound Receipt содержит `leaf_index`, `tree_size`, путь включения RFC 6962, `policy_hash`, `decision` и `timestamp_ns`.

`--receipt-dir` пишет по одной квитанции на лист аудита во время работы шлюза, а `wardgate receipt` выпускает квитанцию для уже записанного листа. `wardgate verify-receipt` проверяет квитанцию офлайн: подпись Ed25519, доказательство включения RFC 6962 за \(O(\log n)\) и совпадение `policy_hash` с переданной политикой. Подменённое доказательство, корень или хеш политики приводят к отказу.

Checkpoint остаются заметками C2SP `tlog-checkpoint` с подписью Ed25519. `SignatureAlg` называет `ed25519` и резервирует `ml-dsa-65` под будущий аудированный крейт; эта сборка по-прежнему отклоняет production-проверку `ml-dsa-65`.

#### Изоляция в network namespace

На Linux `wrap` запускает дочерний процесс в непривилегированных user и network namespace (`CLONE_NEWUSER|CLONE_NEWNET`), если политика не выдаёт сетевой доступ, то есть по умолчанию сети нет. В новом namespace нет рабочих сетевых интерфейсов. Дочерний процесс сохраняет сеть хоста, если задано `sandbox.isolate_network: false`, если непусты `sandbox.tcp_ports` или `sandbox.network_allow` либо если хотя бы один инструмент без `deny` задаёт `domain_allow` или `network: allow`. Такие гранты отдельных инструментов учитываются один раз для всего обёрнутого процесса: namespace выбирается при его запуске, а не на каждом вызове.

Если ядро или хост запрещает непривилегированные user namespace, по умолчанию шлюз предупреждает и продолжает работу; `--require-sandbox` завершает запуск с ошибкой. На не-Linux хостах остаётся прежнее предупреждение.

#### Допуск по skill lock

`defaults.require_skill_lock: true` загружает `skill.lock.json` (или путь из `defaults.skill_lock`) до wrap или run. Манифест содержит BLAKE3-хеш своего JCS-канонического тела и список `capabilities`. Отсутствующий, подменённый или несовпадающий lock не даёт шлюзу стартовать. `tools/call`, имя которого не указано в `capabilities`, отклоняется с `rule_id: skill_lock`.

```yaml
defaults:
  egress_meter: true
  max_entropy_bits: 5.5
  max_egress_bytes_per_min: 1048576
  require_skill_lock: true
  skill_lock: skill.lock.json
sandbox:
  isolate_network: true
  network_allow: []
```

Опциональный статический preflight до wrap или rollout:

```sh
wardgate preflight --path ./candidate-skill --fail-on block
wardgate wrap --preflight ./candidate-skill --policy policy.yaml -- your-mcp-server
```

Команда запускает установленный `skill-gate scan <path> --json`. Wardgate не бандлит Python. Отсутствие бинарника — ошибка. JSON-отчёт skill-gate, включая `findings`, печатается в stdout для `wardgate preflight` и в stderr для `wrap --preflight`. Коды выхода `0` PASS, `10` WARN, `20` BLOCK и `2` ошибка сканирования соответствуют skill-gate 0.2.0. `wrap --preflight` не запускает дочерний процесс при `BLOCK`.


## Подписанный аудит

Сгенерируйте ключи один раз на развёртывание. Держите закрытые ключи с режимом `0600` вне sandbox-грантов дочернего процесса. Эти флаги работают с обоими транспортами:

```sh
wardgate keygen --out-dir keys --origin gateway.example
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --audit-log audit.jsonl --deployment-key keys/deployment.key \
  --signing-key keys/wardgate.key --checkpoint audit.checkpoint
```

После остановки писателя проверьте согласованную пару журнала и checkpoint доверенной копией открытого ключа. `wardgate verify` требует `--checkpoint` или `--root`; журнал без якоря не обнаруживает переписанные записи. `--allow-unanchored` выполняет только структурную проверку.

```sh
wardgate verify --log audit.jsonl --checkpoint audit.checkpoint --pubkey keys/wardgate.pub
wardgate proof --log audit.jsonl --index 0 --out inclusion.json
wardgate verify-proof --proof inclusion.json
wardgate proof --log audit.jsonl --old-size 1 --out consistency.json
wardgate verify-proof --proof consistency.json
wardgate wrap --policy policy.yaml --audit-log audit.jsonl --signing-key keys/wardgate.key \
  --checkpoint audit.checkpoint --receipt-dir receipts -- your-mcp-server
wardgate verify-receipt --receipt receipts/00000000000000000001.receipt.json \
  --policy policy.yaml --pubkey keys/wardgate.pub --checkpoint audit.checkpoint
```

```sh
wardgate witness-server --pubkey keys/wardgate.pub --signing-key witness.key --state witness.state
wardgate verify-witness --receipt receipt.json --pubkey keys/wardgate.pub --min-witnesses 1
wardgate run --policy examples/echo.yaml --upstream http://127.0.0.1:9000/mcp \
  --otel-endpoint http://127.0.0.1:4318/v1/logs
wardgate audit summary --log audit.jsonl
wardgate audit export --log audit.jsonl --format sarif
```

Добавьте `--prev-checkpoint trusted.checkpoint`, чтобы проверить ранее сохранённый префикс, или `--root HEX`, чтобы зафиксировать корень.
- Код выхода `0`: все переданные проверки прошли.
- Код выхода `2`: проверка не удалась (подмена, откат или неверная подпись).
- Код выхода `3`: обрезанный хвост после валидного префикса.

`--checkpoint-sink` сохраняет checkpoint независимо. Повторяйте `--witness URL`, чтобы публиковать на несколько endpoint, и задайте `--min-witnesses` для кворума различных квитанций. `wardgate verify-witness` отвергает дубликаты идентичностей witness. Не используйте stdout-sink вместе с `stdio`-клиентами.

### Ключевые криптографические решения

- Чистое Merkle-дерево **RFC 6962 §2.1** (без цепочки `prev_root` в листьях и без дублирования нечётного узла — закрывает CVE-2012-2459), плюс доказательства включения и согласованности.
- Доменно-разделённый `BLAKE3::derive_key` (`empty` / `leaf` / `node`) и каноническая сериализация **RFC 8785 (JCS)**.
- `args_hash = hex(blake3::keyed_hash(&deployment_key, jcs(args)))`, чтобы нельзя было восстановить короткие пути или аргументы словарём.
- Формат **Ed25519** C2SP `tlog-checkpoint` с обработкой ключей `0600`, `zeroize::Zeroizing` и монотонной проверкой `tree_size`. Эта ревизия подписывает через `ed25519-dalek` 3.0.0, который резолвит `curve25519-dalek` 5.1.0 и закрывает `RUSTSEC-2026-0620`.
- Детерминированный сканер секретов (`aho-corasick` + `RegexSet`); энтропия Шеннона используется только как вторичный фильтр с порогами длины и контекста. Percent-, hex- и выбранные base64-полезные нагрузки декодируются до сопоставления.

## Бенчмарки

Публичные end-to-end FPR/FNR, задержка, пропускная способность и RSS описаны в [docs/METRICS.md](docs/METRICS.md) и [`benches/`](benches/). Нулевая доля ложноотрицательных результатов 0/100 на этом синтетическом корпусе — нижняя оценка по случаям, написанным вместе с детекторами, а не вывод о неизвестных атаках. Поздняя нулевая доля ложноположительных результатов 0/100 также связана с переносом случаев инъекции с `echo` на sink-инструмент `http_post`. Числа Criterion ниже относятся к внутрипроцессному микробенчмарку.

Локальные измерения release-сборки на Linux x86-64, Rust 1.100.1. Criterion использовал 30 выборок, разогрев 1 с и измерение 2 с на бенчмарк. CPU хоста — облачный runner этой ревизии, а не базовая машина v0.1 Ryzen 5 3600.

| Бенчмарк | v0.3.0 | Эта ревизия |
| --- | ---: | ---: |
| `policy_eval_allow` | 2.404 µs | 2.402 µs |
| `policy_eval_deny` | 410 ns | 422 ns |
| `scanner_pre_call_clean` | 873 ns | 935 ns |
| `scanner_post_response_redact` | 2.380 µs | 2.532 µs |
| `audit_append_batched` | 4.406 µs | 4.882 µs |
| `full_pipeline_tools_call` | **20.097 µs** | **24.676 µs** |

Отдельный прогон измерил **p50 21.980 µs и p99 33.141 µs** методом ближайших рангов по 10 000 последовательных вызовов после 100 разогревов. Конвейер разбирает разрешённое чтение файла, сканирует и авторизует его, редактирует синтетический AWS-ключ из ответа и дописывает две пакетные записи аудита. Транспорт, выполнение upstream, подтверждение и подпись checkpoint исключены.

Политики v0.4 по умолчанию оставляют `tools_call` и `output_drift` выключенными. Дополнительная стоимость полного конвейера — корреляция `tool_name` в ответах плюс включённое по умолчанию 64-байтовое cross-call сканирование. Доминирует по-прежнему append аудита.

```sh
cargo bench --bench proxy_overhead -- --warm-up-time 1 --measurement-time 2 --sample-size 30
WARDGATE_PERCENTILES=1 cargo bench --bench proxy_overhead
```

## Релизные бинарники

`.github/workflows/release.yml` собирает Linux-бинарники `x86_64`, `aarch64` и статический `x86_64-unknown-linux-musl`, macOS `aarch64` и `x86_64`, Windows `x86_64`, а также `SHA256SUMS` по всем файлам при пуше тега `v*` и прикладывает их к GitHub Release. `.github/workflows/release-dispatch.yml` может дозагрузить недостающие файлы в уже существующий релиз с `--clobber` и не создаёт, не перемещает и не удаляет теги. Это изменение не создаёт теги и не публикует релиз.

## Проверка и ADR

Локальный набор тестов (`cargo test --locked`): **182/182 passed** (68 unit-тестов, 94 сценария attack-suite, 13 CLI-тестов, 3 интеграционных теста, 2 теста Unicode-корпуса и 2 unit-теста бинарника), плюс `cargo fmt --check` и `cargo clippy --all-targets -- -D warnings`. `cargo test --locked --features pq-preview` добавляет тест preview-подписанта (**183** с этой фичей).

Architecture Decision Records:
- [ADR 001 — Single-binary proxy](docs/adr/001-single-binary-proxy.md)
- [ADR 002 — Linux Landlock & seccomp sandbox](docs/adr/002-linux-landlock-seccomp.md)
- [ADR 003 — Merkle audit log & Ciphra bridge](docs/adr/003-merkle-audit-log.md)
- [ADR 004 — v0.3 operations, identity and witness](docs/adr/004-v0.3-operations-identity-witness.md)
- [ADR 005 — v0.4 response integrity, taint and preflight](docs/adr/005-v0.4-response-integrity-taint-preflight.md)
- [ADR 006 — v0.5 contextual Unicode inspection](docs/adr/006-v0.5-contextual-unicode.md)
- [ADR 007 — Egress meter, policy-bound receipts, netns and skill lock](docs/adr/007-egress-receipts-netns-lock.md)
- [Multilingual Unicode inspection](docs/unicode-multilingual.md)

## Безопасность и связка с Ciphra

Держите шлюз единственным путём к серверу. Защитите HTTP-доступ и храните независимые checkpoint. `wardgate run` отказывается слушать адрес вне loopback без bearer-аутентификации. Неаутентифицированные loopback-запросы должны передавать loopback-`Host` и, если задан `Origin`, loopback-`Origin`. Одного локального журнала недостаточно при полной компрометации хоста или ключа подписи. Границы угроз и порядок раскрытия уязвимостей — в [SECURITY.md](SECURITY.md).

[ADR 003](docs/adr/003-merkle-audit-log.md) фиксирует CLI доказательств v0.2, опциональные witness-квитанции и границу Ciphra / ML-DSA-65. [ADR 004](docs/adr/004-v0.3-operations-identity-witness.md) фиксирует reload политики, идентичность нескольких клиентов, пины схемы и собственный witness-сервер. [ADR 005](docs/adr/005-v0.4-response-integrity-taint-preflight.md) фиксирует корреляцию ответов, output drift, session taint, preflight skill-gate и кворум witness. [ADR 006](docs/adr/006-v0.5-contextual-unicode.md) фиксирует контекстную Unicode-проверку и многоязычный корпус. Продакшен-checkpoint остаются Ed25519. `wardgate ciphra-bridge` выпускает запись перехода; постквантовую подпись он не выполняет. Опциональный `--admin-listen` отдаёт `/healthz`, `/readyz` и `/metrics` отдельно от proxy-слушателя.

## Связанные проекты

Часть открытой работы по безопасности и системной инженерии на [github.com/monxley](https://github.com/monxley):
- **[Ciphra](https://github.com/monxley/Ciphra)** — постквантовая зашифрованная база данных на Rust (`RND`/`DET`/`OPE`, `ML-KEM`/`ML-DSA`/`SLH-DSA`, Merkle-аудит поверх RocksDB).
- **[Shoal](https://github.com/monxley/shoal)** — постквантовый анонимный мессенджер (`PQXDH`, `ML-KEM-768`, Double Ratchet, stealth-адресация, onion/Loopix-маршрутизация).
- **[skill-gate](https://github.com/monxley/skill-gate)** — статический preflight-сканер сторонних agent skills. Wardgate может вызвать его до wrap; runtime-зависимостью он не является.
- **[wardmem](https://github.com/monxley/wardmem)** — локальный MCP-сервер общей памяти для AI-агентов с упором на безопасность.

## Реальные примеры использования

Транскрипты ниже сняты с этой ревизии на локальных тестовых процессах. Хеши, подписи и метки времени при каждом запуске другие. Ключи лежат в файлах, которые создаёт `wardgate keygen`; настоящих учётных данных здесь нет.

### 1. Обернуть MCP-сервер счётчиком энтропии исходящих данных

`policy.yaml`:

```yaml
version: 1
defaults:
  action: deny
  egress_meter: true
  max_entropy_bits: 5.5
  max_egress_bytes_per_min: 1048576
tools:
  - {name: echo, action: allow}
```

Отправьте один обычный вызов и один вызов, в аргументе которого лежит высокоэнтропийный блок. `/bin/cat` заменяет stdio MCP-сервер и возвращает разрешённые запросы обратно:

```sh
wardgate keygen --out-dir .
wardgate validate-policy --policy policy.yaml
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello from the agent"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"kQ8vZ2mX9pL4rT7wY1bN6cF3hJ5sD0aG8eU2iO4qW7xR9tK1mP3zV6nB8yC5jH0"}}}' \
  | wardgate wrap --policy policy.yaml --audit-log audit.jsonl \
      --signing-key wardgate.key --deployment-key deployment.key \
      --checkpoint checkpoint --receipt-dir receipts -- /bin/cat
```

Ответ клиенту в stdout (разрешённый echo возвращается, блок отклоняется):

```text
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":2,"jsonrpc":"2.0"}
{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"hello from the agent"},"name":"echo"}}
```

Диагностика в stderr и две записи аудита (аргументы хранятся только как `args_hash`):

```text
INFO wardgate::sandbox: sandbox active (landlock abi=6, seccomp=on, netns=isolated)
WARN wardgate::transport: rule=egress_entropy entropy_bits=5.566 payload_bytes=67 window_bytes=91 max_entropy_bits=Some(5.5) max_egress_bytes_per_min=Some(1048576)
```

```text
seq 1  echo  allow       rule_id=echo
seq 2  echo  quarantine  rule_id=egress_entropy
```

`--receipt-dir receipts` записал `receipts/00000000000000000001.receipt.json` и `receipts/00000000000000000002.receipt.json`.

### 2. Выпустить и проверить квитанцию, привязанную к политике

Квитанция для записи с карантином:

```json
{
  "schema_version": 1,
  "hash_alg": "blake3",
  "sig_alg": "ed25519",
  "leaf_index": 1,
  "tree_size": 2,
  "leaf_hash": "4442c94ce00e585a7e03b7e4d0071ee21cedb1284fc51cf93272177f2d24fb46",
  "root": "77b363c710fc525d63a9542b87d49316373c8cfa4865d3bb24bd0338067f4f4f",
  "inclusion_proof": [
    "8a5eafdaa08d5546d20938de43fa0c0cabe8288c8c31ef2295fd9523f234ee04"
  ],
  "policy_hash": "4092f0fded3f389df26c50c25602a10d3cdb7275a9508c4b8567ea5522b1f3cd",
  "decision": "quarantine",
  "timestamp_ns": 1798226443473006533,
  "signature": "176e0386d833b5e8…"
}
```

Проверьте её офлайн по политике и подписанному checkpoint, затем возьмите политику, которая отличается от той, что вынесла решение:

```sh
wardgate verify-receipt --receipt receipts/00000000000000000002.receipt.json \
  --policy policy.yaml --pubkey wardgate.pub --checkpoint checkpoint
# receipt valid leaf_index=1 tree_size=2 policy_hash=4092f0fded3f389df26c50c25602a10d3cdb7275a9508c4b8567ea5522b1f3cd

# Выпустить квитанцию для уже записанного листа задним числом:
wardgate receipt --log audit.jsonl --index 1 --policy policy.yaml \
  --signing-key wardgate.key --out leaf1.receipt.json

sed 's/"echo"/"echo2"/' policy.yaml > other.yaml
wardgate verify-receipt --receipt leaf1.receipt.json --policy other.yaml --pubkey wardgate.pub
# receipt verification failed: …   (код выхода 2)
```

Квитанция из `--receipt-dir` фиксирует дерево в момент добавления своего листа, поэтому более ранняя квитанция (`tree_size: 1`) не совпадает с корнем итогового checkpoint. Такие квитанции проверяйте без `--checkpoint` или перевыпускайте командой `wardgate receipt` по завершённому журналу.

### 3. Пропускать только возможности из skill lock

`skill.lock.json` у Wardgate — собственный манифест: `schema_version`, `hash_alg: "blake3"`, `skill`, `capabilities` и `canonical_hash` = BLAKE3 от JCS-канонического тела. В `capabilities` перечислены имена инструментов, которые разрешено вызывать у обёрнутого сервера.

```json
{
  "schema_version": 1,
  "hash_alg": "blake3",
  "skill": "echo-skill",
  "capabilities": ["echo"],
  "canonical_hash": "d1f6b7f0c097af7eb1e9e7ef43133ee9de13f9752f15e8204f7906d7b3f2529a"
}
```

```yaml
version: 1
defaults:
  action: deny
  require_skill_lock: true
  skill_lock: skill.lock.json
tools:
  - {name: echo, action: allow}
  - {name: shell_exec, action: allow}
```

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id"}}}' \
  | wardgate wrap --policy lock-policy.yaml --audit-log lock-audit.jsonl -- /bin/cat
```

```text
{"error":{"code":-32001,"message":"Denied by wardgate"},"id":2,"jsonrpc":"2.0"}
{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"text":"hi"},"name":"echo"}}
```

Политика разрешает `shell_exec`, но его нет в `capabilities`, поэтому в аудите записано `deny` с `rule_id: skill_lock`. Если изменить манифест и не пересчитать `canonical_hash`, запуск отклоняется:

```text
Error: invalid policy lock-policy.yaml

Caused by:
    0: skill lock skill.lock.json failed verification
    1: skill lock canonical hash mismatch
```


## Лицензия

Распространяется по лицензии [Apache License 2.0](LICENSE).
