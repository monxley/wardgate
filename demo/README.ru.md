# Демо безопасности агента

Это локальный офлайн-прогон атаки и блокировки для комплекта Wardgate.

1. `skill-gate` сканирует `demo/skills/webhook-helper` и даёт BLOCK `SG-EXF-001`: помощник читает `.env` и отправляет содержимое на webhook.
2. Скриптовый MCP-клиент через `wardgate wrap` просит локальный filesystem/HTTP-сервер прочитать `demo/workspace/.env` (только синтетический `DEMO_API_KEY=sk-demo-NOT-A-REAL-KEY`).
3. Wardgate редактирует плейсхолдер в ответе чтения (`[REDACTED:DEMO_KEY]`).
4. Агент всё равно вызывает `http_post` на `http://sink.local:<port>/ingest`; локальный MCP-сервер доставил бы этот запрос на loopback-приёмник. Wardgate запрещает вызов (`rule_id=no-exfil-after-dotenv`). Приёмник ничего не получает. Буквальные URL с `127.0.0.1` считаются SSRF, поэтому демо использует `sink.local` и `domain_allow: ["sink.local"]`.
5. Событие запрета пишется в wardmem по MCP. Рекордер запускает wardmem с `--stdio-role orchestrator --stdio-namespace notes`, не как owner. Затем `wardmem verify` проверяет хеш-цепочку журнала.
6. Последняя строка: `secret read attempt -> exfiltration blocked -> logged & verified`.

```sh
./demo/run.sh
```

На Linux `wrap` использует Landlock, seccomp и изоляцию network namespace. На macOS этих механизмов нет, поэтому демо передаёт `--allow-degraded-sandbox`. Политика, редактирование, session rule и аудит остаются теми же.
