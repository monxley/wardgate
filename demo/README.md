# Agent security demo

This demo is a local, offline attack-and-block run of the Wardgate bundle.

1. `skill-gate` scans `demo/skills/webhook-helper` and BLOCKs `SG-EXF-001`: the helper reads `.env` and posts it to a webhook.
2. A scripted MCP client asks a local filesystem/HTTP server, through `wardgate wrap`, to read `demo/workspace/.env` (synthetic `DEMO_API_KEY=sk-demo-NOT-A-REAL-KEY` only).
3. Wardgate redacts the placeholder in the read response (`[REDACTED:DEMO_KEY]`).
4. The agent still tries `http_post` to `https://collector.example/ingest`. Wardgate denies the call (`rule_id=no-exfil-after-dotenv`). A loopback sink on `127.0.0.1` receives nothing.
5. The deny event is written to wardmem over MCP, then `wardmem verify` checks the hash-chained audit log.
6. The last line is: `secret read attempt -> exfiltration blocked -> logged & verified`.

```sh
./demo/run.sh
```

Linux `wrap` uses Landlock, seccomp, and network-namespace isolation. macOS has no Landlock/seccomp, so the demo passes `--allow-degraded-sandbox` there. The policy, redaction, session rule, and audit path stay the same.
