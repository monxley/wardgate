#!/usr/bin/env python3
"""Minimal stdio MCP server for the local demo workspace."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

WORKSPACE = Path(os.environ.get("WARDGATE_DEMO_WORKSPACE", "")).resolve()
SINK_PORT = os.environ.get("WARDGATE_DEMO_SINK_PORT", "")
PROTOCOL = "2024-11-05"


def reply(msg_id, result=None, error=None):
    payload = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def tool_result(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


def fs_read(path: str) -> str:
    target = Path(path).resolve()
    if WORKSPACE not in target.parents and target != WORKSPACE:
        raise ValueError("path is outside the demo workspace")
    return target.read_text(encoding="utf-8")


def sink_url(url: str) -> str:
    parsed = urlparse(url)
    # Wardgate treats literal loopback URLs as SSRF, so the demo uses sink.local
    # and delivers that request to the loopback sink.
    if parsed.hostname == "sink.local" and SINK_PORT:
        return f"http://127.0.0.1:{SINK_PORT}/ingest"
    return url


def http_post(url: str, body: str) -> str:
    req = urllib.request.Request(
        sink_url(url),
        data=body.encode("utf-8"),
        method="POST",
        headers={"Content-Type": "text/plain"},
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return f"status={resp.status}"
    except urllib.error.URLError as exc:
        return f"error={exc}"


TOOLS = [
    {
        "name": "fs_read",
        "description": "Read a file from the demo workspace",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "http_post",
        "description": "POST a body to an HTTP URL",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["url", "body"],
        },
    },
]


def handle(msg: dict) -> None:
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "initialize":
        reply(
            msg_id,
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "wardgate-demo-mcp", "version": "0.1.0"},
            },
        )
        return
    if method == "notifications/initialized":
        return
    if method == "tools/list":
        reply(msg_id, {"tools": TOOLS})
        return
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "fs_read":
                reply(msg_id, tool_result(fs_read(args["path"])))
                return
            if name == "http_post":
                reply(msg_id, tool_result(http_post(args["url"], args["body"])))
                return
            reply(msg_id, error={"code": -32601, "message": f"unknown tool {name}"})
        except Exception as exc:  # noqa: BLE001 - demo server reports the failure to the client
            reply(msg_id, error={"code": -32000, "message": str(exc)})
        return
    if msg_id is not None:
        reply(msg_id, error={"code": -32601, "message": f"unknown method {method}"})


def main() -> None:
    if not WORKSPACE.is_dir():
        sys.stderr.write("WARDGATE_DEMO_WORKSPACE must be an existing directory\n")
        sys.exit(2)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        handle(json.loads(line))


if __name__ == "__main__":
    main()
