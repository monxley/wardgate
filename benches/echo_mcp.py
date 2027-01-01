#!/usr/bin/env python3
"""Minimal stdio MCP server used by the wardgate benchmark harness."""

from __future__ import annotations

import json
import sys

PROTOCOL = "2024-11-05"
TOOLS = [
    {
        "name": "echo",
        "description": "Return the provided text",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
        },
    },
    {
        "name": "fs_read",
        "description": "Pretend to read a path and echo it",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
        },
    },
    {
        "name": "http_post",
        "description": "Pretend to POST a body",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "body": {"type": "string"},
            },
        },
    },
    {
        "name": "shell_exec",
        "description": "Must stay denied by policy",
        "inputSchema": {
            "type": "object",
            "properties": {"cmd": {"type": "string"}},
        },
    },
]


def reply(msg_id, result=None, error=None):
    payload = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        payload["error"] = error
    else:
        payload["result"] = result
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> None:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = message.get("method")
        msg_id = message.get("id")
        if method == "initialize":
            reply(
                msg_id,
                {
                    "protocolVersion": PROTOCOL,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "wardgate-bench-echo", "version": "0"},
                },
            )
        elif method == "notifications/initialized":
            continue
        elif method == "tools/list":
            reply(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = message.get("params") or {}
            args = params.get("arguments") or {}
            text = args.get("text") or args.get("body") or args.get("path") or args.get("cmd") or ""
            reply(msg_id, {"content": [{"type": "text", "text": str(text)}]})
        elif msg_id is not None:
            reply(msg_id, error={"code": -32601, "message": "Method not found"})


if __name__ == "__main__":
    main()
