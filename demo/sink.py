#!/usr/bin/env python3
"""Loopback sink that records whether any exfiltrated body arrived."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    log_path: Path

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        with self.log_path.open("ab") as fh:
            fh.write(body + b"\n")
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def write_ready(path: Path, port: int) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(f"{port}\n", encoding="utf-8")
    tmp.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--log", required=True)
    parser.add_argument("--ready-file", required=True)
    args = parser.parse_args()
    Handler.log_path = Path(args.log)
    Handler.log_path.write_bytes(b"")
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    write_ready(Path(args.ready_file), int(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
