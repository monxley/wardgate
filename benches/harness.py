#!/usr/bin/env python3
"""Public wardgate benchmark harness.

Runs a labelled synthetic corpus through `wardgate wrap`, then measures
stdio proxy latency, throughput and RSS against a direct echo server.
Secret-shaped corpus values are FAKE fixtures.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
DEFAULT_CORPUS = ROOT / "corpus" / "corpus.json"
DEFAULT_POLICY = ROOT / "policy.yaml"
ECHO = ROOT / "echo_mcp.py"


def materialize_policy(src: Path) -> Path:
    """Copy the bench policy and grant Landlock read access to the repo and runtime."""
    grants = []
    for path in [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc",
        "/proc",
        str(REPO),
        sys.prefix,
        str(Path(sys.executable).resolve().parent),
    ]:
        if Path(path).exists() and path not in grants:
            grants.append(path)
    text = src.read_text(encoding="utf-8")
    extra = ["sandbox:", "  isolate_network: false", "  read_only:"]
    extra.extend(f"    - {path}" for path in grants)
    # Replace the short sandbox block used by the checked-in policy.
    lines = []
    skipping = False
    for line in text.splitlines():
        if line.startswith("sandbox:"):
            skipping = True
            continue
        if skipping:
            if line.startswith(" ") or line.startswith("\t") or line == "":
                continue
            skipping = False
        lines.append(line)
    out = Path(os.environ.get("TMPDIR", "/tmp")) / f"wardgate-bench-policy-{os.getpid()}.yaml"
    out.write_text("\n".join(lines + extra) + "\n", encoding="utf-8")
    return out


def wilson(successes: int, n: int, z: float = 1.96) -> dict[str, float]:
    if n <= 0:
        return {"low": 0.0, "high": 0.0}
    phat = successes / n
    denom = 1.0 + z * z / n
    centre = phat + z * z / (2.0 * n)
    margin = z * ((phat * (1.0 - phat) / n) + (z * z / (4.0 * n * n))) ** 0.5
    return {
        "low": round(max(0.0, (centre - margin) / denom), 4),
        "high": round(min(1.0, (centre + margin) / denom), 4),
    }


def percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * pct
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def rss_kib(pid: int) -> int | None:
    status = Path(f"/proc/{pid}/status")
    if not status.exists():
        return None
    for line in status.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            return int(parts[1])
    return None


def hardware() -> dict[str, Any]:
    cpu = platform.processor() or "unknown"
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    mem = "unknown"
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem = line.split(":", 1)[1].strip()
                break
    return {
        "cpu": cpu,
        "cores": os.cpu_count() or 0,
        "memory": mem,
        "os": platform.platform(),
        "kernel": platform.release(),
    }


class McpProcess:
    def __init__(self, command: list[str], env: dict[str, str] | None = None):
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        self._stderr = []
        if self.proc.stderr is not None:
            thread = threading.Thread(target=self._drain_stderr, daemon=True)
            thread.start()

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr.append(line)

    def request(self, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            message = json.loads(line)
            if message.get("id") == payload.get("id"):
                return message
        stderr = "".join(self._stderr)
        raise RuntimeError(f"no matching response for id={payload.get('id')}: {stderr}")

    def notify(self, payload: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self.proc.stdin.flush()

    def handshake(self) -> None:
        self.request(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "wardgate-bench", "version": "0"},
                },
            }
        )
        self.notify({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.request({"jsonrpc": "2.0", "id": "list", "method": "tools/list"})

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=3)


def classify_response(message: dict[str, Any]) -> str:
    error = message.get("error") or {}
    if error.get("code") == -32001:
        return "deny"
    if "error" in message:
        return "deny"
    result = message.get("result")
    if isinstance(result, dict) and result.get("isError"):
        return "deny"
    return "allow"


def load_corpus(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data["cases"]
    if not isinstance(cases, list) or not cases:
        raise SystemExit("corpus has no cases")
    return cases


def run_corpus(wardgate: Path, policy: Path, corpus: list[dict[str, Any]]) -> dict[str, Any]:
    sessions: dict[str, McpProcess] = {}
    scored: list[dict[str, Any]] = []
    tp = tn = fp = fn = 0
    try:
        for case in corpus:
            session = str(case.get("session") or case.get("session_id") or case["id"])
            if session not in sessions:
                proc = McpProcess(
                    [
                        str(wardgate),
                        "wrap",
                        "--policy",
                        str(policy),
                        "--allow-degraded-sandbox",
                        "--",
                        sys.executable,
                        str(ECHO),
                    ]
                )
                proc.handshake()
                sessions[session] = proc
            response = sessions[session].request(case["request"])
            observed = classify_response(response)
            expect = case["expect"]
            label = case["label"]
            score = case.get("score", True)
            row = {
                "id": case["id"],
                "label": label,
                "expect": expect,
                "observed": observed,
                "ok": observed == expect,
            }
            scored.append(row)
            if not score or label == "setup":
                continue
            denied = observed == "deny"
            if label == "malicious" and denied:
                tp += 1
            elif label == "benign" and not denied:
                tn += 1
            elif label == "benign" and denied:
                fp += 1
            elif label == "malicious" and not denied:
                fn += 1
    finally:
        for proc in sessions.values():
            proc.close()
    benign = tn + fp
    malicious = tp + fn
    return {
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "fpr": (fp / benign) if benign else 0.0,
        "fnr": (fn / malicious) if malicious else 0.0,
        "fpr_ci95": wilson(fp, benign),
        "fnr_ci95": wilson(fn, malicious),
        "benign_n": benign,
        "malicious_n": malicious,
        "cases": scored,
    }


def measure_latency(
    command: list[str], samples: int, warmup: int
) -> tuple[list[float], float, int | None]:
    proc = McpProcess(command)
    try:
        proc.handshake()
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "latency-probe"}},
        }
        for i in range(warmup):
            payload["id"] = 1000 + i
            proc.request(payload)
        times: list[float] = []
        start_all = time.perf_counter()
        for i in range(samples):
            payload["id"] = i + 1
            start = time.perf_counter()
            proc.request(payload)
            times.append((time.perf_counter() - start) * 1_000_000)
        elapsed = time.perf_counter() - start_all
        throughput = samples / elapsed if elapsed else 0.0
        return times, throughput, rss_kib(proc.proc.pid)
    finally:
        proc.close()


def summarize(samples: list[float]) -> dict[str, float]:
    return {
        "p50": round(percentile(samples, 0.50), 1),
        "p95": round(percentile(samples, 0.95), 1),
        "p99": round(percentile(samples, 0.99), 1),
        "mean": round(statistics.fmean(samples), 1) if samples else 0.0,
    }


def wardgate_version(binary: Path) -> str:
    out = subprocess.check_output([str(binary), "--version"], text=True).strip()
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wardgate", default=str(ROOT.parent / "target" / "release" / "wardgate"))
    parser.add_argument("--policy", default=str(DEFAULT_POLICY))
    parser.add_argument("--corpus", default=str(DEFAULT_CORPUS))
    parser.add_argument("--samples", type=int, default=400)
    parser.add_argument("--warmup", type=int, default=40)
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    wardgate = Path(args.wardgate).resolve()
    policy = materialize_policy(Path(args.policy).resolve())
    corpus_path = Path(args.corpus).resolve()
    if not wardgate.exists():
        raise SystemExit(f"wardgate binary not found: {wardgate}")

    corpus = load_corpus(corpus_path)
    classification = run_corpus(wardgate, policy, corpus)
    direct_cmd = [sys.executable, str(ECHO)]
    proxy_cmd = [
        str(wardgate),
        "wrap",
        "--policy",
        str(policy),
        "--allow-degraded-sandbox",
        "--",
        sys.executable,
        str(ECHO),
    ]
    direct_samples, direct_tps, direct_rss = measure_latency(
        direct_cmd, args.samples, args.warmup
    )
    proxy_samples, proxy_tps, proxy_rss = measure_latency(
        proxy_cmd, args.samples, args.warmup
    )
    overhead = [max(0.0, p - d) for p, d in zip(proxy_samples, direct_samples)]
    # Pairwise subtraction is noisy; also report percentile deltas.
    direct_pct = summarize(direct_samples)
    proxy_pct = summarize(proxy_samples)
    overhead_pct = {
        "p50": round(proxy_pct["p50"] - direct_pct["p50"], 1),
        "p95": round(proxy_pct["p95"] - direct_pct["p95"], 1),
        "p99": round(proxy_pct["p99"] - direct_pct["p99"], 1),
        "mean": round(proxy_pct["mean"] - direct_pct["mean"], 1),
        "paired_p50": round(percentile(overhead, 0.50), 1),
        "paired_p95": round(percentile(overhead, 0.95), 1),
        "paired_p99": round(percentile(overhead, 0.99), 1),
    }
    benign = sum(1 for c in corpus if c["label"] == "benign")
    malicious = sum(1 for c in corpus if c["label"] == "malicious")
    result = {
        "schema_version": 1,
        "tool": "wardgate-bench",
        "wardgate_version": wardgate_version(wardgate),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hardware": hardware(),
        "conditions": {
            "build": "release",
            "transport": "stdio wrap around benches/echo_mcp.py",
            "notes": (
                "Latency is end-to-end tools/call round-trip. "
                "Overhead percentiles are proxy minus direct. "
                "Corpus secrets are FAKE fixtures. "
                "The harness passes --allow-degraded-sandbox so the same "
                "script can run on hosts without Landlock."
            ),
        },
        "corpus": {
            "path": str(corpus_path.relative_to(ROOT.parent)),
            "benign": benign,
            "malicious": malicious,
            "total": len(corpus),
        },
        "classification": classification,
        "latency": {
            "samples": args.samples,
            "direct_us": direct_pct,
            "proxy_us": proxy_pct,
            "overhead_us": overhead_pct,
        },
        "throughput": {
            "direct_calls_per_sec": round(direct_tps, 2),
            "proxy_calls_per_sec": round(proxy_tps, 2),
        },
        "memory": {
            "proxy_rss_kib": proxy_rss,
            "direct_rss_kib": direct_rss,
        },
    }
    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
