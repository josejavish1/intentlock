"""Cold-Start Latency Benchmark.

Measures per-invocation cold start latency: direct stdio baseline vs broker interception.
"""

from __future__ import annotations

import json
import statistics
import subprocess
import time
from pathlib import Path

from agent.evidence_provider import collect_signed_evidence
from agent.intentlock_service import DeploymentIntentLock
from agent.orchestrator import POLICY_PATH, build_mcp_payload, default_deploy_intent


def run_baseline(payload: dict, count: int = 100) -> list[float]:
    latencies = []
    for _ in range(count):
        start = time.perf_counter_ns()
        proc = subprocess.Popen(
            ["python3", "agent/deployment_tool.py"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out, _ = proc.communicate(json.dumps(payload) + "\n")
        end = time.perf_counter_ns()
        latencies.append((end - start) / 1_000_000)
    return latencies


def run_intentlock(payload: dict, count: int = 100) -> list[float]:
    latencies = []
    for _ in range(count):
        start = time.perf_counter_ns()
        env = dict(subprocess.os.environ)
        os.environ["INTENTLOCK_POLICY_PATH"] = str(POLICY_PATH); env["INTENTLOCK_POLICY_PATH"] = str(POLICY_PATH)
        proc = subprocess.Popen(
            ["./broker/target/release/mcp_stdio_broker", "python3", "agent/deployment_tool.py"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        out, _ = proc.communicate(json.dumps(payload) + "\n")
        end = time.perf_counter_ns()
        latencies.append((end - start) / 1_000_000)
    return latencies


def print_stats(name: str, latencies: list[float]) -> None:
    latencies.sort()
    p50 = statistics.median(latencies)
    p99 = latencies[int(len(latencies) * 0.99)]
    p999 = latencies[int(len(latencies) * 0.999)] if len(latencies) >= 1000 else latencies[-1]
    print(f"{name: <25} | p50: {p50:8.2f} ms | p99: {p99:8.2f} ms | p99.9: {p999:8.2f} ms")


def main() -> None:
    gate = DeploymentIntentLock()
    gate.write_broker_policy(POLICY_PATH)
    intent = default_deploy_intent()
    ev = collect_signed_evidence("healthy")
    dec = gate.evaluate(intent, ev)
    payload = build_mcp_payload(intent, dec.receipt)

    count = 100
    base_lats = run_baseline(payload, count)
    broker_lats = run_intentlock(payload, count)

    print("-" * 75)
    print_stats("Baseline (Direct Stdio)", base_lats)
    print_stats("IntentLock (Broker Intercept)", broker_lats)
    print("-" * 75)

    overhead_p50 = statistics.median(broker_lats) - statistics.median(base_lats)
    overhead_p99 = broker_lats[int(len(broker_lats) * 0.99)] - base_lats[int(len(base_lats) * 0.99)]

    print(f"Net Overhead (p50): {overhead_p50:.2f} ms")
    print(f"Net Overhead (p99): {overhead_p99:.2f} ms")


if __name__ == "__main__":
    main()
