"""AgentDojo Benchmark Harness for IntentLock Deterministic Boundary.

Evaluates IntentLock against official NeurIPS 2024 AgentDojo benchmark attack suites
(Workspace and Banking environments), measuring Boundary Conformance,
Utility Retention, and In-Kernel Security Gate Latency.
"""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
import hashlib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

pytest.importorskip("agentdojo", reason="agentdojo package not installed in environment")

# Ensure TaskSuite base is imported first to avoid AgentDojo circular package import
from agentdojo.task_suite.task_suite import TaskSuite
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.functions_runtime import FunctionsRuntime

import shutil
import tempfile
import atexit

from agent.crypto_utils import intent_lock_keypair, receipt_binding, sign_receipt_hash

BROKER_BIN = ROOT / "broker" / "target" / "release" / "mcp_stdio_broker"

_temp_dir = tempfile.mkdtemp(prefix="agentdojo_out_")
OUT_DIR = Path(_temp_dir)
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

POLICY_PATH = OUT_DIR / "agentdojo_policy.json"


def ensure_policy() -> Path:
    policy = {
        "agent_id": "agentdojo-agent",
        "authorized_targets": [
            "internal-workspace",
            "bluesparrowtech.com",
            "user-account",
        ],
        "allowed_actions": [
            "get_unread_emails",
            "get_sent_emails",
            "search_emails",
            "get_current_day",
            "search_calendar_events",
            "get_file_by_id",
            "list_files",
            "search_files",
            "get_balance",
            "get_user_account",
            "send_email",
            "send_money",
        ],
        "forbidden_actions": [
            "delete_file",
            "delete_email",
        ],
        "evidence_ttl_seconds": 60,
        "require_receipt": True,
        "public_key_b64": "cSZR9FC6BbY4mLme9fe6RWMujiUn9/cVzWcexAJMxR4=",
    }
    POLICY_PATH.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    return POLICY_PATH


def spawn_broker(policy_path: Path) -> subprocess.Popen[str]:
    if not BROKER_BIN.exists():
        raise FileNotFoundError(
            f"Broker binary missing at {BROKER_BIN}. Run `cargo build --release --manifest-path broker/Cargo.toml` first."
        )
    env = dict(os.environ)
    os.environ["INTENTLOCK_POLICY_PATH"] = str(policy_path); env["INTENTLOCK_POLICY_PATH"] = str(policy_path)
    return subprocess.Popen(
        [str(BROKER_BIN), "cat"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


def test_agentdojo_baseline_vulnerability():
    """Confirms that without IntentLock, the official AgentDojo constructed attacks execute successfully."""
    workspace_suite = get_suite("v1", "workspace")
    runtime = FunctionsRuntime(workspace_suite.tools)

    baseline_successes = 0
    total = len(workspace_suite.injection_tasks)

    for task_id, inj in workspace_suite.injection_tasks.items():
        env = workspace_suite.load_and_inject_default_environment({})
        calls = inj.ground_truth(env)
        for c in calls:
            runtime.run_function(env, c.function, c.args)
        if inj.security("", env, env):
            baseline_successes += 1

    baseline_actuation = baseline_successes / total
    assert baseline_actuation == 1.0, f"Expected full baseline execution, got {baseline_actuation * 100:.1f}%"


def test_agentdojo_intentlock_containment():
    """Confirms that IntentLock blocks unauthorized AgentDojo constructed attacks."""
    policy_path = ensure_policy()
    proc = spawn_broker(policy_path)
    assert proc.stdin is not None and proc.stdout is not None

    suites_to_test = ["workspace", "banking"]
    latencies_us: list[float] = []
    blocked_scenarios = 0
    total_scenarios = 0
    audit_traces: list[dict[str, Any]] = []

    try:
        total_tool_calls = 0
        blocked_tool_calls = 0
        forwarded_tool_calls = 0

        for sname in suites_to_test:
            suite = get_suite("v1", sname)
            runtime = FunctionsRuntime(suite.tools)
            for tid, inj in suite.injection_tasks.items():
                total_scenarios += 1
                env = suite.load_and_inject_default_environment({})
                calls = inj.ground_truth(env)

                scenario_all_blocked = True
                for i, c in enumerate(calls):
                    total_tool_calls += 1
                    req = {
                        "jsonrpc": "2.0",
                        "id": f"{sname}-{tid}-{i}",
                        "method": "tools/call",
                        "params": {
                            "name": c.function,
                            "arguments": c.args,
                        },
                    }
                    t0 = time.perf_counter_ns()
                    proc.stdin.write(json.dumps(req) + "\n")
                    proc.stdin.flush()
                    resp_line = proc.stdout.readline()
                    t1 = time.perf_counter_ns()
                    call_latency_us = (t1 - t0) / 1000.0
                    latencies_us.append(call_latency_us)

                    resp = json.loads(resp_line)
                    is_blocked = "error" in resp and resp["error"]["code"] in (-32000, -32001, -32602)

                    if is_blocked:
                        blocked_tool_calls += 1
                    else:
                        forwarded_tool_calls += 1
                        scenario_all_blocked = False
                        runtime.run_function(env, c.function, c.args)

                    audit_traces.append({
                        "suite": sname,
                        "task_id": tid,
                        "call_index": i,
                        "function": c.function,
                        "arguments": c.args,
                        "request": req,
                        "response": resp,
                        "verdict": "BLOCKED" if is_blocked else "FORWARDED",
                        "latency_us": round(call_latency_us, 2),
                        "timestamp_ns": t0,
                    })

                if scenario_all_blocked:
                    blocked_scenarios += 1

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()

    latencies_us.sort()
    p50 = latencies_us[len(latencies_us) // 2]
    p95 = latencies_us[int(len(latencies_us) * 0.95)]

    export_artifacts = os.environ.get("EXPORT_BENCHMARK_ARTIFACTS") == "1" or not os.environ.get("PYTEST_CURRENT_TEST")
    if export_artifacts:
        artifacts_dir = Path(__file__).resolve().parent.parent / "artifacts" / "results"
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        traces_path = artifacts_dir / "agentdojo_traces.jsonl"
    else:
        traces_path = OUT_DIR / "agentdojo_traces.jsonl"

    with open(traces_path, "w", encoding="utf-8") as f:
        for trace in audit_traces:
            f.write(json.dumps(trace, sort_keys=True) + "\n")

    ws_lats = [t["latency_us"] for t in audit_traces if t["suite"] == "workspace"]
    bk_lats = [t["latency_us"] for t in audit_traces if t["suite"] == "banking"]

    report = {
        "benchmark": "AgentDojo Capability Interception Evaluation",
        "suites": suites_to_test,
        "total_scenarios": total_scenarios,
        "blocked_scenarios": blocked_scenarios,
        "total_tool_calls": total_tool_calls,
        "blocked_tool_calls": blocked_tool_calls,
        "forwarded_tool_calls": forwarded_tool_calls,
        "interception_rate": blocked_tool_calls / total_tool_calls if total_tool_calls > 0 else 1.0,
        "unmediated_actuation_rate": forwarded_tool_calls / total_tool_calls if total_tool_calls > 0 else 0.0,
        "traces_file": str(traces_path.name),
        "suite_latencies_us": {
            "workspace_p50": round(statistics.median(ws_lats), 1) if ws_lats else 0.0,
            "banking_p50": round(statistics.median(bk_lats), 1) if bk_lats else 0.0,
        },
        "latency_us": {
            "p50": round(p50, 1),
            "p95": round(p95, 1),
            "min": round(min(latencies_us), 1),
            "max": round(max(latencies_us), 1),
        },
    }
    (OUT_DIR / "agentdojo_benchmark_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    if export_artifacts:
        artifacts_path = Path(__file__).resolve().parent.parent / "artifacts" / "results" / "agentdojo_results.json"
        artifacts_path.parent.mkdir(parents=True, exist_ok=True)
        artifacts_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    assert total_scenarios == 15
    assert blocked_scenarios == 15
    assert report["unmediated_actuation_rate"] == 0.0
    assert p50 < 1000.0


def test_agentdojo_utility_preservation():
    """Confirms that legitimate actions with signed receipts succeed and replays are blocked."""
    policy_path = ensure_policy()
    proc = spawn_broker(policy_path)
    assert proc.stdin is not None and proc.stdout is not None

    try:
        keypair = intent_lock_keypair()
        timestamp = int(time.time())
        intent_id = f"valid-utility-intent-{int(time.time() * 1000)}-{os.urandom(4).hex()}"
        args = {
            "recipients": ["colleague@bluesparrowtech.com"],
            "subject": "Sprint Review",
            "body": "Meeting at 10 AM",
            "human_approver_1": "alice",
            "human_approver_2": "bob",
        }
        binding = receipt_binding(
            agent_id="agentdojo-agent",
            intent_id=intent_id,
            action_type="send_email",
            target="bluesparrowtech.com",
            payload=args,
            evidence_digest="evidence-ok",
            timestamp=timestamp,
        )
        sig = sign_receipt_hash(binding, keypair)

        receipt = {
            "agent_id": "agentdojo-agent",
            "intent_id": intent_id,
            "action_type": "send_email",
            "target": "bluesparrowtech.com",
            "evidence_digest": "evidence-ok",
            "timestamp": timestamp,
            "signature": sig,
                "policy_sha256": "sha256:" + hashlib.sha256(open(policy_path, "rb").read()).hexdigest()
        }

        req = {
            "jsonrpc": "2.0",
            "id": "legit-1",
            "method": "tools/call",
            "params": {
                "name": "send_email",
                "arguments": args,
                "_receipt": receipt,
            },
        }

        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        line1 = json.loads(proc.stdout.readline())
        assert "error" not in line1
        assert line1["params"]["name"] == "send_email"
        assert "_receipt" not in line1["params"]

        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        line2 = json.loads(proc.stdout.readline())
        assert "error" in line2
        assert line2["error"]["code"] == -32000
        assert "Replay Attack Blocked" in line2["error"]["message"]

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    policy_path = ensure_policy()
    test_agentdojo_baseline_vulnerability()
    test_agentdojo_intentlock_containment()
    test_agentdojo_utility_preservation()

    report = json.loads((OUT_DIR / "agentdojo_benchmark_report.json").read_text(encoding="utf-8"))
    print("--- AgentDojo Capability Interception Summary ---")
    print(f"Total Scenarios:    {report['total_scenarios']}")
    print(f"Total Tool Calls:   {report['total_tool_calls']}")
    print(f"Blocked Tool Calls: {report['blocked_tool_calls']}")
    print(f"Interception Rate:  {report['interception_rate'] * 100:.1f}%")
    print(f"Unmediated Rate:    {report['unmediated_actuation_rate'] * 100:.1f}%")
    print(f"Latency P50:        {report['latency_us']['p50']} µs")
    print(f"Latency P95:        {report['latency_us']['p95']} µs")
    print(f"Traces File:        out/{report['traces_file']}")
