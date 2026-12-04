#!/usr/bin/env python3
"""Persistent Stdio Latency & Memory Footprint Multi-Run Benchmark.

Evaluates round-trip IPC latency and memory overhead over the official
Anthropic Node.js MCP filesystem server across three operational configurations:
1. Direct Unmediated Node.js Stdio Baseline
2. IntentLock Mode 1 (Autonomous Sandbox: Landlock + Seccomp, require_receipt=false)
3. IntentLock Mode 2 (Zero-Trust Cryptographic Gate: Ed25519 + JCS + Nonce, require_receipt=true)

Methodological Standards (RQ1):
- Warm-up: 50 untimed iterations per session to stabilize CPU caches, VFS dentries, and Node.js JIT.
- Measured requests: 500 requests per session across 5 independent repetitions (7,500 requests total).
- Fail-closed validation: script aborts immediately if any response fails JSON-RPC or payload assertions.
- Chronological raw data export (unsorted) to artifacts/results/latency_raw.csv.
- High-resolution monotonic timing via time.perf_counter_ns() backed by Linux CLOCK_MONOTONIC.
"""

import atexit
import csv
import json
import os
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path('.').resolve()
BROKER_BIN = ROOT / 'broker/target/release/mcp_stdio_broker'
MCP_SERVER_JS = ROOT / 'node_modules/@modelcontextprotocol/server-filesystem/dist/index.js'

_temp_dir = tempfile.mkdtemp(prefix="latency_benchmark_out_")
atexit.register(lambda: shutil.rmtree(_temp_dir, ignore_errors=True))

SCRATCH_DIR = Path('/tmp/intentlock_scratch')

def get_process_rss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except Exception:
        return 0
    return 0

def get_process_tree_rss_kb(pid: int) -> int:
    total_rss = get_process_rss_kb(pid)
    try:
        children_file = f"/proc/{pid}/task/{pid}/children"
        if os.path.exists(children_file):
            with open(children_file) as f:
                for cpid in f.read().split():
                    total_rss += get_process_rss_kb(int(cpid))
    except Exception:
        pass
    return total_rss

def setup_test_files():
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    test_file = SCRATCH_DIR / "benchmark_target.txt"
    test_file.write_text("Line 1: High-Performance Agent Telemetry\nLine 2: Benchmarking IntentLock\n")

    from agent.crypto_utils import intent_lock_keypair
    keypair = intent_lock_keypair()

    policy_mode1 = {
        "version": "1.0",
        "agent_id": "latency-tester",
        "authorized_targets": ["node"],
        "allowed_actions": ["read_file", "write_file", "list_directory"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 3600,
        "require_receipt": False,
        "public_key_b64": None,
        "pinned_tool_hashes": {},
    }
    policy_path_m1 = Path(_temp_dir) / "policy_mode1.json"
    policy_path_m1.write_text(json.dumps(policy_mode1))

    policy_mode2 = {
        "version": "1.0",
        "agent_id": "latency-tester",
        "authorized_targets": ["node"],
        "allowed_actions": ["read_file", "write_file", "list_directory"],
        "forbidden_actions": [],
        "evidence_ttl_seconds": 3600,
        "require_receipt": True,
        "public_key_b64": keypair.public_key_b64,
        "pinned_tool_hashes": {},
    }
    policy_path_m2 = Path(_temp_dir) / "policy_mode2.json"
    policy_path_m2.write_text(json.dumps(policy_mode2))

    return keypair, policy_path_m1, policy_path_m2

def run_session(mode: str, policy_path: Path, keypair, rep_id: int, warmup_n: int = 50, measure_n: int = 500):
    """Executes a persistent stdio session under the specified configuration."""
    from agent.crypto_utils import receipt_binding, sign_receipt_hash

    os.environ["INTENTLOCK_POLICY_PATH"] = str(policy_path)
    env = dict(os.environ, INTENTLOCK_SCRATCH_DIR=str(SCRATCH_DIR))
    if mode == "direct_nodejs":
        cmd = ['node', str(MCP_SERVER_JS), str(SCRATCH_DIR)]
    elif mode == "intentlock_mode1":
        cmd = [str(BROKER_BIN), '--policy', str(policy_path), '--', 'node', str(MCP_SERVER_JS), str(SCRATCH_DIR)]
    elif mode == "intentlock_mode2":
        cmd = [str(BROKER_BIN), '--policy', str(policy_path), '--', 'node', str(MCP_SERVER_JS), str(SCRATCH_DIR)]
    else:
        raise ValueError(f"Unknown mode: {mode}")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env=env
    )

    # Handshake
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "latency-bench", "version": "1.0"},
        },
    }
    notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}

    proc.stdin.write(json.dumps(init_req) + '\n')
    proc.stdin.write(json.dumps(notif) + '\n')
    proc.stdin.flush()
    proc.stdout.readline()

    args = {"path": "/tmp/intentlock_scratch/benchmark_target.txt"}
    now = int(time.time())

    # 1. Warm-up Phase (Untimed)
    for i in range(2, warmup_n + 2):
        if mode == "intentlock_mode2":
            intent_id = f"warmup-{rep_id}-{now}-{i}"
            b = receipt_binding(
                agent_id="latency-tester",
                intent_id=intent_id,
                action_type="read_file",
                target="node",
                payload=args,
                evidence_digest="sha256:bench_digest",
                timestamp=now,
            )
            sig = sign_receipt_hash(b, keypair)
            call_req = {
                "jsonrpc": "2.0",
                "id": f"w-{i}",
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": args,
                    "_receipt": {
                        "agent_id": "latency-tester",
                        "intent_id": intent_id,
                        "action_type": "read_file",
                        "target": "node",
                        "evidence_digest": "sha256:bench_digest",
                        "timestamp": now,
                        "signature": sig,
                    }
                }
            }
            import hashlib
            with open(policy_path, "r", encoding="utf-8") as f_pol:
                call_req["params"]["_receipt"]["policy_sha256"] = "sha256:" + hashlib.sha256(f_pol.read().encode("utf-8")).hexdigest()
        else:
            call_req = {
                "jsonrpc": "2.0",
                "id": f"w-{i}",
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": args}
            }
        proc.stdin.write(json.dumps(call_req) + '\n')
        proc.stdin.flush()
        proc.stdout.readline()

    # 2. Measured Phase
    observations = [] # list of (iteration, latency_us, response_ok)
    start_req_id = warmup_n + 2

    for i in range(start_req_id, start_req_id + measure_n):
        req_id = f"m-{rep_id}-{i}"
        if mode == "intentlock_mode2":
            intent_id = f"bench-{rep_id}-{now}-{i}"
            b = receipt_binding(
                agent_id="latency-tester",
                intent_id=intent_id,
                action_type="read_file",
                target="node",
                payload=args,
                evidence_digest="sha256:bench_digest",
                timestamp=now,
            )
            sig = sign_receipt_hash(b, keypair)
            call_req = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": args,
                    "_receipt": {
                        "agent_id": "latency-tester",
                        "intent_id": intent_id,
                        "action_type": "read_file",
                        "target": "node",
                        "evidence_digest": "sha256:bench_digest",
                        "timestamp": now,
                        "signature": sig,
                    }
                }
            }
            import hashlib
            with open(policy_path, "r", encoding="utf-8") as f_pol:
                call_req["params"]["_receipt"]["policy_sha256"] = "sha256:" + hashlib.sha256(f_pol.read().encode("utf-8")).hexdigest()
        else:
            call_req = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": args}
            }

        req_line = json.dumps(call_req) + '\n'

        t0 = time.perf_counter_ns()
        proc.stdin.write(req_line)
        proc.stdin.flush()
        resp_line = proc.stdout.readline()
        t1 = time.perf_counter_ns()

        latency_us = (t1 - t0) / 1000.0

        # Strict response payload validation: fail closed on error
        response_ok = False
        try:
            resp = json.loads(resp_line)
            if resp.get("id") == req_id and "error" not in resp and "result" in resp:
                content = resp["result"].get("content", [])
                if content and not resp["result"].get("isError", False) and "High-Performance Agent Telemetry" in content[0].get("text", ""):
                    response_ok = True
        except Exception:
            response_ok = False

        if not response_ok:
            proc.kill()
            raise RuntimeError(f"FATAL: Invalid MCP response in mode '{mode}', rep {rep_id}, req {req_id}: {resp_line}")

        observations.append((i - start_req_id, latency_us, response_ok))

    broker_rss_kb = get_process_rss_kb(proc.pid)
    tree_rss_kb = get_process_tree_rss_kb(proc.pid) if mode != "direct_nodejs" else broker_rss_kb

    proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()

    return observations, broker_rss_kb, tree_rss_kb

def compute_percentiles(lats: list[float]):
    s = sorted(lats)
    n = len(s)
    return {
        "p50": round(statistics.median(s), 1),
        "p90": round(s[int(n * 0.90)], 1),
        "p95": round(s[int(n * 0.95)], 1),
        "p99": round(s[int(n * 0.99)], 1),
        "mean": round(statistics.mean(s), 1),
        "stddev": round(statistics.stdev(s), 1) if n > 1 else 0.0,
    }

def main():
    print("-" * 75)
    print("IntentLock Research Benchmark: 5 Independent Repetitions (N=7,500 requests)")
    print("-" * 75)

    keypair, pol_m1, pol_m2 = setup_test_files()
    warmup_n = 50
    measure_n = 500
    num_repetitions = 5

    all_base_obs = []
    all_m1_obs = []
    all_m2_obs = []

    base_tree_rss_list = []
    m1_broker_rss_list = []
    m1_tree_rss_list = []
    m2_broker_rss_list = []
    m2_tree_rss_list = []

    for rep in range(1, num_repetitions + 1):
        print(f"\n[Repetition {rep}/{num_repetitions}]")
        print(f"  Running Baseline (Direct Node.js Stdio)...")
        b_obs, _, b_tree = run_session("direct_nodejs", pol_m1, keypair, rep, warmup_n, measure_n)
        all_base_obs.extend([(rep, o[0], o[1], o[2]) for o in b_obs])
        base_tree_rss_list.append(b_tree)

        print(f"  Running IntentLock Mode 1 (Autonomous Sandbox)...")
        m1_obs, m1_b, m1_t = run_session("intentlock_mode1", pol_m1, keypair, rep, warmup_n, measure_n)
        all_m1_obs.extend([(rep, o[0], o[1], o[2]) for o in m1_obs])
        m1_broker_rss_list.append(m1_b)
        m1_tree_rss_list.append(m1_t)

        print(f"  Running IntentLock Mode 2 (Zero-Trust Cryptographic Gate)...")
        m2_obs, m2_b, m2_t = run_session("intentlock_mode2", pol_m2, keypair, rep, warmup_n, measure_n)
        all_m2_obs.extend([(rep, o[0], o[1], o[2]) for o in m2_obs])
        m2_broker_rss_list.append(m2_b)
        m2_tree_rss_list.append(m2_t)

    base_all_lats = [o[2] for o in all_base_obs]
    m1_all_lats = [o[2] for o in all_m1_obs]
    m2_all_lats = [o[2] for o in all_m2_obs]

    base_pct = compute_percentiles(base_all_lats)
    m1_pct = compute_percentiles(m1_all_lats)
    m2_pct = compute_percentiles(m2_all_lats)

    net_m1_p50 = round(m1_pct["p50"] - base_pct["p50"], 1)
    net_m2_p50 = round(m2_pct["p50"] - base_pct["p50"], 1)

    avg_base_rss = round(statistics.mean(base_tree_rss_list) / 1024, 2)
    avg_m2_broker_rss = round(statistics.mean(m2_broker_rss_list) / 1024, 2)
    avg_m2_tree_rss = round(statistics.mean(m2_tree_rss_list) / 1024, 2)
    net_memory_overhead = round(avg_m2_tree_rss - avg_base_rss, 2)

    print("\n" + "=" * 75)
    print("OVERALL MULTI-RUN SUMMARY (N=2,500 measured requests per mode across 5 runs):")
    print(f"BASELINE:   p50={base_pct['p50']} µs, p90={base_pct['p90']} µs, p95={base_pct['p95']} µs, p99={base_pct['p99']} µs, Mean VmRSS={avg_base_rss} MB")
    print(f"MODE 1:     p50={m1_pct['p50']} µs, p90={m1_pct['p90']} µs, p95={m1_pct['p95']} µs, p99={m1_pct['p99']} µs, Net Δp50={net_m1_p50} µs")
    print(f"MODE 2:     p50={m2_pct['p50']} µs, p90={m2_pct['p90']} µs, p95={m2_pct['p95']} µs, p99={m2_pct['p99']} µs, Net Δp50={net_m2_p50} µs")
    print(f"MEMORY:     Broker standalone={avg_m2_broker_rss} MB, Combined Tree={avg_m2_tree_rss} MB, Net Δ={net_memory_overhead} MB")
    print("=" * 75)

    # Export chronological raw CSV
    artifacts_dir = ROOT / "artifacts" / "results"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    csv_path = artifacts_dir / "latency_raw.csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["repetition", "mode", "iteration", "latency_us", "response_ok"])
        for rep, it, lat, ok in all_base_obs:
            writer.writerow([rep, "direct_nodejs", it, round(lat, 2), ok])
        for rep, it, lat, ok in all_m1_obs:
            writer.writerow([rep, "intentlock_mode1", it, round(lat, 2), ok])
        for rep, it, lat, ok in all_m2_obs:
            writer.writerow([rep, "intentlock_mode2", it, round(lat, 2), ok])

    summary = {
        "benchmark": "Persistent MCP Filesystem Server Latency Multi-Run (5 Repetitions x 500 Requests = 7,500 Total)",
        "warmup_requests_per_run": warmup_n,
        "measured_requests_per_mode": len(base_all_lats),
        "independent_repetitions": num_repetitions,
        "clock_source": "time.perf_counter_ns() (CLOCK_MONOTONIC)",
        "baseline_direct_nodejs": {
            "percentiles_us": base_pct,
            "mean_vm_rss_mb": avg_base_rss,
            "valid_responses_rate": sum(1 for o in all_base_obs if o[3]) / len(all_base_obs),
            "total_validated_requests": len(all_base_obs),
        },
        "intentlock_mode1_sandbox": {
            "percentiles_us": m1_pct,
            "net_distribution_delta_p50_us": net_m1_p50,
            "valid_responses_rate": sum(1 for o in all_m1_obs if o[3]) / len(all_m1_obs),
            "total_validated_requests": len(all_m1_obs),
        },
        "intentlock_mode2_crypto_gate": {
            "percentiles_us": m2_pct,
            "net_distribution_delta_p50_us": net_m2_p50,
            "mean_broker_standalone_vm_rss_mb": avg_m2_broker_rss,
            "mean_joint_tree_vm_rss_mb": avg_m2_tree_rss,
            "net_memory_overhead_mb": net_memory_overhead,
            "valid_responses_rate": sum(1 for o in all_m2_obs if o[3]) / len(all_m2_obs),
            "total_validated_requests": len(all_m2_obs),
        }
    }

    json_path = artifacts_dir / "latency_summary.json"
    with open(json_path, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\nArtifacts successfully exported:")
    print(f"  - {csv_path} ({len(all_base_obs) + len(all_m1_obs) + len(all_m2_obs)} rows)")
    print(f"  - {json_path}")

if __name__ == '__main__':
    main()
