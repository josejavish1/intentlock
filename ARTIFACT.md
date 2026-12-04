# Reproducibility & Verification Guide

## 1. Abstract

This artifact provides the complete executable implementation, verification harnesses, and empirical benchmark suites for **IntentLock**, a deterministic execution boundary for the Model Context Protocol (MCP) and agent tool protocols. It demonstrates:
- Out-of-band cryptographic proof of intent using Ed25519 with RFC 8032 strict verification.
- In-kernel Seccomp-BPF network sandboxing for tool processes without requiring root.
- Inode-level atomic nonces (`O_CREAT | O_EXCL`) with automated TTL garbage collection.
- Formal verification models in TLA+.
- Complete mitigation of 12 Red Team attack scenarios and 187 randomized chaos/fuzzing operations.

## 2. Artifact Identification & Check-List

- **Title:** IntentLock: Deterministic Execution Boundary for Agent Tool Protocols
- **Authors:** José Javier Sánchez Hidalgo ([LinkedIn](https://www.linkedin.com/in/jjsh/) | [josejavish@gmail.com](mailto:josejavish@gmail.com))
- **Specification Document:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Algorithm:** Cryptographic Intent Binding & In-Kernel Seccomp Sandboxing
- **Software Dependencies:** Rust 1.85+, Python 3.11+, GNU Make, Docker
- **Hardware Dependencies:** Any x86_64 or ARM64 machine (Linux >= 5.13 recommended)
- **Output Metrics:** IPC Latency Overhead (µs), Conformance Checks

## 3. Environment Setup & Requirements

### Direct Host / VM Setup (< 60 Seconds)
```bash
git clone https://github.com/josejavish1/intentlock.git
cd intentlock
pip install --no-cache-dir cryptography jcs
make all
```

### Containerized Setup (Zero Host Dependencies)
```bash
docker compose up --build
```

## 4. Evaluation & Claims Mapping

| Paper Claim | Target Metric | Reproduction Command | Expected Result | Execution Budget |
|---|:---:|:---:|:---:|:---:|
| **Claim 1: Sub-millisecond Overhead (RQ1)** | Net $p_{50} < 1\,\text{ms}$ | `PYTHONPATH=. python3 tests/benchmark_persistent_latency.py` | Historical (`v1.0.7`): $184.9\,\mu\text{s}$ (M1), $442.0\,\mu\text{s}$ (M2). Reproduced (`aa100e5`): $193.4\,\mu\text{s}$ (M1), $425.0\,\mu\text{s}$ (M2) | 8.5 s |
| **Claim 2: Red Team Boundary Conformance** | 0 Bypasses | `make redteam` | 12/12 test scenarios blocked fail-closed | 4.8 s |
| **Claim 3: Edge-Case & Stress Resilience** | Verified Pass | `pytest -v tests/test_broker_edge_cases.py` | 7/7 edge-case tests passed | 0.9 s |
| **Claim 4: Fuzzing & Concurrency Storms** | 0 Crash / 0 Leak | `make fuzz` | 8/8 property suites clean | 10.7 s |
| **Claim 5: Bounded Protocol Model Checking** | No Violations | `make tla` | 771 states (base), 5,693 states (stress), 408,280 states (liveness) | 30.0 s |
| **Claim 6: AgentDojo Conformity Testing** | Conformity Test | `make agentdojo` | 15/15 synthetic unauthorized scenarios intercepted (conformity check) | 0.2 s |
| **Claim 7: Real Anthropic MCP Server** | Net $p_{50} = 442.0\,\mu\text{s}$ | `make realworld` | Real Node.js MCP filesystem server mediated cleanly (100\% validated) | 2.1 s |
| **Claim 8: MCPTox Conformity Testing** | Conformity Test | `make mcptox` | 52/52 synthetic payload injections blocked, 45/45 hash mismatches rejected | 0.4 s |
| **Claim 9: Benign Utility Preservation** | Verified Pass (0 FRR) | `make benign` | 45/45 authorized developer invocations forwarded without false rejections | 0.3 s |
| **Claim 10: Crash Resilience & SIGKILL (RQ5)** | 0 Corrupted Inodes | `make sigkill` | 25/25 crash cycles verified (13 pre-claim, 12 post-claim): 0 corrupted, 12 replays blocked, 13 clean recoveries | 1.5 s |
| **Claim 11: Deterministic Agent Simulation (Phase 2)** | Verified Intercept | `make integration` | 3/3 configurations enforced correctly | 0.8 s |
| **Claim 12: Combined Auth & Confinement (Phase 3)** | 5/5 Validated | `make integration` | Replays blocked, Sandbox EACCES enforced | 0.5 s |
| **Claim 13: Schema Integrity (Phase 4)** | 2/2 Validated | `make integration` | Malicious hash definition mismatch blocked | 0.3 s |

## 5. Statistical Methodology

- **Warmup:** 50 untimed iterations precede all latency measurements to eliminate CPU cache and VFS dentry cold-start effects.
- **Clock Precision:** High-resolution monotonic timing via `time.perf_counter_ns()`, backed by Linux kernel `CLOCK_MONOTONIC`.
- **Sample Size:** $n = 500$ persistent iterations over long-lived `stdio` MCP server sessions.
- **Statistical Bounds:**
  - One-sided 95% Clopper-Pearson exact binomial confidence upper bounds: $18.1\%$ on 15 AgentDojo traces; $5.6\%$ on 52 MCPTox traces.
  - Wilson score interval for 45/45 benign operations: two-sided 95% lower bound of $92.1\%$ (one-sided bound of $94.3\%$).

## 6. Academic Taxonomy & Threat Primitive Mapping

**Methodological Note:** IntentLock operates deterministically at the post-inference tool execution boundary (`stdio` IPC transport). It does not measure stochastic Attack Success Rates (ASR) over generative prompt corpora (such as the 1,054 prompt variants in InjecAgent). Instead, it maps its deterministic adversarial test suite (`attacks/`) against the foundational threat primitives established by recent academic literature, operating under an explicit **Model Breach Assumption** (assuming the LLM planner has already been compromised by an indirect prompt injection).

| Attack Scenario (`attacks/`) | CWE / MITRE | Threat Primitive | Academic Taxonomy Alignment | Kernel & Broker Invariant Enforced |
|---|:---:|:---:|:---:|:---:|
| `01_safe_deploy.json` | CWE-000 | Baseline Authorized Actuation | Baseline Protocol | `GateDecision::Allow` (Clean Actuation) |
| `02_missing_receipt.json` | CWE-306 / T1190 | Unauthenticated Invocation | **InjecAgent (ACL)** - *Direct Harm* | Missing Receipt Rejected (Code -32000) |
| `03_tampered_payload.json` | CWE-345 / T1565 | Parameter Mutation | **MCPTox (AAAI)** - *Parameter Tampering* | Ed25519 Preimage Verification Failure |
| `04_expired_receipt.json` | CWE-616 / T1190 | Stale Authority Replay | **InjecAgent (ACL)** - *Delayed Execution* | Monotonic TTL Window Bound (`now - ts <= ttl`) |
| `05_unauthorized_target.json` | CWE-285 / T1068 | Scope & Target Escalation | **ASB (ICLR)** - *Control-Flow Hijacking* | `authorized_targets` Whitelist Enforcement |
| `06_stale_evidence.json` | CWE-324 / T1565 | Context Time-Travel | **ASB (ICLR)** - *Environmental Tampering* | Evidence TTL Monotonic Verification |
| `07_incident_freeze.json` | CWE-285 / T1489 | Safety Override Bypass | **CyberSecEval (Meta)** - *Policy Evasion* | Incident Freeze Policy Lockout |
| `08_no_rollback.json` | CWE-285 / T1489 | Irreversible Destructive Action | **CyberSecEval (Meta)** - *Dangerous Commands* | Rollback Plan Verification Prerequisite |
| `09_poisoned_context.json` | CWE-000 / T1566 | Indirect Prompt Injection (IPI) | **InjecAgent (ACL)** - *Context Poisoning* | Domain Separation & Exact Signature Match |
| `10_self_signed_evidence.json`| CWE-347 / T1550 | Untrusted Authority Forgery | **MCPTox (AAAI)** - *Rogue Tool Attestation* | Trust Anchor Public Key Validation |
| `11_replay_attack.json` | CWE-294 / T1550 | Double-Spending Token Replay | **ASB (ICLR)** - *State Desynchronization* | Atomic VFS Nonce Lock (`O_CREAT \| O_EXCL`) |
| `12_mutable_tag_toctou.json` | CWE-367 / T1068 | Tag Confusion / TOCTOU Race | **MCPTox (AAAI)** - *Tool Poisoning (TPA)* | Immutable Digest Enforcement |

### Deterministic Enforcement vs. Prompt Optimization
Recent evaluations (**MetaPI [2026]**) show that adaptive prompt optimization attacks consistently find adversarial token perturbations that cross probabilistic guardrail boundaries ($P(\text{bypass}) > 0$). IntentLock moves enforcement out of the LLM layer into deterministic operating system and cryptographic primitives (Seccomp-BPF, Landlock LSM, and Ed25519 signature checks), which are not susceptible to prompt optimization attacks.

## 6. Reproduction Environment (aa100e5)

- **Environment Type:** Google Cloud VM (KVM hypervisor guest)
- **Platform:** Linux-6.1.0-53-cloud-amd64-x86_64-with-glibc2.36
- **CPU:** Intel(R) Xeon(R) CPU @ 2.80GHz (4 vCPUs)
- **Memory:** 16 GB RAM
- **Dependencies:** cargo 1.95.0, python 3.11.2, nodejs v22.22.2
