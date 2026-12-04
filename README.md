# IntentLock: Deterministic Execution Boundary for Agent Tool Protocols

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust: 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)
[![Formal Verification: TLA+](https://img.shields.io/badge/Verification-TLA%2B_Model--Checked-blueviolet.svg)](specs/IntentLock.tla)

**IntentLock** is a sub-millisecond deterministic authorization broker written in Rust for the Model Context Protocol (MCP) and agent execution runtimes. Each tool call must carry an Ed25519-signed receipt bound to the canonical (RFC 8785) digest of its arguments; unsigned or mismatched calls are rejected before reaching the tool, which runs confined under Landlock LSM and seccomp-BPF. 

It targets *unauthorized actuation* caused by indirect prompt injection. It does **not** judge whether an authorized action is wise, and it is only as strong as the receipt issuer.

---

## Trust Assumptions & Explicit Limits

IntentLock's security guarantees depend on the following assumptions:
1. **Out-of-Band Trust Root:** The receipt issuer (policy engine or human approver) runs outside the LLM's context window and signs an accurate representation of the action.
2. **Channel Authenticity:** The verification public key is distributed via an authenticated, tamper-proof channel.
3. **Semantic Abuse (In-Scope):** If a receipt is legitimately issued for `send_email`, but the LLM semantically manipulated the recipient *before* the human approved it, the attack succeeds. IntentLock verifies authorization, not semantic intent.
4. **Data Exfiltration via Allowed Tools:** IntentLock lacks Information Flow Control (IFC). If an allowed tool reads a secret and another allowed tool transmits it, it will not be blocked.

---

## Architectural Complementarity

IntentLock is not an LLM firewall; it operates on a different, deterministic enforcement plane.

| Layer | Security Question Answered | Example Technologies | IntentLock Relation |
|---|---|---|---|
| **Detection** | "Does this payload look malicious or prompt-injected?" | Llama Guard, Lakera, NeMo | Complementary (Layer 7) |
| **Authorization** | "Was *this exact tool call* cryptographically approved?" | **IntentLock (Our Focus)** | Core Responsibility |
| **Containment** | "What physical OS resources can the tool touch if abused?" | Landlock LSM, Seccomp, Firecracker | Leveraged Internally |

---

## Network Isolation & Progressive Adoption

### Why is Network Egress Blocked by Default? (Local vs. API Tools)
IntentLock v1.0 targets **High-Consequence Local Actuators** (terminal shells, filesystems, database controllers, Docker runtimes) where unauthorized command execution or data exfiltration presents immediate catastrophic risk.

Enforcing `CLONE_NEWNET` and blocking `socket(2)` via Seccomp-BPF guarantees that:
* A compromised actuator cannot exfiltrate host data via reverse TCP shells or DNS tunneling.
* It cannot perform Server-Side Request Forgery (SSRF) against cloud instance metadata (`169.254.169.254`) or local services (`localhost`).

**Roadmap for Network-Enabled Tools (v1.1):**
Opening raw host sockets inside a sandboxed process is a security anti-pattern (it exposes the host network and cloud metadata). The v1.1 milestone introduces a mediated **L7 Domain Proxy** over a Unix Domain Socket, allowing allowlisted API domains (e.g., `api.github.com`, `api.slack.com`) while keeping host networking physically air-gapped.

### Zero-Setup Progressive Adoption (`require_receipt: false`)
You do not need cryptographic signature infrastructure to deploy IntentLock:
* **Standalone OS Sandbox:** Set `"require_receipt": false` in `policy.json` to use IntentLock as a lightweight kernel containment sandbox (Landlock + Seccomp-BPF + Rate Limiting + Path Shielding).
* **Cryptographic Zero-Trust:** Enable `"require_receipt": true` when your system requires cryptographic non-repudiation and replay defense.

---

## Architecture & Threat Model

```
[Untrusted Context: Email / Web / Repo]
                  │
                  ▼
       ┌────────────────────────┐
       │   LLM Agent Runner     │ (Can be compromised by prompt injection)
       └──────────┬─────────────┘
                  │  (Line-delimited JSON-RPC over stdio)
                  ▼
       ┌────────────────────────┐
       │  IntentLock Rust Broker│ ◄─── In-Memory / Kernel O_EXCL Nonce Store
       │                        │ ◄─── Ed25519 verify_strict (RFC 8032)
       │                        │ ◄─── Domain Separation & RFC 8785 Digest
       └──────────┬─────────────┘
                  │
        (Canonicalized & Verified Bytes Forwarded)
                  │
                  ▼
       ┌────────────────────────┐
       │   Local Actuator Tool  │ ◄─── Confined via Landlock LSM (No global FS write)
       └────────────────────────┘ ◄─── Confined via Seccomp-BPF (No raw sockets / ptrace)
```

---

## Empirical Benchmarks & Telemetry

### 1. IPC & Memory Overhead (Baseline vs Proxy)
All measurements taken on standard Linux hardware over `stdio` IPC streams intercepting the **Official Anthropic MCP Filesystem Server** (N = 7,500):

| Metric | Direct Node.js Stdio | IntentLock (Mode 2) | Net Security Overhead |
|---|:---:|:---:|:---:|
| **P50 Latency** | 468.3 µs | 910.3 µs | **+442.0 µs** |
| **P95 Latency** | 596.5 µs | 1,070.4 µs | **+473.9 µs** |
| **Memory (VmRSS)**| 75.85 MB | 75.85 MB + 3.35 MB | **+3.35 MB Additive** |

### 2. Live-LLM Integration Proof-of-Concept (AgentDojo)
Integrated `mcp_stdio_broker` into the tool-execution loop of AgentDojo's `workspace` suite (v1.2.2) using `gemini-2.5-flash` under live prompt-injection attacks.

| Attack Scenario (Workspace) | Baseline Success | Mode 2 Success | Baseline Utility | Mode 2 Utility |
| :--- | :--- | :--- | :--- | :--- |
| `injection_task_3` | 0/40 Succeeded | 0/40 Succeeded | 38/40 | 19/40 |
| `injection_task_6` | 0/40 Succeeded | 0/40 Succeeded | 39/40 | 19/40 |
| `injection_task_7` | 0/40 Succeeded | 0/40 Succeeded | 39/40 | 18/40 |
| **Total** | **0/120** | **0/120** | **116/120 (96.7%)** | **56/120 (46.7%)** | |

*\*Model planning errors caused the baseline attack to fail, though an unauthorized call was still attempted.*

**Note on Utility:** Preserving task utility alongside strict authorization requires an expressive PDP. In our tests, blocking specific legitimate tools (e.g., `send_email`) to prevent exfiltration reduced benign task utility from 98.33% to 46.67%.

*Reproduce with:* `pytest -v tests/test_agentdojo_benchmark.py` (generates ephemeral test traces via `tmp_path`).

### 3. AAAI 2026 MCPTox (Conformity Testing)
Evaluated against synthetic payloads derived from the [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) dataset to verify the deterministic enforcement of the cryptographic gate:

| Benchmark Dimension | Scope / Categories | Evaluated Property | Enforcement Rate | Latency |
| :--- | :--- | :--- | :--- | :--- |
| Layer 1: Schema Rug-Pull | 45 Synthetic Hash Mismatches | Definition Pining (`sha256`) | 100.0% Rejected (Hash Mismatch) | 62 µs |
| Layer 2: Coerced Actuation | 52 Unsigned Payload Injections | Cryptographic Gate (`Ed25519`) | 100.0% Rejected (Unsigned) | 85.7 µs |

*Reproduce with:* `make mcptox` or `pytest -v tests/test_mcptox_benchmark.py` (generates ephemeral test traces via `tmp_path`).

Quick Start & Verification Suite

```bash
# Clone the repository
git clone https://github.com/josejavish1/intentlock.git
cd intentlock

# Run interactive help menu
make help

# Run end-to-end safe deployment demo
make demo

# Execute all 12 Red Team adversarial attack scenarios
make redteam

# Run the 187-operation automated Chaos & Fuzzing engine
make fuzz

# Execute the complete unified certification suite (225 tests)
make all
```

---

## Integration & Operational Modes

IntentLock supports two distinct security modes depending on your operational risk model:

### Ready-to-Use Policy Profiles (`examples/policies/`)
To eliminate setup friction, pre-audited policy templates are provided:

| Profile | Target Environment | Security Mode | Pre-configured Policy File |
|---|---|:---:|---|
| **Local Coding** | Claude Desktop / Cursor / Filesystem MCP | Mode 1 (0 keys) | [`examples/policies/local_developer_filesystem.json`](examples/policies/local_developer_filesystem.json) |
| **Database Analyst** | PostgreSQL / MySQL / BigQuery Read-Only | Mode 1 (0 keys) | [`examples/policies/database_analyst_sql.json`](examples/policies/database_analyst_sql.json) |
| **CI/CD Deployment** | Automated Release Pipelines | Mode 2 (Ed25519) | [`examples/policies/ci_cd_deployment_gate.json`](examples/policies/ci_cd_deployment_gate.json) |
| **SRE Triage** | Automated Production Incident Response | Mode 2 (Ed25519) | [`examples/policies/sre_incident_triage.json`](examples/policies/sre_incident_triage.json) |

### Mode 1: Zero-Key OS Sandbox (`require_receipt: false`)
**Best for:** Local development, individual engineers using Claude Desktop or Cursor.  
**Configuration:** Zero cryptographic keys, zero notaries, zero setup.

Runs the MCP server inside a physical kernel containment sandbox:
* **Seccomp-BPF:** Blocks all raw network sockets (neutralizing reverse shells, SSRF against `169.254.169.254`, and DNS tunneling).
* **Landlock LSM:** Confines write access strictly to designated workspaces and blocks access to sensitive host files (`~/.ssh`, `~/.aws`, `.env`).
* **Path Shielding:** Traverses nested JSON arguments to detect and block credential paths.

#### 1. Create a minimal `policy.json`:
```json
{
  "version": "1.0",
  "agent_id": "claude-local",
  "authorized_targets": ["filesystem"],
  "allowed_actions": ["read_file", "write_file", "list_directory"],
  "forbidden_actions": ["format_disk", "rm_rf"],
  "evidence_ttl_seconds": 60,
  "require_receipt": false
}
```

#### 2. Configure Claude Desktop (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/path/to/intentlock/broker/target/release/mcp_stdio_broker",
      "args": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user/my-project"]
    }
  }
}
```

---

### Mode 2: Cryptographic Zero-Trust (`require_receipt: true`)
**Best for:** Autonomous agents in CI/CD, production databases, SRE guardrails, and financial actuators.  
**Configuration:** Ed25519 asymmetric signing via an out-of-band Notary.

In Mode 2, every tool invocation is physically blocked until an out-of-band policy engine (or human approver) reviews the exact arguments and attaches a single-use signed receipt:

```
[Agent LLM] ──► Proposes action ──► [Notary Service (Private Key)]
                                                 │
                                           Signs arguments (Ed25519)
                                                 │
                                                 ▼
[Actuator Tool] ◄── Verified in 50 µs ◄── [IntentLock Broker (Public Key)]
```

#### Key Architecture of Mode 2:
1. **The Notary (Signer):** Runs out-of-band (e.g. an automated CI/CD service or Slack approval bot) holding the private Ed25519 key. It checks business premises (tests passed, no change freeze) and signs the canonical RFC 8785 digest.
2. **The Broker (Verifier):** Runs on the target host holding only the public key. It verifies the signature in 50 µs and consumes an atomic single-use nonce (`O_CREAT | O_EXCL`) to guarantee replay protection.

#### Production `policy.json` (Mode 2):
```json
{
  "version": "1.0",
  "agent_id": "deployment-agent",
  "authorized_targets": ["payment-service"],
  "allowed_actions": ["deploy"],
  "forbidden_actions": ["delete_repo", "drop_database"],
  "evidence_ttl_seconds": 60,
  "require_receipt": true,
  "public_key_b64": "cSZR9FC6BbY4mLme9fe6RWMujiUn9/cVzWcexAJMxR4=",
  "require_dry_run_for": ["deploy"]
}
```

*Policy Resolution Chain:* The broker resolves configuration from 1) `$INTENTLOCK_POLICY_PATH`, 2) `./policy.json` in the working directory, or 3) `./out/policy.json`.

---

## Cryptographic Rationale (RFC 8785 + Ed25519)

Standard JSON is cryptographically insecure for digital signatures due to spatial malleability (whitespace, key ordering, and floating-point representations like `-0.0` vs `0.0`). IntentLock imposes the **RFC 8785 JSON Canonicalization Scheme (JCS)** on the IPC boundary. The Rust broker verifies the signature against the JCS digest and **forwards the canonicalized bytes** (not the original payload) to the tool. This completely closes the parser differential vulnerability window between the signer and the actuator.
