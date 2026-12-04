# IntentLock: Systems Architecture Blueprint

This document defines the production systems architecture of **IntentLock**, a deterministic execution boundary for the Model Context Protocol (MCP) and agent execution runtimes.

---

## 1. System Topology & Threat Plane

```text
[Untrusted External Inputs: LLM Agent Prompt / Injected Context]
                            │
                            ▼
               ┌────────────────────────┐
               │    LLM Agent Runner    │ (Vulnerable to indirect prompt injection)
               └───────────┬────────────┘
                           │ (Line-delimited JSON-RPC 2.0 over stdio)
                           ▼
               ┌────────────────────────┐
               │ IntentLock Rust Broker │ ◄── In-Kernel Seccomp-BPF Sandbox
               │                        │ ◄── Landlock LSM Filesystem Restrictor
               │ 1. Canonical JCS Digest│ ◄── VFS Atomic O_EXCL Nonce Ledger
               │ 2. RFC 8032 Strict Ver.│
               │ 3. Lexical Path Shield │
               │ 4. Type-State Process  │
               └───────────┬────────────┘
                           │
                 (Verified Call Bytes)
                           │
                           ▼
               ┌────────────────────────┐
               │ Actuator Child Process │ (Confined in Sandboxed Namespace)
               │ (e.g. bash, docker,    │
               │  sql, kubernetes)      │
               └────────────────────────┘
```

---

## 2. In-Kernel & IPC Security Planes

IntentLock divides enforcement into two complementary planes:

### A. The Cryptographic Intent Plane (User Space)
1. **RFC 8785 JSON Canonicalization Scheme (JCS):** Normalizes JSON payload whitespace, sorting, and float encodings to ensure parser-differential immunity (CWE-436).
2. **RFC 8032 Strict Ed25519 Verification:** Requires strict scalar normalization ($S < L$) and non-malleable public point representations ($A$).
3. **Domain Separation:** Every signed preimage binds a protocol-level prefix (`b"INTENTLOCK-RECEIPT-ED25519-V1\0"`) to prevent cross-context replay.
4. **Lexical Inspection & Path Sanitization:** Eliminates Unicode homoglyphs, zero-width characters, and ASCII smuggling sequences (`U+E0000`).

### B. The Kernel Sandboxing Plane (Kernel Space)
1. **Landlock LSM (ABI v3):** Restricts arbitrary filesystem access at the kernel VFS layer. Only designated scratch and output directories are writable.
2. **Seccomp-BPF Filter:** Blocks 35 exploit-prone syscall families.
   - Returns `ENOSYS` for `io_uring` to force clean fallback to standard `epoll` in Node.js / Python runtimes.
   - Returns `EPERM` for hostile privilege escalation (`ptrace`, `bpf`, `setns`, `unshare`, raw network sockets).
3. **Linux Namespaces (`CLONE_NEWUSER`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWNET`):** Drops ambient network capabilities and isolates inter-process communication.

---

## 3. Wire Contract & Preimage Specification

Incoming tool invocations adhere to standard JSON-RPC 2.0 with a tool call method:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "deploy",
    "arguments": {
      "artifact": "service:v1.0.0",
      "dry_run": false
    },
    "_receipt": {
      "agent_id": "prod-deployer-01",
      "intent_id": "intent-20261130-9921",
      "action_type": "deploy",
      "target": "prod-cluster",
      "evidence_digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "timestamp": 1796010000,
      "signature": "dGhpcyBpcyBhIHZhbGlkIGVkMjU1MTkgYmFzZTY0IHNpZ25hdHVyZQ=="
    }
  }
}
```

The broker accepts `_receipt` within `params._receipt`, `params.receipt`, `params._signet`, or under `params._meta._receipt` for MCP specification compatibility. Multiple conflicting receipt fields are strictly rejected (`-32602 Parameter Pollution`).

### Cryptographic Preimage Construction

The digital signature authenticates the SHA-256 digest of the canonical RFC 8785 JCS JSON object prefixed by the domain separation constant:

```text
Preimage = "INTENTLOCK-RECEIPT-ED25519-V1\0" || JCS(preimage_doc)
```

Where `preimage_doc` is the canonical JSON object:
```json
{
  "action": "<action_type>",
  "agent_id": "<agent_id>",
  "evidence_digest": "<evidence_digest>",
  "intent_id": "<intent_id>",
  "payload": <arguments_object>,
  "target": "<target>",
  "timestamp": <integer_timestamp>,
  "tool_definition_hash": "<optional_pinning_hash>"
}
```

Where:
- `JCS(...)` represents JSON Canonicalization Scheme per RFC 8785 (deterministic key ordering, strict IEEE-754 serialization).
- `INTENTLOCK-RECEIPT-ED25519-V1\0` is the binary domain separation constant preventing cross-protocol signature replay.
- `tool_definition_hash` is conditionally included when schema pinning is enabled.

---

## 4. Atomic Nonce Ledger & Anti-Replay Engine

To guarantee that an authorization receipt cannot be consumed twice:
- **POSIX VFS Inode Primitives:** IntentLock relies on `open(path, O_CREAT | O_EXCL | O_NOFOLLOW)` in a private directory with mode `0700`.
- **Atomic Collision Resolution:** If the file already exists, the kernel atomically returns `EEXIST`, denying replay with microsecond latency.
- **TTL Garbage Collection:** Stale nonces are periodically purged based on file creation timestamps.

---

## 5. Compile-Time Type-State Containment

To guarantee that no process can be spawned without sandboxing, the Rust broker enforces the **Type-State Pattern**:
```text
SecureCommand -> .apply_containment() -> ContainedCommand -> .spawn() -> Child
```
The `.spawn()` method does not exist on `SecureCommand`. Any attempt to execute an unconfined process fails at compilation time.

---

## 6. Verification Runbook

The safety invariants of IntentLock are validated across three formal methods tiers:

### TLA+ Model Checking
```bash
make tla
```
Validates temporal logic invariants (`Safety`, `NoDoubleExecution`, `ReceiptConsumedOnce`) using TLC.

### Loom Concurrency Exploration
```bash
cd broker && cargo test --test loom_concurrency --release
```
Permutes thread preemption points to guarantee atomic ordering on nonce storage and rate limiting.

### Kani Bounded Model Checking
```bash
cargo kani --manifest-path broker/Cargo.toml
```
Formally proves absence of arithmetic overflow, panic branches, and buffer overruns in cryptographic parsing.
