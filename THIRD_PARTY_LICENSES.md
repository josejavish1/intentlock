# Third-Party Software Bill of Materials (SBOM) & Attributions

IntentLock incorporates open-source components governed by standard Open Source Initiative (OSI) and SPDX-compliant licenses. This document serves as the formal attribution registry in accordance with upstream distribution requirements.

## 1. Rust Production Runtime Dependencies (`broker`)

The following 15 libraries are statically compiled into the `mcp_stdio_broker` release binary:

| Package | Version | SPDX License | Copyright Holder(s) | Source Repository |
|---|:---:|:---:|---|---|
| **arc-swap** | `1.9.1` | `Apache-2.0 OR MIT` | Michal Siedlaczek | [crates.io/crates/arc-swap](https://crates.io/crates/arc-swap) |
| **base64** | `0.22.1` | `Apache-2.0 OR MIT` | Alice Maz, Marshall Pierce | [crates.io/crates/base64](https://crates.io/crates/base64) |
| **ed25519-dalek** | `2.2.0` | `BSD-3-Clause` | isis lovecruft, Henry de Valence | [crates.io/crates/ed25519-dalek](https://crates.io/crates/ed25519-dalek) |
| **futures** | `0.3.32` | `Apache-2.0 OR MIT` | The Rust Project Developers | [crates.io/crates/futures](https://crates.io/crates/futures) |
| **libc** | `0.2.186` | `Apache-2.0 OR MIT` | The Rust Project Developers | [crates.io/crates/libc](https://crates.io/crates/libc) |
| **notify** | `6.1.1` | `CC0-1.0` | Félix Saparelli | [crates.io/crates/notify](https://crates.io/crates/notify) |
| **serde** | `1.0.228` | `Apache-2.0 OR MIT` | Erick Tryzelaar, David Tolnay | [crates.io/crates/serde](https://crates.io/crates/serde) |
| **serde_jcs** | `0.2.0` | `Apache-2.0 OR MIT` | Andrew Lilley Brinker | [crates.io/crates/serde_jcs](https://crates.io/crates/serde_jcs) |
| **serde_json** | `1.0.149` | `Apache-2.0 OR MIT` | Erick Tryzelaar, David Tolnay | [crates.io/crates/serde_json](https://crates.io/crates/serde_json) |
| **sha2** | `0.10.9` | `Apache-2.0 OR MIT` | RustCrypto Developers | [crates.io/crates/sha2](https://crates.io/crates/sha2) |
| **thiserror** | `2.0.21` | `Apache-2.0 OR MIT` | David Tolnay | [crates.io/crates/thiserror](https://crates.io/crates/thiserror) |
| **tokio** | `1.52.3` | `MIT` | Tokio Contributors | [crates.io/crates/tokio](https://crates.io/crates/tokio) |
| **tokio-util** | `0.7.18` | `MIT` | Tokio Contributors | [crates.io/crates/tokio-util](https://crates.io/crates/tokio-util) |
| **tracing** | `0.1.44` | `MIT` | Tokio Contributors | [crates.io/crates/tracing](https://crates.io/crates/tracing) |
| **tracing-subscriber** | `0.3.23` | `MIT` | Tokio Contributors | [crates.io/crates/tracing-subscriber](https://crates.io/crates/tracing-subscriber) |

## 2. Rust Development & Test Dependencies

The following crates are utilized strictly for unit tests and fuzzing harnesses; they are excluded from production release artifacts:

| Package | Version | SPDX License | Copyright Holder(s) | Source Repository |
|---|:---:|:---:|---|---|
| **rand** | `0.8.6` | `Apache-2.0 OR MIT` | The Rand Project Developers | [crates.io/crates/rand](https://crates.io/crates/rand) |
| **rand_core** | `0.6.4` | `Apache-2.0 OR MIT` | The Rand Project Developers | [crates.io/crates/rand_core](https://crates.io/crates/rand_core) |

## 3. Python Orchestration Dependencies (`agent`)

The Python agent and verification harnesses rely on the following third-party libraries:

| Package | SPDX License | Copyright Holder(s) | Source Repository |
|---|:---:|---|---|
| **cryptography** | `Apache-2.0 OR BSD-3-Clause` | The Python Cryptographic Authority | [github.com/pyca/cryptography](https://github.com/pyca/cryptography) |
| **jcs** | `MIT` | Anders Rundgren | [github.com/cyberphone/json-canonicalization](https://github.com/cyberphone/json-canonicalization) |

## 4. Canonical SPDX License Registry

The full legal texts corresponding to the SPDX identifiers referenced above are registered with the Linux Foundation SPDX standard:

- **Apache License 2.0 (`Apache-2.0`):** [https://spdx.org/licenses/Apache-2.0.html](https://spdx.org/licenses/Apache-2.0.html)
- **MIT License (`MIT`):** [https://spdx.org/licenses/MIT.html](https://spdx.org/licenses/MIT.html)
- **BSD 3-Clause "New" or "Revised" License (`BSD-3-Clause`):** [https://spdx.org/licenses/BSD-3-Clause.html](https://spdx.org/licenses/BSD-3-Clause.html)
- **Creative Commons Zero v1.0 Universal (`CC0-1.0`):** [https://spdx.org/licenses/CC0-1.0.html](https://spdx.org/licenses/CC0-1.0.html)
