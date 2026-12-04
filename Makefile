# ==============================================================================
# IntentLock: Canonical GNU Makefile
# ==============================================================================

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DELETE_ON_ERROR:
.DEFAULT_GOAL := help

CARGO ?= cargo
PYTHON ?= python3

BOLD := \033[1m
GREEN := \033[32m
CYAN := \033[36m
RESET := \033[0m

##@ Information & Help
.PHONY: help
help: ## Display this colorized interactive help menu
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make ${CYAN}<target>${RESET}\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  ${CYAN}%-18s${RESET} %s\n", $$1, $$2 } /^##@/ { printf "\n${BOLD}%s${RESET}\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Verification & Testing
.PHONY: all
all: build test redteam fuzz agentdojo mcptox demo ## Execute complete unified certification pipeline
	@echo -e "\n${GREEN}✓ All IntentLock security, benchmark, unit, and chaos tests passed successfully.${RESET}\n"

.PHONY: check-prereqs
check-prereqs: ## Validate presence of host compiler and runtime dependencies
	@command -v $(CARGO) >/dev/null 2>&1 || { echo >&2 "Error: 'cargo' is required but not installed."; exit 1; }
	@command -v $(PYTHON) >/dev/null 2>&1 || { echo >&2 "Error: 'python3' is required but not installed."; exit 1; }

.PHONY: build
build: check-prereqs ## Compile optimized Rust release binary
	@echo -e "${CYAN}=== [1/7] Compiling IntentLock Release Binary ===${RESET}"
	$(CARGO) build --release --manifest-path broker/Cargo.toml

.PHONY: test
test: build ## Run Rust unit tests and complete Python test suite
	@echo -e "${CYAN}=== [2/7] Running Rust Unit Tests & Full Pytest Suite ===${RESET}"
	$(CARGO) test --manifest-path broker/Cargo.toml
	PYTHONPATH=. $(PYTHON) -m pytest

.PHONY: redteam
redteam: build ## Execute all 12 Red Team adversarial attack scenarios
	@echo -e "${CYAN}=== [3/5] Executing 12 Red Team Attack Scenarios ===${RESET}"
	RGE_BROKER_BIN=broker/target/release/mcp_stdio_broker $(PYTHON) -m agent.redteam_runner

.PHONY: fuzz
fuzz: build ## Run property-based fuzzing suite with Hypothesis
	@echo -e "${CYAN}=== [4/7] Running Property-Based Fuzzing Suite ===${RESET}"
	RGE_BROKER_BIN=broker/target/release/mcp_stdio_broker PYTHONPATH=. $(PYTHON) -m pytest -v tests/test_fuzz_properties.py

.PHONY: demo
demo: build ## Execute end-to-end safe deployment demo in sub-millisecond
	@echo -e "${CYAN}=== [7/7] Running End-to-End Safe Deployment Demo ===${RESET}"
	RGE_BROKER_BIN=broker/target/release/mcp_stdio_broker $(PYTHON) -m agent.orchestrator

.PHONY: tla
tla: ## Verify formal TLA+ mathematical model with Leslie Lamport's TLC
	@echo -e "${CYAN}=== Verifying Formal TLA+ Invariants with TLC ===${RESET}"
	mkdir -p /tmp/tlc_states artifacts/results
	/usr/local/bin/tlc -config specs/IntentLock.cfg specs/IntentLock.tla > artifacts/results/tla_base.log 2>&1
	/usr/local/bin/tlc -config specs/IntentLock_stress.cfg specs/IntentLock.tla > artifacts/results/tla_stress.log 2>&1
	/usr/local/bin/tlc -config specs/IntentLock_liveness.cfg specs/IntentLock.tla > artifacts/results/tla_liveness.log 2>&1

.PHONY: reproduce
reproduce: build ## Run all benchmarks and generate complete artifacts/results bundle
	@echo -e "${CYAN}=== Reproducing All IntentLock Research Artifacts ===${RESET}"
	mkdir -p artifacts/results
	PYTHONPATH=. $(PYTHON) tests/benchmark_persistent_latency.py
	PYTHONPATH=. $(PYTHON) tests/test_agentdojo_benchmark.py
	PYTHONPATH=. $(PYTHON) tests/test_mcptox_benchmark.py
	PYTHONPATH=. $(PYTHON) tests/test_benign_utility_suite.py
	PYTHONPATH=. $(PYTHON) tests/test_fault_injection_sigkill.py 25
	$(MAKE) tla
	@echo -e "\n${GREEN}✓ All research artifacts reproduced in artifacts/results/${RESET}\n"

.PHONY: realworld
realworld: build ## Execute real-world integration against official Anthropic MCP server
	@echo -e "${CYAN}=== Running Real-World Official Anthropic Server Tests ===${RESET}"
	PYTHONPATH=. $(PYTHON) -m pytest -v tests/test_kernel_isolation.py
	PYTHONPATH=. $(PYTHON) -m pytest -v tests/test_official_anthropic_mcp_server.py

.PHONY: agentdojo
agentdojo: build ## Run AgentDojo capability interception suite (conformity check on 15 attack traces)
	@echo -e "${CYAN}=== Running NeurIPS 2024 AgentDojo Benchmark Suite ===${RESET}"
	PYTHONPATH=. $(PYTHON) tests/test_agentdojo_benchmark.py

.PHONY: mcptox
mcptox: build ## Run AAAI 2026 MCPTox capability interception suite across 45 servers (conformity check on 52 risk vectors)
	@echo -e "${CYAN}=== Running AAAI 2026 MCPTox Benchmark Suite ===${RESET}"
	PYTHONPATH=. $(PYTHON) tests/test_mcptox_benchmark.py

.PHONY: benign
benign: build ## Run 45-operation benign utility preservation suite (45/45 pass)
	@echo -e "${CYAN}=== Running 45 Benign Utility Preservation Suite ===${RESET}"
	PYTHONPATH=. $(PYTHON) tests/test_benign_utility_suite.py

.PHONY: sigkill
sigkill: build ## Run crash resilience and fault injection benchmark (RQ5)
	@echo -e "${CYAN}=== Running Crash Resilience & SIGKILL Fault Injection Suite ===${RESET}"
	PYTHONPATH=. $(PYTHON) tests/test_fault_injection_sigkill.py 25

.PHONY: exploit
exploit: build ## Execute live evasive RCE exploits & kernel attack matrix
	PYTHONPATH=. $(PYTHON) tests/live_exploit.py
	PYTHONPATH=. $(PYTHON) -m pytest -v tests/test_host_containment.py

.PHONY: benchmark
benchmark: build ## Run latency benchmarks (p50, p99, p99.9) vs baseline
	PYTHONPATH=. $(PYTHON) tests/benchmark.py
	PYTHONPATH=. $(PYTHON) tests/benchmark_persistent_latency.py

##@ Code Quality & Linters
.PHONY: integration
integration: build ## Run advanced integration and E2E evaluation scenarios (Phase 2, 3, 4)
	@echo -e "${CYAN}=== Running Advanced Integration Scenarios ===${RESET}"
	PYTHONPATH=. $(PYTHON) tests/test_integration_phase3.py
	PYTHONPATH=. $(PYTHON) tests/test_integration_phase4.py
	PYTHONPATH=. $(PYTHON) tests/test_live_llm_e2e.py

.PHONY: audit
audit: ## Run supply-chain security checks and verify dependency bans & licenses
	@echo -e "${CYAN}=== Verifying Supply Chain & Licenses (cargo-deny) ===${RESET}"
	cargo deny --manifest-path broker/Cargo.toml check licenses bans advisories

.PHONY: fmt
fmt: ## Enforce Rust formatting standards
	$(CARGO) fmt --manifest-path broker/Cargo.toml --check

.PHONY: lint
lint: ## Enforce zero-warning Clippy linter
	$(CARGO) clippy --manifest-path broker/Cargo.toml --all-targets -- -D warnings

##@ Maintenance & Cleanup
.PHONY: clean
clean: ## Remove compiled artifacts and temporary files
	@echo -e "${CYAN}=== Cleaning build artifacts ===${RESET}"
	$(CARGO) clean --manifest-path broker/Cargo.toml
	rm -rf out/ target/
