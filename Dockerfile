# syntax=docker/dockerfile:1.4
# ==============================================================================
# IntentLock: Multi-Stage Hardened Container Image (SLSA L3 Compliant)
# ==============================================================================

# Stage 1: Build Rust Release Binary
FROM rust:1.85-slim@sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36 AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config make && rm -rf /var/lib/apt/lists/*

# Dependency Caching Layer
COPY broker/Cargo.toml broker/Cargo.lock ./broker/
RUN mkdir -p broker/src && echo "fn main() {}" > broker/src/main.rs && \
    mkdir -p broker/fuzz/fuzz_targets && \
    touch broker/src/lib.rs
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/broker/target \
    cd broker && cargo build --release

# Source Code Build Layer
COPY broker /build/broker
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/broker/target \
    cd broker && touch src/lib.rs src/main.rs && cargo build --release && \
    cp target/release/mcp_stdio_broker /build/mcp_stdio_broker

# Stage 2: Hardened Unprivileged Runtime
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

LABEL org.opencontainers.image.title="IntentLock" \
      org.opencontainers.image.description="Deterministic Execution Boundary for Agent Tool Protocols" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="José Javier Sánchez Hidalgo <josejavish@gmail.com>" \
      org.opencontainers.image.vendor="José Javier Sánchez Hidalgo"

WORKDIR /app

# Install runtime dependencies & tini for PID 1 signal management
RUN apt-get update && apt-get install -y --no-install-recommends make tini && rm -rf /var/lib/apt/lists/*

# Deterministic Python Dependencies
# Strict version pinning in absence of a Pipfile.lock/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --no-cache-dir cryptography==44.0.0 jcs==0.2.1

# Create unprivileged application user
RUN groupadd -g 10001 intentlock && \
    useradd -u 10001 -g intentlock -s /bin/bash -m intentlock && \
    mkdir -p /tmp/intentlock_nonces_10001 && \
    chown -R intentlock:intentlock /app /tmp/intentlock_nonces_10001

# Copy pre-compiled Rust binary
COPY --from=builder --chown=intentlock:intentlock /build/mcp_stdio_broker /app/broker/target/release/mcp_stdio_broker

# Copy application assets
COPY --chown=intentlock:intentlock agent /app/agent
COPY --chown=intentlock:intentlock attacks /app/attacks
COPY --chown=intentlock:intentlock tests /app/tests
COPY --chown=intentlock:intentlock Makefile ARTIFACT.md README.md LICENSE NOTICE /app/

USER 10001:10001

ENV INTENTLOCK_BROKER_BIN=/app/broker/target/release/mcp_stdio_broker
ENV PYTHONPATH=/app

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "-m", "agent.orchestrator"]
