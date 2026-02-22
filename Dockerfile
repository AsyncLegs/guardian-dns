# ── Stage 0: Build Frontend (Leptos CSR → WASM) ──────────────
FROM rust:1.88-bookworm AS frontend-builder

RUN apt-get update && apt-get install -y protobuf-compiler && rm -rf /var/lib/apt/lists/*
RUN cargo install trunk --locked && rustup target add wasm32-unknown-unknown

WORKDIR /app

# Copy proto files (needed by tonic-build in frontend/build.rs)
COPY proto/ proto/

# Copy frontend project
COPY frontend/ frontend/

WORKDIR /app/frontend
RUN trunk build --release
# Output: /app/frontend/dist/

# ── Stage 1: Build Backend ───────────────────────────────────
FROM rust:1.88-bookworm AS builder

# Install protoc (needed by tonic-build)
RUN apt-get update && apt-get install -y protobuf-compiler && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy manifests first for better layer caching
COPY Cargo.toml Cargo.lock ./
COPY crates/guardian-core/Cargo.toml crates/guardian-core/Cargo.toml
COPY crates/guardian-dns/Cargo.toml crates/guardian-dns/Cargo.toml
COPY crates/guardian-filter/Cargo.toml crates/guardian-filter/Cargo.toml
COPY crates/guardian-gravity/Cargo.toml crates/guardian-gravity/Cargo.toml
COPY crates/guardian-metrics/Cargo.toml crates/guardian-metrics/Cargo.toml
COPY crates/guardian-store/Cargo.toml crates/guardian-store/Cargo.toml
COPY crates/guardian-api/Cargo.toml crates/guardian-api/Cargo.toml
COPY crates/guardian-web/Cargo.toml crates/guardian-web/Cargo.toml
COPY crates/guardian-ctl/Cargo.toml crates/guardian-ctl/Cargo.toml

# Create dummy source files to cache dependencies
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs \
    && for crate in guardian-core guardian-dns guardian-filter guardian-gravity guardian-metrics guardian-store guardian-api guardian-web; do \
         mkdir -p crates/$crate/src && echo '' > crates/$crate/src/lib.rs; \
       done \
    && mkdir -p crates/guardian-api/src/services && echo '' > crates/guardian-api/src/services/mod.rs \
    && mkdir -p crates/guardian-ctl/src && echo 'fn main() {}' > crates/guardian-ctl/src/main.rs

# Proto files needed at build time
COPY proto/ proto/
COPY crates/guardian-api/build.rs crates/guardian-api/build.rs

# Copy built frontend dist for rust-embed (guardian-web embeds these)
COPY --from=frontend-builder /app/frontend/dist/ frontend/dist/

# Build dependencies only (will be cached)
RUN cargo build --release 2>/dev/null || true

# Copy actual source code
COPY src/ src/
COPY crates/ crates/

# Touch source files to invalidate cache for actual build
RUN find src crates -name '*.rs' -exec touch {} +

# Build the actual binaries
RUN cargo build --release -p guardian-dns-bin -p guardian-ctl

# ── Stage 2: Runtime ────────────────────────────────────────
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/guardian-dns /usr/local/bin/guardian-dns
COPY --from=builder /app/target/release/guardian-ctl /usr/local/bin/guardian-ctl
COPY config/ /etc/guardian-dns/config/

WORKDIR /etc/guardian-dns

# DNS (UDP+TCP)
EXPOSE 5353/udp
EXPOSE 5353/tcp
# gRPC API
EXPOSE 50051
# Web dashboard
EXPOSE 8080
# Prometheus metrics
EXPOSE 9153
# DNS over TLS (DoT)
EXPOSE 853
# DNS over HTTPS (DoH)
EXPOSE 443

ENTRYPOINT ["guardian-dns"]
