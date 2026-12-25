# ==============================================================================
# Rusk Proxy - Multi-stage Production Dockerfile
# ==============================================================================

FROM rust:1-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Cache dependencies first
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release \
    && rm -rf src

# Build actual source
COPY src ./src
RUN touch src/main.rs && cargo build --release

# ------------------------------------------------------------------------------
# Minimal runtime stage
# ------------------------------------------------------------------------------
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin rusk-proxy

WORKDIR /app
COPY --from=builder /app/target/release/rusk-proxy /usr/local/bin/rusk-proxy
COPY config.toml /app/config.toml

RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/rusk-proxy || true \
    && mkdir -p /app/data/acme \
    && chown -R rusk-proxy:rusk-proxy /app

USER rusk-proxy

# HTTP, HTTPS/HTTP2 (TCP), HTTP/3 QUIC (UDP), Dashboard
EXPOSE 8080/tcp 8443/tcp 8443/udp 9090/tcp

ENTRYPOINT ["/usr/local/bin/rusk-proxy"]
CMD ["--config", "/app/config.toml"]
