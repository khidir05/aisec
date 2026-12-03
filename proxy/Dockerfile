FROM rust:1.83-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/aisec-proxy /usr/local/bin/aisec-proxy

RUN useradd --create-home --shell /bin/bash proxyuser
USER proxyuser
EXPOSE 17488 17489

CMD ["/usr/local/bin/aisec-proxy"]
