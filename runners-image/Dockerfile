FROM rust:1-slim-bookworm AS builder

WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    K6_VERSION=0.54.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    python3 \
    tar \
    && rm -rf /var/lib/apt/lists/*

# Install Grafana k6 binary
RUN ARCH=$(dpkg --print-architecture) && \
    if [ "$ARCH" = "amd64" ]; then K6_ARCH="amd64"; \
    elif [ "$ARCH" = "arm64" ]; then K6_ARCH="arm64"; \
    else echo "Unsupported arch: $ARCH" && exit 1; fi && \
    curl -fsSL "https://github.com/grafana/k6/releases/download/v${K6_VERSION}/k6-v${K6_VERSION}-linux-${K6_ARCH}.tar.gz" \
      -o /tmp/k6.tar.gz && \
    tar -xzf /tmp/k6.tar.gz -C /tmp && \
    mv "/tmp/k6-v${K6_VERSION}-linux-${K6_ARCH}/k6" /usr/local/bin/k6 && \
    chmod +x /usr/local/bin/k6 && \
    rm -rf /tmp/k6*

# Install sqlmap and ensure `python` resolves to `python3` for sqlmap's env shebang
RUN ln -sf /usr/bin/python3 /usr/bin/python && \
    git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap && \
    chmod +x /opt/sqlmap/sqlmap.py

COPY --from=builder /build/target/release/aisec-runners /usr/local/bin/aisec-runners

RUN useradd --create-home --shell /bin/bash runner
USER runner
EXPOSE 17490

CMD ["/usr/local/bin/aisec-runners"]
