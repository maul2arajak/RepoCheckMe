# Stage 1: Build binary Rust (versi image dikunci untuk keamanan supply-chain)
FROM rust:1.88-slim-bookworm AS builder

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev gcc make perl \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked

# Stage 2: Runtime minimal non-root (siap dijalankan dengan Docker + gVisor)
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clamav clamav-freshclam \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system repocheckme \
    && useradd --system --gid repocheckme --home /app --shell /usr/sbin/nologin repocheckme \
    && install -d -o repocheckme -g repocheckme /var/lib/clamav

WORKDIR /app
COPY --from=builder /app/target/release/repocheckme /app/repocheckme
COPY rules /app/rules
COPY docker/freshclam.conf /etc/clamav/freshclam.conf
COPY docker/entrypoint.sh /usr/local/bin/repocheckme-entrypoint
RUN chmod 755 /usr/local/bin/repocheckme-entrypoint

# Opsional: install tool eksternal (yr / clamscan / gitleaks / semgrep)
# dengan versi terkunci + verifikasi checksum SHA-256 sebelum digunakan.
# Lihat panduan lengkap di SECURITY.md.

ENV BIND_ADDR=0.0.0.0:8000
USER repocheckme
EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/repocheckme-entrypoint"]
