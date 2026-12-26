# syntax=docker/dockerfile:1
# Hardened multi-stage image for CrypShift PQC Control Plane & DevSecOps CLI

FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    libclang-dev \
    pkg-config \
    softhsm2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cargo build --release -p crypshift-control-plane -p crypshift-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    softhsm2 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 crypshift \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin crypshift \
    && mkdir -p /var/lib/crypshift /etc/crypshift/policies \
    && chown -R 10001:10001 /var/lib/crypshift /etc/crypshift \
    && chmod 0700 /var/lib/crypshift

COPY --from=builder /src/target/release/crypshift-control-plane /usr/local/bin/crypshift-control-plane
COPY --from=builder /src/target/release/crypshift /usr/local/bin/crypshift
COPY --from=builder /src/policies/ /etc/crypshift/policies/

USER 10001:10001
WORKDIR /var/lib/crypshift

ENV CRYPSHIFT_CP_BIND=0.0.0.0:8080
ENV CRYPSHIFT_CP_STATE_PATH=/var/lib/crypshift/state.json
ENV CRYPSHIFT_CP_ROOT_CSSK_PATH=/var/lib/crypshift/root.cssk

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/crypshift-control-plane"]

