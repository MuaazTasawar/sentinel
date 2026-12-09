# Sentinel node and CLI in one image.
#
#   docker build -f deploy/docker/Dockerfile -t sentinel:local .
#
# Used by deploy/docker/compose.yml and scripts/docker-cluster-test.sh (a
# three-container cluster with injected network faults). The runtime image
# carries iproute2 (tc netem) and iptables so the harness can add latency,
# loss and partitions inside each container; a production image would leave
# them out.

FROM rust:1.88-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libpcsclite-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# rust-toolchain.toml asks for `stable`, which rustup would download; this
# image already has 1.88, the workspace's minimum.
RUN rm -f rust-toolchain.toml
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sentinel-node -p sentinel-cli \
 && mkdir -p /out \
 && cp target/release/sentinel-node target/release/sentinel-cli /out/

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcsclite1 ca-certificates curl iproute2 iptables \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data sentinel \
 && mkdir -p /data && chown sentinel /data
COPY --from=build /out/sentinel-node /out/sentinel-cli /usr/local/bin/
USER sentinel
WORKDIR /data
EXPOSE 8443
ENTRYPOINT ["sentinel-node"]
