# Sentinel node and CLI in one image. Two images come out of this file:
#
#   docker build -f deploy/docker/Dockerfile -t sentinel:release .
#       The production image (the last stage, so the default), which the
#       release workflow publishes as ghcr.io/muaaztasawar/sentinel. Only the
#       two binaries and glibc: no shell, no package manager, not root.
#       scripts/image-check.sh runs it the way an operator would.
#
#   docker build -f deploy/docker/Dockerfile --target harness -t sentinel:local .
#       For deploy/docker/compose.yml and scripts/docker-cluster-test.sh (a
#       three-container cluster with injected network faults). It adds a
#       shell, curl, iproute2 (tc netem) and iptables, so that the harness can
#       add latency, loss and partitions inside each container.

FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY . .
# rust-toolchain.toml asks for `stable`, which rustup would download; this
# image already has 1.88, the workspace's minimum.
RUN rm -f rust-toolchain.toml
# One binary after the other: each is linked with full LTO, and two at once need
# more memory than a small Docker machine has.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sentinel-cli \
 && cargo build --release --locked -p sentinel-node \
 && mkdir -p /out /empty \
 && cp target/release/sentinel-node target/release/sentinel-cli /out/

FROM debian:bookworm-slim AS harness
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl iproute2 iptables \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data sentinel \
 && mkdir -p /data && chown sentinel /data
COPY --from=build /out/sentinel-node /out/sentinel-cli /usr/local/bin/
USER sentinel
WORKDIR /data
EXPOSE 8443
ENTRYPOINT ["sentinel-node"]

# Debian 12 as well, so the glibc is the one the binaries were built against.
FROM gcr.io/distroless/cc-debian12 AS release
COPY --from=build /out/sentinel-node /out/sentinel-cli /usr/local/bin/
# A new named volume mounted here takes this ownership, so the node can write.
COPY --from=build --chown=10001:10001 /empty /data
# A number, not a name, so Kubernetes can check runAsNonRoot.
USER 10001:10001
WORKDIR /data
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/sentinel-node"]
