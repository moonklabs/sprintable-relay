# syntax=docker/dockerfile:1
# Relay image: one static-enough binary, no shell, no package manager, no state on disk, non-root, read-only root filesystem.
#
#   docker build -t sprintable-relay .
#   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -p 8080:8080 \
#     -e RELAY_PUBLIC_AUTHORITY=wss://relay.example.org sprintable-relay
#
# TLS is either terminated in front (plain listener, the default here) or by the relay itself: mount a certificate and a key
# and set RELAY_TLS_CERT / RELAY_TLS_KEY. The public port answers /health only. /ready and /metrics are on the admin address
# (RELAY_ADMIN_ADDR, default 127.0.0.1:9090 = inside the container only); to reach them from outside publish that port on a private
# address and set RELAY_ADMIN_ADDR=0.0.0.0:9090 with RELAY_ADMIN_TOKEN (a non-loopback admin address does not start without a token).
# The image has no shell and no curl: probe from outside.

# Both bases are pinned by digest so that one locked checkout gives one image. To move them: `docker buildx imagetools inspect <tag>`.
FROM rust:1.98-slim-bookworm@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p relay-server --bin relay \
 && strip target/release/relay

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.source="https://github.com/moonklabs/sprintable-relay" \
      org.opencontainers.image.description="Sprintable relay: an independent relay server for the phone-to-computer connection" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /src/target/release/relay /relay
# inside a container the listener must not be bound to loopback only
ENV RELAY_LISTEN_ADDR=0.0.0.0:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/relay"]
