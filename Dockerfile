# syntax=docker/dockerfile:1
# Relay image: one static-enough binary, no shell, no package manager, no state on disk, non-root, read-only root filesystem.
#
#   docker build -t sprintable-relay .
#   docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -p 8080:8080 \
#     -e RELAY_AUTHORITY=wss://relay.example.org sprintable-relay
#
# TLS is either terminated in front (plain listener, the default here) or by the relay itself: mount a certificate and a key
# and set RELAY_TLS_CERT / RELAY_TLS_KEY. Probe `GET /ready` from outside (the image has no shell and no curl).

FROM rust:1.98-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p relay-server --bin relay \
 && strip target/release/relay

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/relay /relay
# inside a container the listener must not be bound to loopback only
ENV RELAY_LISTEN=0.0.0.0:8080
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/relay"]
