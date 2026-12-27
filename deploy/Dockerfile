FROM rust:1-alpine@sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b AS builder

RUN apk add --no-cache musl-dev cmake make

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web

RUN cargo build --release --locked

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL org.opencontainers.image.title="firmware-depot" \
      org.opencontainers.image.description="Self-hosted, offline-first Local Firmware & Legacy ISO Library with Dell DUP catalog sync, Authenticode inspection, zero-CDN HTML UI, and iDRAC7/8 HTTP/1.1 server" \
      org.opencontainers.image.url="https://github.com/BlueBlock/firmware-depot" \
      org.opencontainers.image.source="https://github.com/BlueBlock/firmware-depot" \
      org.opencontainers.image.licenses="MIT"

RUN apk upgrade --no-cache \
  && apk add --no-cache tzdata ca-certificates \
  && addgroup -g 568 -S apps \
  && adduser -D -u 568 -G apps -s /sbin/nologin apps \
  && mkdir -p /archive \
  && chown 568:568 /archive \
  && chmod 0755 /archive

COPY --from=builder --chmod=0755 /build/target/release/firmware-depot /usr/local/bin/firmware-depot

ENV FIRMWARE_DEPOT_ARCHIVE=/archive \
    FIRMWARE_DEPOT_BIND=0.0.0.0:8080

EXPOSE 8080

USER 568:568

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
  CMD /usr/local/bin/firmware-depot healthcheck

ENTRYPOINT ["/usr/local/bin/firmware-depot"]
CMD ["serve"]
