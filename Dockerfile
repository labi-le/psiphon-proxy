# syntax=docker/dockerfile:1

ARG PSIPHON_VERSION=v2.0.44

FROM golang:1.26-bookworm AS psiphon-build
ARG PSIPHON_VERSION
ARG TARGETARCH
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL "https://github.com/Psiphon-Labs/psiphon-tunnel-core/archive/refs/tags/${PSIPHON_VERSION}.tar.gz" \
    | tar xz --strip-components=1 -C /src
WORKDIR /src/ConsoleClient
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -tags netgo -ldflags "-s -w -extldflags '-static'" \
    -o /out/psiphon-tunnel-core

FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=psiphon-build /out/psiphon-tunnel-core /usr/local/bin/psiphon-tunnel-core
COPY scripts /app/scripts
COPY config /app/config
WORKDIR /app
