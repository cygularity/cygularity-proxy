# syntax=docker/dockerfile:1
# Build from source: docker build -t cygularity/proxy .
# Releases use Dockerfile.release with the same binaries as GitHub Releases/npm/Homebrew.
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="cygularity-proxy" \
      org.opencontainers.image.description="Cygularity AI Action Firewall: local proxy for MCP tool calls and CLI agent actions" \
      org.opencontainers.image.source="https://github.com/cygularity/cygularity-proxy" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /src/target/release/cygularity /usr/local/bin/cygularity
USER nonroot
ENTRYPOINT ["/usr/local/bin/cygularity"]
CMD ["--help"]
