# syntax=docker/dockerfile:1.7
# Lullaby: the server binary plus the hosted pages and console (web/, built into static/).
#   docker build -t lullaby .
#   docker build --build-arg CARGO_FEATURES=openfga -t lullaby .   # with the OpenFGA mirror
#   docker build --build-arg RUN_CHECKS=0 -t lullaby .             # skip fmt/clippy/tests (local try-out)
# Base images are pinned by the digest of their multi-arch index (the tag stays for reading); Dependabot's docker
# ecosystem moves tag and digest together.
# Example stack: deploy/docker-compose.yml. Configuration: site/content/docs/getting-started/configuration.mdx.

# ── Stage 1: Build the web app (hosted sign-in, account pages, console) ─────
FROM node:22-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS web-builder

WORKDIR /build
COPY web/ ./web/
# The web checks read contracts/ (check:contracts: tokens.txt, deprecations.toml; i18n.test.ts: errors.json) and the
# generated flow reference.
COPY contracts/ ./contracts/
# check:contracts also compares the flow reference with the flow definitions (web/scripts/gen-flow-docs.mjs).
COPY site/content/docs/reference/flows.mdx ./site/content/docs/reference/flows.mdx
RUN mkdir -p static
WORKDIR /build/web
RUN npm ci --ignore-scripts
# The web checks gate the image (RUN_CHECKS=0 skips them, e.g. for a quick local try-out).
ARG RUN_CHECKS=1
RUN if [ "$RUN_CHECKS" = "1" ]; then npm run typecheck && npm test && npm run check:design && npm run check:contracts; fi
# vite writes to ../static, i.e. /build/static.
RUN npm run build

# ── Stage 2: Build Rust binary ──────────────────────────────────────────────
FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS rust-builder

WORKDIR /app

# samael (SAML) builds against libxmlsec1 through bindgen, so the build needs the C headers,
# pkg-config and libclang.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    libxml2-dev \
    libxmlsec1-dev \
    libclang-dev \
    clang \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy

# Copy everything needed for the build. docs/ (the design docs), site/content/docs/ (the documentation), contracts/, config.toml, static/, the OpenAPI snapshots in
# packages/, CHANGELOG.md, web/package*.json and web/scripts/gen-tokens.mjs are read by tests (docs
# checks, the contract lists, the shipped config, the served pages, the snapshot, the one release
# version, the default colour scales matching the web token table).
COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY crates/ crates/
COPY migrations/ migrations/
COPY docs/ docs/
COPY site/content/docs/ site/content/docs/
COPY deploy/openfga/model.fga deploy/openfga/model.fga
# contracts_tests.rs and docs_tests.rs read the committed lists.
COPY contracts/ contracts/
COPY config.toml CHANGELOG.md ./
COPY web/package.json web/package-lock.json web/
COPY web/scripts/gen-tokens.mjs web/scripts/
# branding.rs checks the brand mocks' generated scales against the committed file.
COPY web/scripts/mocks/scales.json web/scripts/mocks/
# brand_page.rs checks its preloaded font names against the committed files.
COPY web/public/fonts/ web/public/fonts/
COPY static/ static/
COPY packages/auth-client/openapi.json packages/auth-client/openapi.internal.json packages/auth-client/openapi.management.json packages/auth-client/

# Optional cargo features for the binary (the checks run the default features), e.g. `--build-arg CARGO_FEATURES=openfga` for the OpenFGA mirror
# (site/content/docs/operations/openfga.mdx).
ARG CARGO_FEATURES=""
ARG RUN_CHECKS=1
# The git commit, compiled into the binary (GET /version, /health/detailed) when given.
ARG REVISION=""
ENV LULLABY_GIT_SHA=${REVISION}

# The checks gate the image: formatting, clippy with warnings as errors, and the test suite. With
# no LULLABY_TEST_DATABASE_URL the database-backed tests skip, so this runs the unit tests; the
# full suite needs PostgreSQL (see README). A failing check fails the build, so a deployment keeps
# the container it already runs. Tests build in the release profile so the binary below reuses
# their compiled dependencies. The cache mounts keep the registry and target directory between
# builds on the same builder; the binary is copied out of the cache into the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    if [ "$RUN_CHECKS" = "1" ]; then \
      cargo fmt --all --check \
      && cargo clippy --workspace --all-targets -- -D warnings \
      && cargo test --workspace --release; \
    fi \
    && cargo build --release --bin lullaby ${CARGO_FEATURES:+--features "$CARGO_FEATURES"} \
    && cp /app/target/release/lullaby /usr/local/bin/lullaby

# ── Stage 3: Runtime ────────────────────────────────────────────────────────
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime

# OCI image labels (https://github.com/opencontainers/image-spec/blob/main/annotations.md). The
# release workflow passes VERSION, REVISION and CREATED; a local build leaves them empty.
ARG VERSION=""
ARG REVISION=""
ARG CREATED=""
LABEL org.opencontainers.image.title="Lullaby" \
      org.opencontainers.image.description="Self-hostable identity and sign-in: OAuth 2.0 / OpenID Connect provider, hosted sign-in pages and admin console" \
      org.opencontainers.image.source="https://github.com/VanitasCaesar1/lullaby" \
      org.opencontainers.image.documentation="https://vanitascaesar1.github.io/lullaby/docs/" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

# libxmlsec1-openssl, libxml2 and libssl3 are the shared libraries the binary links for SAML. The base image is
# pinned by digest, so `apt-get upgrade` applies Debian's security updates released since then (CI's image scan
# fails on a fixed CRITICAL or HIGH finding).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
    ca-certificates \
    libxmlsec1-openssl \
    libxml2 \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Run as an unprivileged user.
RUN groupadd -r lullaby && useradd -r -g lullaby -s /usr/sbin/nologin lullaby

COPY --from=rust-builder /usr/local/bin/lullaby /app/lullaby
# config.toml is the commented example; every deployment setting can be overridden by environment
# variables (or mount your own file over /app/config.toml, or point LULLABY_CONFIG at another).
# The server and `lullaby grant-owner` read the file LULLABY_CONFIG names from any directory.
COPY config.toml /app/config.toml
# The tracked static files (index.html, docs, favicon), then the freshly built bundle over them.
COPY static/ /app/static/
COPY --from=web-builder /build/static/ /app/static/
# Generated keys land here when no key is configured; mount a volume to keep them.
RUN mkdir -p /app/keys && chown -R lullaby:lullaby /app/keys

USER lullaby

# Listen on every interface inside the container. On a public bind the server refuses to start
# with an unsafe configuration (open CORS, localhost issuer, no master key, ...) unless
# LULLABY_ALLOW_INSECURE=1, which is for local try-outs only.
ENV HOST=0.0.0.0 \
    PORT=3005 \
    LOG_FORMAT=json \
    KEYS_PATH=/app/keys \
    LULLABY_CONFIG=/app/config.toml

EXPOSE 3005
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/lullaby", "--healthcheck"]
CMD ["/app/lullaby"]
