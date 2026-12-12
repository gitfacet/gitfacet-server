# gitfacet-server image: Rust gateway (server/) + hardened josh-proxy in a single image.
# Built from the root of this repository:
#   docker build -t gitfacet-server .
# Published image: ghcr.io/gitfacet/gitfacet-server (signature and provenance: see README.md).
# Two modes, selected by entrypoint.sh:
#   - all-in-one (default): josh-proxy and the gateway in the same container;
#   - composed: GITACL_JOSH_URL points to an external josh-proxy, only the gateway runs.
# Pinned versions: versions.env (same values as the ARGs below).

ARG RUST_TAG=1.91.1-alpine3.22
ARG RUST_DIGEST=sha256:8efbfb788786eeb127adc581394349c5fb567712156e0f8c2e499acadbc23756
ARG CARGO_CHEF_VERSION=0.1.78
ARG JOSH_TAG=r26.08.28
ARG JOSH_DIGEST=sha256:3c4fa03fffcd1578d613660889bf1ea8f59388a38b8301b1fba82f786d6b5a4b

# --- Build: musl binary compatible with the josh image's Alpine base. ---
# Dependencies are compiled in their own layer (cargo-chef), keyed on the Cargo manifests and
# lock file only: a change to the gateway's own sources reuses it and recompiles only the
# workspace crates. Same flags in both steps (--release --locked -p), so the final binary is
# the one a single `cargo build` gives.
FROM rust:${RUST_TAG}@${RUST_DIGEST} AS chef
ARG CARGO_CHEF_VERSION
# Build stages only (never in the final image): musl headers for ring, pinned cargo-chef.
RUN apk add --no-cache musl-dev \
 && cargo install --locked "cargo-chef@${CARGO_CHEF_VERSION}"
WORKDIR /src

FROM chef AS plan
COPY server/ ./
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=plan /src/recipe.json recipe.json
RUN cargo chef cook --release --locked -p git-acl-gateway --recipe-path recipe.json
COPY server/ ./
RUN cargo build --release --locked -p git-acl-gateway

# --- Runtime: official josh-proxy image (Alpine 3.22, git 2.50 in /opt/git-install/bin,
# already in PATH; non-root user git, UID/GID 2001). We do not use its s6 supervisor
# (/init, started as root): entrypoint.sh starts josh-proxy directly as git. ---
FROM joshproject/josh-proxy:${JOSH_TAG}@${JOSH_DIGEST}

COPY --from=build --chmod=0755 /src/target/release/git-acl-gateway /usr/local/bin/git-acl-gateway
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint.sh
# Upgrade Alpine packages in the josh image (CVEs fixed since its release, security-image gate);
# strip all setuid/setgid bits (SEC-23); create private working directories.
RUN apk upgrade --no-cache \
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 && install -d -o 2001 -g 2001 -m 0700 /tmp/git-acl /tmp/josh-data

LABEL org.opencontainers.image.title="gitfacet-server" \
      org.opencontainers.image.description="GitFacet gateway + hardened josh-proxy"

# Non-root git user from the josh image, numeric (verifiable without /etc/passwd).
USER 2001:2001
WORKDIR /home/git
# RUST_LOG applies to both the gateway and josh-proxy (which defaults to TRACE otherwise).
ENV HOME=/home/git \
    GITACL_STATE_DIR=/tmp/git-acl \
    RUST_LOG=info \
    NO_COLOR=1
EXPOSE 8080
# Liveness only (/healthz): a failing josh must not trigger a restart loop.
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${PORT:-8080}/healthz" || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
