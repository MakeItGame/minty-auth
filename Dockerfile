# syntax=docker/dockerfile:1

# Minty Auth container image.
#
# The Rust build always runs on the machine doing the build and
# cross-compiles for the target, so building the arm64 image on an amd64 CI
# runner is fast (no CPU emulation). The result is a small distroless image
# with no shell, running as a non-root user.
#
#   docker buildx build --platform linux/arm64,linux/amd64 -t minty-auth .

ARG RUST_VERSION=1

FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION}-bookworm AS build
ARG TARGETARCH
WORKDIR /src

# Install a C linker and C library for the target architecture and tell
# Cargo to use them.
RUN set -eux; \
    case "$TARGETARCH" in \
      arm64) triple=aarch64-unknown-linux-gnu; gcc=gcc-aarch64-linux-gnu; linker=aarch64-linux-gnu-gcc ;; \
      amd64) triple=x86_64-unknown-linux-gnu;  gcc=gcc-x86-64-linux-gnu;  linker=x86_64-linux-gnu-gcc ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    apt-get update; \
    apt-get install -y --no-install-recommends "$gcc" "libc6-dev-$TARGETARCH-cross"; \
    rm -rf /var/lib/apt/lists/*; \
    rustup target add "$triple"; \
    echo "$triple" > /target-triple; \
    printf '[target.%s]\nlinker = "%s"\n' "$triple" "$linker" >> "$CARGO_HOME/config.toml"

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY assets ./assets
COPY migrations ./migrations

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=minty-target-$TARGETARCH \
    set -eux; \
    triple=$(cat /target-triple); \
    cargo build --release --locked --target "$triple"; \
    install -D -m 0755 "target/$triple/release/minty-auth" /out/minty-auth; \
    mkdir -p /out/keys

# distroless/cc has glibc and libgcc but no shell or package manager.
FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="Minty Auth" \
      org.opencontainers.image.description="Passkey-only single sign-on that collects no metadata" \
      org.opencontainers.image.source="https://github.com/MakeItGame/minty-auth" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=build /out/minty-auth /usr/local/bin/minty-auth
COPY --from=build --chown=65532:65532 /out/keys /var/lib/minty-auth/keys

ENV MINTY_LISTEN=0.0.0.0:8080 \
    MINTY_KEYS_DIR=/var/lib/minty-auth/keys

USER 65532:65532
# The server shuts down cleanly on Ctrl-C (SIGINT).
STOPSIGNAL SIGINT
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/minty-auth"]
