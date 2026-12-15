#!/bin/sh
set -eu

case "$TARGETARCH" in
    amd64) target=x86_64-unknown-linux-gnu ;;
    arm64) target=aarch64-unknown-linux-gnu ;;
    *) echo "Unsupported Linux architecture: $TARGETARCH" >&2; exit 1 ;;
esac

if [ "$1" = setup ]; then
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then
        mise exec -- rustup target add "$target"
        mise exec -- mise install zig cargo:cargo-zigbuild
        mise exec -- zig version
        mise exec -- cargo-zigbuild --version
    fi
    exit 0
fi

if [ "$BUILDARCH" = "$TARGETARCH" ]; then
    mise exec -- cargo build --target "$target" --locked --release --bin ip-intelligence
else
    # Debian trixie uses glibc 2.41 on both supported architectures.
    mise exec -- cargo zigbuild --target "$target.2.41" --locked --release --bin ip-intelligence
fi

case "$1" in
    dependencies) mise exec -- cargo clean --target "$target" --release --package ip-intelligence ;;
    release) cp "target/$target/release/ip-intelligence" /ip-intelligence ;;
    *) exit 1 ;;
esac
