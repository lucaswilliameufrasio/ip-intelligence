FROM --platform=$BUILDPLATFORM jdxcode/mise@sha256:bf80a64c1609b73ef4818612a81dc2d5190f60eaf659ea5358d8f836e36ad5ef AS mise
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build

RUN apt-get update \
    && apt-get install --yes --no-install-recommends build-essential cmake ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY --from=mise /usr/local/bin/mise /usr/local/bin/mise
ENV MISE_TRUSTED_CONFIG_PATHS=/src MISE_DISABLE_TOOLS=go RUSTUP_PROFILE=minimal
COPY mise.toml ./
ENV CARGO_BUILD_JOBS=4 CARGO_PROFILE_RELEASE_STRIP=symbols MISE_AUTO_INSTALL=false
RUN mise install rust && mise exec -- rustc --version
ARG BUILDARCH
ARG TARGETARCH
COPY docker/build.sh /usr/local/bin/build-api
RUN sh /usr/local/bin/build-api setup

# Keep dependency compilation in a portable layer, without Railway-specific cache IDs.
COPY rust/Cargo.toml rust/Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && sh /usr/local/bin/build-api dependencies \
    && rm -r src
COPY rust/src ./src
RUN sh /usr/local/bin/build-api release

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /ip-intelligence /usr/local/bin/ip-intelligence
# OpenASN core-v1 data (CC0). Weekly releases are immutable: update both URLs and digests together.
# --chmod also applies to the created directory, which needs the execute bit.
ADD --chmod=555 --checksum=sha256:2b44c3f1285fa52e0eea780ac04a16f82bd175180c5e152294338cfb71827259 https://github.com/openasn/openasn/releases/download/v2026.12.20/openasn-ipv4.bin /usr/share/openasn/
ADD --chmod=555 --checksum=sha256:a3d3b87d8e175333983e95c049b26b8d57f4b6f22883812f37c2242abcdf23cd https://github.com/openasn/openasn/releases/download/v2026.12.20/openasn-ipv6.bin /usr/share/openasn/
USER 65532:65532
ENV PORT=8080 SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt OPENASN_DIR=/usr/share/openasn
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["bash", "-ec", "exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3; read -r proto status rest <&3; test \"$status\" = 200"]
ENTRYPOINT ["/usr/local/bin/ip-intelligence"]
