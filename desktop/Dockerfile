FROM rust:1.94-slim-bookworm
RUN --mount=type=secret,id=build_ca,mode=0444,target=/etc/ssl/certs/ca-certificates.crt \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && apt-get install --no-install-recommends -y build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libssl-dev librsvg2-dev
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=3
WORKDIR /app
