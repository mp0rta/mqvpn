FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG TARGETARCH
ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="mqvpn" \
      org.opencontainers.image.description="mqvpn multipath QUIC VPN server" \
      org.opencontainers.image.source="https://github.com/mp0rta/mqvpn" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# dpkg-deb -x, never apt install: the mqvpn-server postinst generates the key, certificate and auth key, and they would be baked into the image.
RUN --mount=type=bind,from=debs,target=/debs \
    set -eu; \
    one() { set -- $1; [ "$#" -eq 1 ] && [ -f "$1" ] || { echo "expected exactly one match for: $1" >&2; exit 1; }; echo "$1"; }; \
    rt=$(one "/debs/mqvpn_*_${TARGETARCH}.deb"); \
    srv=$(one "/debs/mqvpn-server_*_${TARGETARCH}.deb"); \
    apt-get update; \
    apt-get install -y --no-install-recommends libevent-2.1-7t64 openssl iproute2 iptables procps curl ca-certificates; \
    dpkg-deb -x "$rt" /; \
    dpkg-deb -x "$srv" /; \
    ldconfig; \
    rm -rf /var/lib/apt/lists/*

COPY --chmod=755 entrypoint.sh /usr/lib/mqvpn/mqvpn-docker-entrypoint

VOLUME /etc/mqvpn
EXPOSE 443/udp
ENTRYPOINT ["/usr/lib/mqvpn/mqvpn-docker-entrypoint"]
