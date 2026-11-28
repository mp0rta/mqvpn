#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# install.sh — mqvpn server setup for Ubuntu/Debian
#
# Usage:
#   curl -fsSL https://github.com/mp0rta/mqvpn/releases/latest/download/install.sh | sudo bash
#   curl -fsSL .../install.sh | sudo bash -s -- --port 10020 --subnet 10.8.0.0/24
#   curl -fsSL .../install.sh | sudo bash -s -- --uninstall
#   curl -fsSL .../install.sh | sudo bash -s -- --purge

set -euo pipefail

REPO="mp0rta/mqvpn"
INSTALL_PREFIX="/usr/local"
DEFAULT_PORT=443
DEFAULT_SUBNET="10.0.0.0/24"

# --- Helpers ---
info()  { echo "[*] $*"; }
ok()    { echo "[+] $*"; }
warn()  { echo "[!] $*" >&2; }
err()   { echo "[!] $*" >&2; exit 1; }

# Query the latest release version from the GitHub API. $1 = curl timeout
# in seconds. Prints the bare version (e.g. "0.13.4"); fails (non-zero) or
# prints nothing on network error or unexpected payload. sed -n prints only
# on an exact "tag_name": "vX..." match, so a tag without the "v" prefix
# yields empty output instead of leaking the raw JSON line; escaped quotes
# inside JSON strings cannot spell a bare "tag_name": key, so the pattern
# cannot match release-notes text. Reads the stream to EOF (no early-exit
# reader, no SIGPIPE under pipefail).
fetch_latest_version() {
    curl -fsSL --max-time "$1" "https://api.github.com/repos/$REPO/releases/latest" \
        | sed -n 's/.*"tag_name":[[:space:]]*"v\([0-9][^"]*\)".*/\1/p'
}

# Startup banner -- pure ASCII and colorless on purpose, so it is safe for
# non-TTY output, NO_COLOR, dumb terminals, and log redirection without any
# locale or TTY probing. Letterforms follow the mqvpn wordmark; the lone
# backslash line is the q descender, not a stray character.
print_banner() {
    cat <<'EOF'

 _______     _____     \       /   ______     _______
/   |   \   /     \     \     /   |      \   /       \
|   |   |  |   o   |     \   /    | _____/   |       |
|   |   |   \_____/\      \_/     |          |       |
                    \
EOF
    # The leading indent must keep the tagline aligned under the art above.
    printf '                                   multipath quic vpn%s\n\n' "${1:+ v$1}"
}

# Generate a per-install ULA prefix per RFC 4193: fd + 40 random bits, /112.
# /112 keeps the 16-bit host pool (matches IPv4 /24) and stays within the
# [96,126] range required by mqvpn_addr_pool_init6.
gen_subnet6() {
    local hex
    hex=$(openssl rand -hex 5)
    printf 'fd%s:%s:%s::/112' "${hex:0:2}" "${hex:2:4}" "${hex:6:4}"
}

# Probe whether IPv6 is usable on this host. Skipping Subnet6 generation when
# the kernel has IPv6 disabled (ipv6.disable=1) or ip6tables is unavailable
# avoids breaking IPv4-only deployments — mqvpn-server-nat.sh runs sysctl /
# ip6tables under set -e and would otherwise fail ExecStartPre.
probe_ipv6() {
    [ -d /proc/sys/net/ipv6 ] || return 1
    [ -w /proc/sys/net/ipv6/conf/all/forwarding ] || return 1
    ip6tables -L FORWARD >/dev/null 2>&1 || return 1
    return 0
}

# --- Parse arguments ---
PORT="$DEFAULT_PORT"
SUBNET="$DEFAULT_SUBNET"
SUBNET6=""
UNINSTALL=0
PURGE=0
START=0
ENABLE_CONTROL=0
CONTROL_PORT=9090

require_arg() { [ "$1" -ge 2 ] || err "$2 requires an argument"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --port)    require_arg "$#" --port;    PORT="$2";    shift 2 ;;
        --subnet)  require_arg "$#" --subnet;  SUBNET="$2";  shift 2 ;;
        --subnet6) require_arg "$#" --subnet6; SUBNET6="$2"; shift 2 ;;
        --enable-control)
            ENABLE_CONTROL=1
            # Optional positional numeric argument
            if [ $# -ge 2 ] && [[ "$2" =~ ^[0-9]+$ ]]; then
                if [ "$2" -lt 1 ] || [ "$2" -gt 65535 ]; then
                    err "--enable-control PORT must be 1..65535 (got: $2)"
                fi
                CONTROL_PORT="$2"; shift 2
            else
                shift
            fi
            ;;
        --start)   START=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge)   PURGE=1; UNINSTALL=1; shift ;;
        --help|-h)
            echo "Usage: install.sh [--port PORT] [--subnet CIDR] [--subnet6 CIDR6] [--enable-control [PORT]] [--start] [--uninstall] [--purge]"
            exit 0 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

# --- Uninstall ---
do_uninstall() {
    info "Stopping mqvpn-server..."
    systemctl stop mqvpn-server 2>/dev/null || true
    systemctl disable mqvpn-server 2>/dev/null || true

    info "Removing files..."
    rm -f "$INSTALL_PREFIX/bin/mqvpn"
    rm -f "$INSTALL_PREFIX/bin/mqvpn-server-info"
    rm -f "$INSTALL_PREFIX/lib/libmqvpn.so"*
    rm -f "$INSTALL_PREFIX/lib/libxquic.so"
    rm -rf "$INSTALL_PREFIX/lib/mqvpn"
    rm -rf "$INSTALL_PREFIX/share/doc/mqvpn"
    rm -f /lib/systemd/system/mqvpn-server.service
    rm -f /lib/systemd/system/mqvpn-client@.service
    systemctl daemon-reload 2>/dev/null || true
    ldconfig 2>/dev/null || true

    if [ "$PURGE" -eq 1 ]; then
        info "Purging configuration..."
        rm -rf /etc/mqvpn
    else
        info "Configuration preserved in /etc/mqvpn"
    fi

    ok "mqvpn uninstalled."
    exit 0
}

if [ "$UNINSTALL" -eq 1 ]; then
    do_uninstall
fi

# Best-effort version lookup for the banner -- never fatal: on network
# failure the banner simply omits the version and Step 2 retries fatally.
MQVPN_VERSION=$(fetch_latest_version 3 2>/dev/null) || MQVPN_VERSION=""

print_banner "$MQVPN_VERSION"

# --- Step 1: Environment checks ---
info "[1/6] Detecting system..."

[ "$(id -u)" -eq 0 ] || err "This script must be run as root (use sudo)"

# OS check
if [ -f /etc/os-release ]; then
    . /etc/os-release
    case "$ID" in
        ubuntu|debian) ;;
        *) err "Unsupported OS: $ID. This script supports Ubuntu/Debian only." ;;
    esac
else
    err "Cannot detect OS (/etc/os-release not found)"
fi

# Architecture
ARCH=$(dpkg --print-architecture 2>/dev/null || uname -m)
case "$ARCH" in
    amd64|x86_64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) err "Unsupported architecture: $ARCH" ;;
esac

# Dependencies (ip/sysctl/ip6tables required by mqvpn-server-nat.sh)
for cmd in curl openssl systemctl iptables ip sysctl ip6tables; do
    command -v "$cmd" >/dev/null 2>&1 || err "Required command not found: $cmd"
done

ok "Detected ${PRETTY_NAME:-$ID}, $ARCH"

# --- Step 2: Download ---
info "[2/6] Downloading mqvpn..."

if [ -z "$MQVPN_VERSION" ]; then
    MQVPN_VERSION=$(fetch_latest_version 30) || err "Failed to detect latest version"
fi
[ -n "$MQVPN_VERSION" ] || err "Failed to detect latest version"

TARBALL="mqvpn_${MQVPN_VERSION}_${ARCH}.tar.gz"
DOWNLOAD_URL="https://github.com/$REPO/releases/latest/download/$TARBALL"
CHECKSUMS_URL="https://github.com/$REPO/releases/latest/download/SHA256SUMS"

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

curl -fsSL -o "$WORK_DIR/$TARBALL" "$DOWNLOAD_URL" || err "Failed to download $TARBALL"
curl -fsSL -o "$WORK_DIR/SHA256SUMS" "$CHECKSUMS_URL" || err "Failed to download SHA256SUMS"

ok "Downloaded mqvpn v$MQVPN_VERSION"

# --- Step 3: Verify + Install ---
info "[3/6] Installing to $INSTALL_PREFIX/..."

cd "$WORK_DIR"
# sha256sum format is "HASH<2 spaces>FILENAME". Use -F + leading "  " anchor
# so a tarball name doesn't accidentally match a similarly-prefixed file
# (e.g. "mqvpn_X.Y.Z_amd64.tar.gz.sig"). --strict makes malformed lines fatal.
grep -F "  ${TARBALL}" SHA256SUMS | sha256sum -c --quiet --strict \
    || err "Checksum verification failed"
tar xzf "$TARBALL"

# Check the binary's shared libraries before placing any file: a minimal
# image may lack libevent. "|| true": an ldd failure or no match must not
# trip set -e / pipefail; only the captured "not found" lines decide.
missing=$(LD_LIBRARY_PATH="$WORK_DIR/lib" ldd bin/mqvpn 2>&1 | grep 'not found' || true)
[ -z "$missing" ] || err "Missing shared libraries:
$missing
Install them first (libevent: apt-get install libevent-2.1-7t64, or libevent-2.1-7 on older releases)"

install -m 755 bin/mqvpn "$INSTALL_PREFIX/bin/mqvpn"
install -m 755 bin/mqvpn-server-info "$INSTALL_PREFIX/bin/mqvpn-server-info"
shopt -s nullglob
libmqvpn_files=(lib/libmqvpn.so.*)
shopt -u nullglob
if [ ${#libmqvpn_files[@]} -gt 0 ]; then
    install -m 644 "${libmqvpn_files[@]}" "$INSTALL_PREFIX/lib/"
fi
install -m 644 lib/libxquic.so "$INSTALL_PREFIX/lib/"
mkdir -p "$INSTALL_PREFIX/lib/mqvpn"
install -m 755 lib/mqvpn/mqvpn-server-nat.sh "$INSTALL_PREFIX/lib/mqvpn/"
install -m 755 lib/mqvpn/mqvpn-nat-config "$INSTALL_PREFIX/lib/mqvpn/"
install -m 644 systemd/mqvpn-server.service /lib/systemd/system/
install -m 644 systemd/mqvpn-client@.service /lib/systemd/system/

# Install license and third-party attribution files (Apache-2.0 §4(a)).
mkdir -p "$INSTALL_PREFIX/share/doc/mqvpn/third-party"
install -m 644 LICENSE                "$INSTALL_PREFIX/share/doc/mqvpn/LICENSE"
install -m 644 NOTICE                 "$INSTALL_PREFIX/share/doc/mqvpn/NOTICE"
install -m 644 third-party/xquic.txt     "$INSTALL_PREFIX/share/doc/mqvpn/third-party/xquic.txt"
install -m 644 third-party/boringssl.txt "$INSTALL_PREFIX/share/doc/mqvpn/third-party/boringssl.txt"
install -m 644 third-party/qrcodegen.txt "$INSTALL_PREFIX/share/doc/mqvpn/third-party/qrcodegen.txt"

ldconfig

ok "Installed to $INSTALL_PREFIX"

# --- Step 4: Generate TLS certificate ---
info "[4/6] Generating TLS certificate..."

mkdir -p /etc/mqvpn
# Generate self-signed cert ONLY when neither file (or symlink) exists.
# `-e` so symlinks pointing at certbot/letsencrypt are honored as "exists".
# - both present: admin set them up (own CA, certbot symlinks, etc.) — skip
# - neither present: bootstrap with self-signed for first-run convenience
# - only one present: admin is mid-setup — don't clobber, just warn and let
#   mqvpn-server fail loudly at startup if the missing one isn't placed
crt_exists=0; key_exists=0
[ -e /etc/mqvpn/server.crt ] && crt_exists=1
[ -e /etc/mqvpn/server.key ] && key_exists=1
if [ "$crt_exists" -eq 1 ] && [ "$key_exists" -eq 1 ]; then
    ok "Certificate already in place, skipping (managed by admin / certbot / etc.)"
elif [ "$crt_exists" -eq 0 ] && [ "$key_exists" -eq 0 ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout /etc/mqvpn/server.key -out /etc/mqvpn/server.crt \
        -days 365 -nodes -subj "/CN=mqvpn" 2>/dev/null
    chmod 600 /etc/mqvpn/server.key /etc/mqvpn/server.crt
    ok "Generated self-signed certificate"
else
    missing=$([ "$crt_exists" -eq 0 ] && echo server.crt || echo server.key)
    warn "Only one of /etc/mqvpn/server.{crt,key} is present ($missing missing); leaving as-is. Place the missing file before starting mqvpn-server."
fi

# --- Step 5: Configure NAT ---
info "[5/6] Configuring NAT and IP forwarding..."

# Write server config
if [ ! -f /etc/mqvpn/server.conf ]; then
    # Generate PSK
    AUTH_KEY=$("$INSTALL_PREFIX/bin/mqvpn" --genkey) || err "Failed to generate auth key"
    [ -n "$AUTH_KEY" ] || err "Empty auth key generated"

    # Auto-generate Subnet6 only when IPv6 is usable. Explicit --subnet6 is
    # honored regardless (the caller takes responsibility).
    if [ -z "$SUBNET6" ]; then
        if probe_ipv6; then
            SUBNET6=$(gen_subnet6)
        else
            warn "IPv6 unavailable (kernel disabled or ip6tables missing); skipping Subnet6"
        fi
    fi

    {
        echo "[Interface]"
        echo "Listen = 0.0.0.0:$PORT"
        echo "Subnet = $SUBNET"
        [ -n "$SUBNET6" ] && echo "Subnet6 = $SUBNET6"
        echo "TunName = mqvpn0"
        echo "LogLevel = info"
        echo
        echo "[TLS]"
        echo "Cert = /etc/mqvpn/server.crt"
        echo "Key = /etc/mqvpn/server.key"
        echo
        echo "[Auth]"
        echo "Key = $AUTH_KEY"
        echo "MaxClients = 64"
        echo
        echo "[Multipath]"
        echo "Scheduler = wlb"
        echo "AllowClientScheduler = true"
        echo
        # Server side only offers these; each takes effect for a client that
        # also enables it.
        echo "[Hybrid]"
        echo "Enabled = true"
        echo
        echo "[Reorder]"
        echo "Enabled = true"
        echo
        if [ "$ENABLE_CONTROL" -eq 1 ]; then
            echo "[Control]"
            echo "Listen = 127.0.0.1:$CONTROL_PORT"
        else
            echo "# [Control]"
            echo "# Listen = 127.0.0.1:9090"
        fi
    } > /etc/mqvpn/server.conf
    chmod 600 /etc/mqvpn/server.conf
    ok "Generated /etc/mqvpn/server.conf"
else
    ok "Config already exists, skipping"
    # Parse actual values from existing config for status display
    # AUTH_KEY must come from [Auth] section, not [TLS] (which also has Key=)
    AUTH_KEY=$(sed -n '/^\[Auth\]/,/^\[/{ s/^[[:space:]]*Key[[:space:]]*=[[:space:]]*\(.*\)/\1/p; }' /etc/mqvpn/server.conf | head -1 | tr -d '[:space:]')
    PORT=$(sed -n 's/^[[:space:]]*Listen[[:space:]]*=[[:space:]]*[^:]*:\([0-9]*\)/\1/p' /etc/mqvpn/server.conf | head -1 | tr -d '[:space:]')
    SUBNET=$(sed -n 's/^[[:space:]]*Subnet[[:space:]]*=[[:space:]]*\([^[:space:]].*\)/\1/p' /etc/mqvpn/server.conf | head -1 | tr -d '[:space:]')
    SUBNET6=$(sed -n 's/^[[:space:]]*Subnet6[[:space:]]*=[[:space:]]*\([^[:space:]].*\)/\1/p' /etc/mqvpn/server.conf | head -1 | tr -d '[:space:]')
    PORT="${PORT:-443}"
    SUBNET="${SUBNET:-10.0.0.0/24}"

    if [ "$ENABLE_CONTROL" -eq 1 ]; then
        CONF=/etc/mqvpn/server.conf

        if grep -qE '^[[:space:]]*\[Control\][[:space:]]*$' "$CONF"; then
            warn "[Control] section is already active in $CONF — not modified."

        elif awk -v port="$CONTROL_PORT" '
            BEGIN { replaced = 0 }
            {
                if (!replaced && prev == "# [Control]" \
                    && $0 == "# Listen = 127.0.0.1:9090") {
                    print "[Control]"
                    print "Listen = 127.0.0.1:" port
                    replaced = 1
                    prev = ""
                    next
                }
                if (NR > 1) print prev
                prev = $0
            }
            END {
                if (prev != "") print prev
                exit (replaced ? 0 : 1)
            }
        ' "$CONF" > "$CONF.new"; then
            chmod --reference="$CONF" "$CONF.new"
            chown --reference="$CONF" "$CONF.new"
            mv "$CONF.new" "$CONF"
            ok "Uncommented [Control] stub in $CONF (port $CONTROL_PORT)."

        else
            rm -f "$CONF.new"
            if grep -qE '^[[:space:]]*#[[:space:]]*\[Control\]' "$CONF"; then
                warn "Found admin-edited commented [Control] in $CONF — not modified."
                warn "Edit it manually: uncomment '[Control]' and 'Listen = ...'."
            else
                {
                    echo
                    echo "[Control]"
                    echo "Listen = 127.0.0.1:$CONTROL_PORT"
                } >> "$CONF"
                ok "Appended [Control] block to $CONF."
            fi
        fi
    fi
fi

# --- Step 6: Start or show next steps ---
systemctl daemon-reload

if [ "$START" -eq 1 ]; then
    info "[6/6] Starting mqvpn-server..."
    systemctl enable --now mqvpn-server

    sleep 1
    if systemctl is-active --quiet mqvpn-server; then
        SERVER_IP=$(curl -fsSL -4 --max-time 5 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}')

        echo ""
        ok "mqvpn server is running"
        echo ""
        echo "  Auth key:  $AUTH_KEY"
        echo "  Port:      ${PORT}/udp"
        echo "  Subnet:    $SUBNET"
        [ -n "${SUBNET6:-}" ] && echo "  Subnet6:   $SUBNET6"
        echo ""
        echo "  Client:"
        echo "    sudo mqvpn --mode client --server ${SERVER_IP}:${PORT} \\"
        echo "        --auth-key \"$AUTH_KEY\" --insecure"
        echo ""
    else
        err "mqvpn-server failed to start. Check: journalctl -u mqvpn-server"
    fi
else
    echo ""
    ok "mqvpn installed successfully"
    echo ""
    echo "  Config:    /etc/mqvpn/server.conf"
    echo "  Auth key:  $AUTH_KEY"
    echo "  Port:      ${PORT}/udp"
    echo "  Subnet:    $SUBNET"
    [ -n "${SUBNET6:-}" ] && echo "  Subnet6:   $SUBNET6"
    echo ""
    echo "  To start now:"
    echo "    sudo systemctl start mqvpn-server"
    echo ""
    echo "  To enable on boot and start:"
    echo "    sudo systemctl enable --now mqvpn-server"
    echo ""
fi

# Connection link and QR code. PATH is set so mqvpn is found even when sudo
# strips /usr/local/bin.
PATH="$INSTALL_PREFIX/bin:$PATH" "$INSTALL_PREFIX/bin/mqvpn-server-info" || true
