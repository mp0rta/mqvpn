#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# mqvpn-server-setup — create the TLS certificate and /etc/mqvpn/server.conf
# for mqvpn-server.service. The mqvpn-server deb runs it from postinst, and
# admins can run it again at any time.
#
# Usage:
#   mqvpn-server-setup [--port N] [--subnet CIDR] [--subnet6 CIDR6] [--start]
#
# It never replaces an existing PSK, certificate, key or server.conf.

set -euo pipefail

CONF_DIR=/etc/mqvpn
CONF=$CONF_DIR/server.conf
CRT=$CONF_DIR/server.crt
KEY=$CONF_DIR/server.key
STATE_DIR=/var/lib/mqvpn-server
GENERATED_LIST=$STATE_DIR/generated.list
GENERATED_HASHES=$STATE_DIR/generated.sha256
# Installed as <prefix>/lib/mqvpn/mqvpn-server-setup.
PREFIX=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
MQVPN=$PREFIX/bin/mqvpn
SERVER_INFO=$PREFIX/bin/mqvpn-server-info

info() { echo "[*] $*"; }
ok()   { echo "[+] $*"; }
warn() { echo "[!] $*" >&2; }
err()  { echo "[!] $*" >&2; exit 1; }

usage() {
    echo "Usage: mqvpn-server-setup [--port N] [--subnet CIDR] [--subnet6 CIDR6] [--start]"
}

is_true() {
    case "${1,,}" in
        yes|true|on|1) return 0 ;;
        *) return 1 ;;
    esac
}

# --- Settings (precedence, lowest first: defaults, debconf, environment, flags) ---
SETTINGS=(MQVPN_PORT MQVPN_SUBNET MQVPN_SUBNET6 MQVPN_SERVER_AUTOSTART)

# Save the environment values first: the defaults below overwrite them.
declare -A env_values=()
for name in "${SETTINGS[@]}"; do
    if [ -n "${!name+x}" ]; then
        env_values[$name]=${!name}
    fi
done

declare -A flag_values=()
FROM_POSTINST=0
PRINT_AUTOSTART=0
START=0
require_arg() { [ "$1" -ge 2 ] || err "$2 requires an argument"; }
while [ $# -gt 0 ]; do
    case "$1" in
        --port)     require_arg "$#" --port;     flag_values[MQVPN_PORT]=$2;     shift 2 ;;
        --subnet)   require_arg "$#" --subnet;   flag_values[MQVPN_SUBNET]=$2;   shift 2 ;;
        --subnet6)  require_arg "$#" --subnet6;  flag_values[MQVPN_SUBNET6]=$2;  shift 2 ;;
        --start) START=1; shift ;;
        --from-postinst) FROM_POSTINST=1; shift ;;
        --print-autostart) PRINT_AUTOSTART=1; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage >&2; err "Unknown option: $1" ;;
    esac
done

MQVPN_PORT=443
MQVPN_SUBNET=10.0.0.0/24
MQVPN_SUBNET6=
MQVPN_SERVER_AUTOSTART=yes

# postinst passes the debconf answers as MQVPN_DEBCONF_<NAME>.
for name in "${SETTINGS[@]}"; do
    debconf_name=MQVPN_DEBCONF_${name#MQVPN_}
    if [ -n "${!debconf_name:-}" ]; then
        printf -v "$name" '%s' "${!debconf_name}"
    fi
done
for name in "${!env_values[@]}"; do
    printf -v "$name" '%s' "${env_values[$name]}"
done
for name in "${!flag_values[@]}"; do
    printf -v "$name" '%s' "${flag_values[$name]}"
done

if [ "$PRINT_AUTOSTART" -eq 1 ]; then
    if is_true "$MQVPN_SERVER_AUTOSTART"; then echo yes; else echo no; fi
    exit 0
fi

# The values go into server.conf, so reject anything that is not plainly a
# port or a CIDR.
valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
# Prefix ranges: the address pool accepts only these (src/addr_pool.c).
valid_subnet4() {
    local octet
    # No leading zeros: inet_pton rejects them.
    [[ "$1" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})/([0-9]{1,2})$ ]] || return 1
    for octet in "${BASH_REMATCH[@]:1:4}"; do
        (( 10#$octet <= 255 )) || return 1
    done
    (( 10#${BASH_REMATCH[5]} >= 16 && 10#${BASH_REMATCH[5]} <= 30 ))
}
valid_subnet6() {
    local addr=${1%/*} part colons n=0 groups='[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*'
    [[ "$1" =~ ^[0-9A-Fa-f:]+/([0-9]{1,3})$ ]] || return 1
    (( 10#${BASH_REMATCH[1]} >= 96 && 10#${BASH_REMATCH[1]} <= 126 )) || return 1
    if [[ "$addr" != *::* ]]; then
        [[ "$addr" =~ ^[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4}){7}$ ]]
        return
    fi
    [[ "$addr" != *::*::* ]] || return 1
    # The groups on each side of "::": none, or groups with single colons between them.
    for part in "${addr%%::*}" "${addr#*::}"; do
        [ -n "$part" ] || continue
        [[ "$part" =~ ^${groups}$ ]] || return 1
        colons=${part//[^:]/}
        n=$(( n + ${#colons} + 1 ))
    done
    (( n <= 7 ))
}
valid_port "$MQVPN_PORT" || err "Invalid port: $MQVPN_PORT"
valid_subnet4 "$MQVPN_SUBNET" || err "Invalid subnet (an IPv4 CIDR from /16 to /30): $MQVPN_SUBNET"
[ -z "$MQVPN_SUBNET6" ] || valid_subnet6 "$MQVPN_SUBNET6" \
    || err "Invalid subnet6 (an IPv6 CIDR from /96 to /126): $MQVPN_SUBNET6"

[ "$(id -u)" -eq 0 ] || err "mqvpn-server-setup must run as root (use sudo)"
[ -x "$MQVPN" ] || err "$MQVPN not found (install the mqvpn package)"

# Per-install RFC 4193 ULA prefix: fd + 40 random bits, /112. /112 keeps the
# 16-bit host pool (matches IPv4 /24) and stays within the [96,126] range
# required by mqvpn_addr_pool_init6.
gen_subnet6() {
    local hex
    hex=$(openssl rand -hex 5)
    printf 'fd%s:%s:%s::/112' "${hex:0:2}" "${hex:2:4}" "${hex:6:4}"
}

# Skip Subnet6 when the kernel has IPv6 disabled (ipv6.disable=1) or
# ip6tables does not work: mqvpn-server-nat.sh runs sysctl and ip6tables
# under set -e and would fail ExecStartPre.
# The forwarding file may be read-only when it already holds 1 (a container's
# /proc/sys is read-only): the NAT script skips the write in that case.
probe_ipv6() {
    local fwd=/proc/sys/net/ipv6/conf/all/forwarding
    [ -d /proc/sys/net/ipv6 ] || return 1
    [ -w "$fwd" ] || [ "$(cat "$fwd" 2>/dev/null)" = 1 ] || return 1
    ip6tables -L FORWARD >/dev/null 2>&1 || return 1
    return 0
}

# purge deletes only the paths in this list (postrm, D7).
record_generated() {
    mkdir -p "$STATE_DIR"
    touch "$GENERATED_LIST"
    grep -qxF "$1" "$GENERATED_LIST" || echo "$1" >> "$GENERATED_LIST"
}
# purge deletes the certificate and key only on a hash match: an admin can copy an own file to a listed path.
record_hash() { mkdir -p "$STATE_DIR"; echo "$(sha256sum < "$1" | cut -d' ' -f1)  $2" >> "$GENERATED_HASHES"; }

umask 077
mkdir -p "$CONF_DIR"

# --- TLS certificate ---
# A symlink counts as present, also a dangling one (certbot/letsencrypt).
# - both present: the admin set them up (own CA, certbot, ...) — skip
# - neither present: create a self-signed pair
# - only one present: the admin is mid-setup — change nothing, only warn
crt_exists=0; key_exists=0
if [ -e "$CRT" ] || [ -L "$CRT" ]; then crt_exists=1; fi
if [ -e "$KEY" ] || [ -L "$KEY" ]; then key_exists=1; fi
if [ "$crt_exists" -eq 1 ] && [ "$key_exists" -eq 1 ]; then
    ok "Certificate already in place, skipping (managed by admin / certbot / etc.)"
elif [ "$crt_exists" -eq 0 ] && [ "$key_exists" -eq 0 ]; then
    tmp_key=$(mktemp "$CONF_DIR/.server.key.XXXXXX")
    tmp_crt=$(mktemp "$CONF_DIR/.server.crt.XXXXXX")
    trap 'rm -f "$tmp_key" "$tmp_crt"' EXIT
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "$tmp_key" -out "$tmp_crt" -days 365 -nodes \
        -subj "/CN=mqvpn" 2>/dev/null \
        || err "Failed to generate the self-signed certificate"
    chmod 600 "$tmp_key" "$tmp_crt"
    # List the paths before the files appear, so that purge finds them after an interrupted run.
    record_generated "$CRT"
    record_generated "$KEY"
    record_hash "$tmp_crt" "$CRT"
    record_hash "$tmp_key" "$KEY"
    # ln and not mv: link() fails on an existing path, so a file made meanwhile stays.
    ln "$tmp_key" "$KEY" 2>/dev/null || err "$KEY appeared during setup; it was not replaced"
    if ! ln "$tmp_crt" "$CRT" 2>/dev/null; then
        rm -f "$KEY"
        err "$CRT appeared during setup; it was not replaced"
    fi
    rm -f "$tmp_key" "$tmp_crt"
    trap - EXIT
    ok "Generated self-signed certificate (CN=mqvpn)"
else
    missing=$([ "$crt_exists" -eq 0 ] && echo server.crt || echo server.key)
    warn "Only one of $CONF_DIR/server.{crt,key} is present ($missing missing); leaving as-is. Place the missing file before starting mqvpn-server."
fi

# --- server.conf ---
if [ ! -f "$CONF" ]; then
    AUTH_KEY=$("$MQVPN" --genkey) || err "Failed to generate auth key"
    [ -n "$AUTH_KEY" ] || err "Empty auth key generated"

    # Generate Subnet6 only when IPv6 works. An explicit value is used as-is.
    SUBNET6=$MQVPN_SUBNET6
    if [ -z "$SUBNET6" ]; then
        if probe_ipv6; then
            SUBNET6=$(gen_subnet6)
        else
            warn "IPv6 unavailable (kernel disabled or ip6tables missing); skipping Subnet6"
        fi
    fi

    # A temporary file and ln: a failure never leaves a partial server.conf, and ln never replaces one.
    tmp=$(mktemp "$CONF_DIR/.server.conf.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    {
        echo "[Interface]"
        echo "Listen = 0.0.0.0:$MQVPN_PORT"
        echo "Subnet = $MQVPN_SUBNET"
        [ -n "$SUBNET6" ] && echo "Subnet6 = $SUBNET6"
        echo "TunName = mqvpn0"
        echo "LogLevel = info"
        echo
        echo "[TLS]"
        echo "Cert = $CRT"
        echo "Key = $KEY"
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
        echo "# [Control]"
        echo "# Listen = 127.0.0.1:9090"
    } > "$tmp"
    chmod 600 "$tmp"
    ln "$tmp" "$CONF" 2>/dev/null || err "$CONF appeared during setup; it was not replaced"
    rm -f "$tmp"
    trap - EXIT
    record_generated "$CONF"
    ok "Generated $CONF"
else
    ok "Config already exists, skipping"
fi

# postinst runs daemon-reload, the start and the summary itself.
if [ "$FROM_POSTINST" -eq 1 ]; then
    exit 0
fi

systemctl daemon-reload
if [ "$START" -eq 1 ]; then
    info "Starting mqvpn-server..."
    systemctl enable --now mqvpn-server
fi
"$SERVER_INFO"
