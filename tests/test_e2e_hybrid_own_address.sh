#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_e2e_hybrid_own_address.sh — Netns end-to-end test for the egress
# ACL's own-address rule: a TCP-lane target that is one of the server's own
# addresses is refused unless EgressAllow covers it (the Linux platform's
# egress_dst_is_local, one RTM_GETROUTE per request).
#
# The server's addresses below sit outside every default-deny range, so
# only this rule can refuse them:
#   198.18.0.1/24, plus 198.18.0.2/24 as a secondary, on dummy own0
#   198.18.1.1/24 on dummy own1 (another interface)
#   AnyIP: local route 198.19.0.0/24 on lo (target 198.19.0.7)
#   2001:db8:18::1/64 on own0
# A neighbour netns on the server's own0-side veth subnet (198.18.2.2,
# 2001:db8:2::2) is NOT the server and must be reached. Every address runs
# the same python3 http.server listener ([::], dual stack).
#
#   Phase 1, no EgressAllow: the server's addresses are refused (the client
#     sees the lane's reset), the neighbours answer. The address the client
#     dialed (198.18.9.1, also outside the default-deny ranges), routed into
#     the tunnel as a mobile client does, answers with the client's tunnel
#     address as the peer: the client keeps it on the raw lane. An address added to the server at
#     runtime is refused; the same address moved to the neighbour then
#     answers, with the same server process.
#   Phase 2, EgressAllow for the server's ranges: they all answer.
#
# Requires: root, netns support, curl, python3.
# Usage:    sudo ./test_e2e_hybrid_own_address.sh [mqvpn-binary]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN="${MQVPN:-${SCRIPT_DIR}/../build-debug/mqvpn}"
# shellcheck source=../benchmarks/bench_env_setup.sh
source "${SCRIPT_DIR}/../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN}}"
CTRL_PORT=9097 # distinct from h1 (9095) / h2 (9096): same CI job
PORT=8090
DIALED_PORT=8091
# The client dials 198.18.9.1, on the server's loopback and outside every
# default-deny range, so TCP to it is decided by the own-address rule and
# the client's raw-lane exemption alone.
IP_A_SERVER_ADDR="198.18.9.1"
NS_EXT="bench-own-ext"
DOCROOT="$(mktemp -d)"
INI_P1="$(mktemp --suffix=.ini)"
INI_P2="$(mktemp --suffix=.ini)"
SERVER_LOG="$(mktemp)"
DIALED_LOG="$(mktemp)"
CLIENT_LOG="$(mktemp)"
HTTP_PIDS=""

cleanup() {
    local pid
    for pid in $HTTP_PIDS; do kill "$pid" 2>/dev/null || true; done
    ip netns del "$NS_EXT" 2>/dev/null || true
    bench_cleanup
    rm -rf "$DOCROOT" "$INI_P1" "$INI_P2" "$SERVER_LOG" "$CLIENT_LOG" "$DIALED_LOG"
}
trap cleanup EXIT

fail=0
echo "[hybrid-own-address] binary=$MQVPN port=$PORT"
bench_check_test_deps curl python3

cat >"$INI_P1" <<EOF
[Interface]
Subnet6 = fd00:a7::/112

[Hybrid]
Enabled = true
Tcp = stream
EOF

cat >"$INI_P2" <<EOF
[Interface]
Subnet6 = fd00:a7::/112

[Hybrid]
Enabled = true
Tcp = stream
EgressAllow = 198.18.0.0/24
EgressAllow = 198.18.1.0/24
EgressAllow = 198.19.0.0/24
EgressAllow = 2001:db8:18::/64
EOF

bench_setup_netns_n 1
bench_add_server_host_routes 1

SV="ip netns exec $NS_SERVER"
EX="ip netns exec $NS_EXT"
$SV sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
ip netns exec "$NS_CLIENT" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true

# A dummy interface in the server netns, or a veth pair where the dummy
# module is missing, so each case keeps an interface of its own.
add_if() {
    if ! $SV ip link add "$1" type dummy 2>/dev/null; then
        echo "note: no dummy interfaces here; using a veth pair for $1"
        $SV ip link add "$1" type veth peer name "${1}p"
        $SV ip link set "${1}p" up
    fi
    $SV ip link set "$1" up
}
add_if own0
$SV ip addr add 198.18.0.1/24 dev own0
$SV ip addr add 198.18.0.2/24 dev own0
$SV ip -6 addr add 2001:db8:18::1/64 dev own0 nodad
add_if own1
$SV ip addr add 198.18.1.1/24 dev own1
$SV ip route add local 198.19.0.0/24 dev lo

ip netns del "$NS_EXT" 2>/dev/null || true
ip netns add "$NS_EXT"
ip link add veth-own0 type veth peer name veth-own1
ip link set veth-own0 netns "$NS_SERVER"
ip link set veth-own1 netns "$NS_EXT"
$SV ip addr add 198.18.2.1/24 dev veth-own0
$SV ip -6 addr add 2001:db8:2::1/64 dev veth-own0 nodad
$SV ip link set veth-own0 up
$EX sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
$EX ip link set lo up
$EX ip addr add 198.18.2.2/24 dev veth-own1
$EX ip -6 addr add 2001:db8:2::2/64 dev veth-own1 nodad
$EX ip link set veth-own1 up

echo ok >"${DOCROOT}/index.html"
for ns in "$NS_SERVER" "$NS_EXT"; do
    ip netns exec "$ns" python3 -m http.server "$PORT" --bind :: --directory "$DOCROOT" \
        >/dev/null 2>&1 &
    HTTP_PIDS="$HTTP_PIDS $!"
done
# A listener on the dialed address alone, whose request log names each peer.
$SV python3 -m http.server "$DIALED_PORT" --bind "$IP_A_SERVER_ADDR" \
    --directory "$DOCROOT" >/dev/null 2>"$DIALED_LOG" &
HTTP_PIDS="$HTTP_PIDS $!"
# $1 = netns, $2 = address it listens on, $3 = port (default $PORT).
wait_listener() {
    local _
    for _ in $(seq 1 20); do
        if ip netns exec "$1" curl -s --max-time 1 -o /dev/null "http://$2:${3:-$PORT}/"; then
            return 0
        fi
        sleep 0.5
    done
    echo "ERROR: listener on $2 never became ready" >&2
    return 1
}
wait_listener "$NS_SERVER" 198.18.0.1
wait_listener "$NS_EXT" 198.18.2.2
wait_listener "$NS_SERVER" "$IP_A_SERVER_ADDR" "$DIALED_PORT"
echo "OK: listeners ready"

hybrid_run() {
    local ini="$1"
    # The dialed address is not on the veth subnet: give the client a route to
    # it, again for each run (a stopping client removes the one it pinned).
    ip netns exec "$NS_CLIENT" ip route replace "${IP_A_SERVER_ADDR}/32" \
        via "$(bench_path_server_ip 0)" dev "$(bench_path_veth_client 0)"
    bench_start_vpn_server "--control-port ${CTRL_PORT} --config ${ini}" "$SERVER_LOG"
    bench_start_vpn_client "--path $(bench_path_veth_client 0) --config ${ini}" "$CLIENT_LOG"
    bench_wait_tunnel 25
}

# $1 = host (IPv6 without brackets), $2 = "answers" or "refused". A refused
# target still completes the lane's local handshake and is then reset, so
# curl ends with 52 (empty reply) or 56 (reset): anything else (a timeout,
# no route) is a failure of the test, not a refusal.
expect() {
    local host="$1" want="$2" url rc=0 code
    case "$host" in
        *:*) url="http://[${host}]:${PORT}/" ;;
        *) url="http://${host}:${PORT}/" ;;
    esac
    code="$(ip netns exec "$NS_CLIENT" curl -s -g -o /dev/null -w '%{http_code}' \
        --max-time 5 "$url")" || rc=$?
    if [ "$want" = answers ] && [ "$rc" -eq 0 ] && [ "$code" = 200 ]; then
        echo "PASS: $host answers"
    elif [ "$want" = refused ] && { [ "$rc" -eq 52 ] || [ "$rc" -eq 56 ]; }; then
        echo "PASS: $host refused (curl rc=$rc)"
    else
        echo "FAIL: $host: want $want, got curl rc=$rc http=$code"
        fail=1
    fi
}

echo "=== Phase 1: no EgressAllow ==="
hybrid_run "$INI_P1"
expect 198.18.2.2 answers
expect 2001:db8:2::2 answers
expect 198.18.0.1 refused
expect 198.18.0.2 refused
expect 198.18.1.1 refused
expect 198.19.0.7 refused
expect 2001:db8:18::1 refused

# The server address the client dialed. A mobile client routes it into the
# tunnel (Android adds 0.0.0.0/0 with no exclusion); the Linux client pins
# it outside, so route it into the TUN here to stand in for one (the QUIC
# sockets are bound to the veth and keep their path). The client keeps TCP
# to it off the lane, so it answers although the server refuses its own
# addresses on the lane, and the listener sees the client's tunnel address
# as the peer: the request came through the tunnel on the raw lane.
TUN_DEV="$(ip netns exec "$NS_CLIENT" ip -o link show type tun | awk -F': ' 'NR == 1 {print $2}')"
TUN_IP="$(ip netns exec "$NS_CLIENT" ip -o -4 addr show dev "$TUN_DEV" |
    awk 'NR == 1 {split($4, a, "/"); print a[1]}')"
ip netns exec "$NS_CLIENT" ip route replace "${IP_A_SERVER_ADDR}/32" dev "$TUN_DEV"
rc=0
code="$(ip netns exec "$NS_CLIENT" curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    "http://${IP_A_SERVER_ADDR}:${DIALED_PORT}/")" || rc=$?
if [ "$rc" -eq 0 ] && [ "$code" = 200 ] &&
    awk -v ip="$TUN_IP" '$1 == ip {found = 1} END {exit !found}' "$DIALED_LOG"; then
    echo "PASS: dialed address ${IP_A_SERVER_ADDR} answers through the tunnel (peer ${TUN_IP})"
else
    echo "FAIL: dialed address ${IP_A_SERVER_ADDR}: curl rc=$rc http=$code, peers seen:"
    awk '{print "  " $1}' "$DIALED_LOG"
    fail=1
fi

# Runtime: the server gains 198.18.3.1, then the address moves to the
# neighbour. Same server process; no cache to wait out.
$SV ip addr add 198.18.3.1/32 dev lo
expect 198.18.3.1 refused
$SV ip addr del 198.18.3.1/32 dev lo
$EX ip addr add 198.18.3.1/32 dev lo
$SV ip route add 198.18.3.1/32 via 198.18.2.2
expect 198.18.3.1 answers

# Each refusal is logged with its reason (INFO, the default level).
if grep -q "connect-tcp: flow to 198.18.0.1:${PORT} (user .*) refused by the egress ACL (server's own address)" \
    "$SERVER_LOG"; then
    echo "PASS: server log names the refusal and its reason"
else
    echo "FAIL: no own-address refusal line for 198.18.0.1 in the server log"
    fail=1
fi
bench_stop_vpn

echo "=== Phase 2: EgressAllow for the server's own ranges ==="
hybrid_run "$INI_P2"
expect 198.18.0.1 answers
expect 198.18.0.2 answers
expect 198.18.1.1 answers
expect 198.19.0.7 answers
expect 2001:db8:18::1 answers
expect 198.18.2.2 answers
bench_stop_vpn

if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    echo "--- server log (tail) ---"
    tail -30 "$SERVER_LOG"
    exit 1
fi
echo "RESULT: PASS"
