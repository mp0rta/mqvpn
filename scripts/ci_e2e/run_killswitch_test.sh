#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_killswitch_test.sh — Kill switch E2E test using network namespaces
#
# Verifies that --kill-switch blocks traffic leaking outside the tunnel
# when the VPN connection drops.
#
# Topology (same as run_nat_test.sh):
#   vpn-client                vpn-server                  vpn-external
#     veth-c ──────────────── veth-s
#     192.168.100.1/24        192.168.100.2/24
#                              veth-wan-s ─────────────── veth-wan-e
#                              172.16.0.1/24              172.16.0.2/24
#
# Usage: sudo ./scripts/ci_e2e/run_killswitch_test.sh [path-to-mqvpn-binary]

set -e

source "$(dirname "$0")/sanitizer_check.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN="${1:-${SCRIPT_DIR}/../../build/mqvpn}"

if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    echo "Build first: mkdir build && cd build && cmake .. && make"
    exit 1
fi

MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"

# Generate PSK
PSK=$("$MQVPN" --genkey 2>/dev/null)
echo "Generated PSK: ${PSK}"

# Generate self-signed cert
echo "Generating self-signed certificate..."
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-ks-test" 2>/dev/null

SUBNET="10.0.0.0/24"
IPTABLES_COMMENT="mqvpn-ks-test:$$"

SERVER_PID=""
CLIENT_PID=""
SANITIZER_FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    stop_and_check_sanitizer "$CLIENT_PID" "client" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" || SANITIZER_FAIL=1
    sleep 1
    # Remove iptables rules from server namespace (best-effort)
    ip netns exec vpn-server iptables -t nat -D POSTROUTING -s "$SUBNET" -o veth-wan-s -j MASQUERADE \
        -m comment --comment "$IPTABLES_COMMENT" 2>/dev/null || true
    ip netns exec vpn-server iptables -D FORWARD -i mqvpn0 -s "$SUBNET" -j ACCEPT \
        -m comment --comment "$IPTABLES_COMMENT" 2>/dev/null || true
    ip netns exec vpn-server iptables -D FORWARD -o mqvpn0 -d "$SUBNET" -j ACCEPT \
        -m comment --comment "$IPTABLES_COMMENT" 2>/dev/null || true
    # Remove any stale kill switch rules in client namespace
    ip netns exec vpn-client iptables -F OUTPUT 2>/dev/null || true
    # Remove namespaces
    ip netns del vpn-server 2>/dev/null || true
    ip netns del vpn-client 2>/dev/null || true
    ip netns del vpn-external 2>/dev/null || true
    ip link del veth-c 2>/dev/null || true
    ip link del veth-wan-s 2>/dev/null || true
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

# Clean any leftover namespaces from previous runs
ip netns del vpn-server 2>/dev/null || true
ip netns del vpn-client 2>/dev/null || true
ip netns del vpn-external 2>/dev/null || true
ip link del veth-c 2>/dev/null || true
ip link del veth-wan-s 2>/dev/null || true

echo "=== Setting up network namespaces ==="
ip netns add vpn-server
ip netns add vpn-client
ip netns add vpn-external

# veth pair 1: client <-> server (underlay)
ip link add veth-c type veth peer name veth-s
ip link set veth-c netns vpn-client
ip link set veth-s netns vpn-server

ip netns exec vpn-client ip addr add 192.168.100.1/24 dev veth-c
ip netns exec vpn-server ip addr add 192.168.100.2/24 dev veth-s
# Native IPv6 on the underlay, outside the IPv4-only tunnel: the kill switch
# has to block it too.
ip netns exec vpn-client ip addr add fd00:77::1/64 dev veth-c nodad
ip netns exec vpn-server ip addr add fd00:77::2/64 dev veth-s nodad
ip netns exec vpn-client ip link set veth-c up
ip netns exec vpn-server ip link set veth-s up
ip netns exec vpn-client ip link set lo up
ip netns exec vpn-server ip link set lo up

# veth pair 2: server <-> external (WAN side)
ip link add veth-wan-s type veth peer name veth-wan-e
ip link set veth-wan-s netns vpn-server
ip link set veth-wan-e netns vpn-external

ip netns exec vpn-server ip addr add 172.16.0.1/24 dev veth-wan-s
ip netns exec vpn-external ip addr add 172.16.0.2/24 dev veth-wan-e
ip netns exec vpn-server ip link set veth-wan-s up
ip netns exec vpn-external ip link set veth-wan-e up
ip netns exec vpn-external ip link set lo up

# Routing
ip netns exec vpn-server ip route add default via 172.16.0.2 dev veth-wan-s
ip netns exec vpn-client ip route add default via 192.168.100.2 dev veth-c

# Enable IP forwarding in server namespace
ip netns exec vpn-server sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Set up NAT in server namespace
echo "=== Setting up NAT rules in server namespace ==="
ip netns exec vpn-server iptables -t nat -A POSTROUTING -s "$SUBNET" -o veth-wan-s -j MASQUERADE \
    -m comment --comment "$IPTABLES_COMMENT"
ip netns exec vpn-server iptables -I FORWARD -i mqvpn0 -s "$SUBNET" -j ACCEPT \
    -m comment --comment "$IPTABLES_COMMENT"
ip netns exec vpn-server iptables -I FORWARD -o mqvpn0 -d "$SUBNET" -j ACCEPT \
    -m comment --comment "$IPTABLES_COMMENT"

# Verify underlay connectivity
echo "=== Verifying underlay connectivity ==="
ip netns exec vpn-client ping -c 1 -W 1 192.168.100.2 >/dev/null
echo "OK: client -> server underlay"
ip netns exec vpn-client ping -6 -c 1 -W 1 fd00:77::2 >/dev/null
echo "OK: client -> server underlay (IPv6)"
ip netns exec vpn-server ping -c 1 -W 1 172.16.0.2 >/dev/null
echo "OK: server -> external WAN"

# start_server <auth key>: sets SERVER_PID. SERVER_ADDR picks the underlay
# address the server listens on and the client connects to.
SERVER_ADDR="192.168.100.2"
start_server() {
    ip netns exec vpn-server "$MQVPN" \
        --mode server \
        --listen "${SERVER_ADDR}:4433" \
        --subnet "$SUBNET" \
        --cert "${WORK_DIR}/server.crt" \
        --key "${WORK_DIR}/server.key" \
        --auth-key "$1" \
        --log-level debug > "${WORK_DIR}/server.log" 2>&1 &
    SERVER_PID=$!
    sleep 2
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "=== FAIL: Server process died ==="
        cat "${WORK_DIR}/server.log"
        exit 1
    fi
}

stop_server() {
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
}

echo "=== Starting VPN server ==="
start_server "$PSK"
echo "Server running (PID $SERVER_PID)"

# start_ks_client <stdout-and-stderr target> [launcher]: sets CLIENT_PID.
start_ks_client() {
    ip netns exec vpn-client ${2:-} "$MQVPN" \
        --mode client \
        --server "${SERVER_ADDR}:4433" \
        --auth-key "$PSK" \
        --insecure \
        --kill-switch \
        ${KS_CLIENT_RECONNECT:---no-reconnect} \
        --log-level debug > "$1" 2>&1 &
    CLIENT_PID=$!
}

# Every kill switch rule and chain, in both address families.
ks_rules() {
    { ip netns exec vpn-client iptables-save 2>/dev/null
      ip netns exec vpn-client ip6tables-save 2>/dev/null; } |
        awk '/mqvpn-ks:|MQVPN-KS-/' || true
}

# A client that is stopped must take its kill switch down, whatever stops
# it. Each case: bring the tunnel up, stop the client, expect a normal exit
# (not death by the signal) and no kill switch rule left.
# expect_clean_stop <label> <log file> <command that stops $CLIENT_PID>
expect_clean_stop() {
    local label="$1" log="$2" stop_cmd="$3" rc=0 left up=0
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if ip netns exec vpn-client ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1; then
            up=1
            break
        fi
        sleep 1
    done
    if [ "$up" -eq 0 ] || [ -z "$(ks_rules)" ]; then
        echo "=== Stop by ${label}: FAIL — tunnel or kill switch never came up ==="
        cat "$log"
        exit 1
    fi
    eval "$stop_cmd"
    wait "$CLIENT_PID" 2>/dev/null || rc=$?
    CLIENT_PID=""
    left=$(ks_rules)
    if [ "$rc" -ne 0 ] || [ -n "$left" ]; then
        echo "=== Stop by ${label}: FAIL — exit code ${rc}, rules left: ==="
        echo "${left:-(none)}"
        cat "$log"
        exit 1
    fi
    echo "=== Stop by ${label}: PASS ==="
}

echo ""
echo "=== Stop by SIGHUP (terminal or SSH session gone) ==="
start_ks_client "${WORK_DIR}/client_hup.log"
expect_clean_stop "SIGHUP" "${WORK_DIR}/client_hup.log" 'kill -HUP "$CLIENT_PID"'

echo ""
echo "=== SIGHUP under nohup does not stop the client ==="
start_ks_client "${WORK_DIR}/client_nohup.log" nohup
# The final kill fails, and so does the case, if SIGHUP already stopped it.
expect_clean_stop "SIGTERM after an ignored SIGHUP" "${WORK_DIR}/client_nohup.log" \
    'kill -HUP "$CLIENT_PID"; sleep 1; kill "$CLIENT_PID" || rc=1'

echo ""
echo "=== Stop by SIGTERM after the log reader is gone (mqvpn | tee) ==="
mkfifo "${WORK_DIR}/log.fifo"
cat "${WORK_DIR}/log.fifo" > "${WORK_DIR}/client_pipe.log" &
LOG_READER_PID=$!
start_ks_client "${WORK_DIR}/log.fifo"
expect_clean_stop "SIGTERM with a dead log pipe" "${WORK_DIR}/client_pipe.log" \
    'kill "$LOG_READER_PID"; wait "$LOG_READER_PID" 2>/dev/null || true; kill "$CLIENT_PID"'

echo ""
echo "=== A killed client's kill switch is removed by the next client ==="
# SIGKILL leaves the rules in place (the host stays blocked, as it should).
# The next client has another pid; it must take the old rules away, or they
# outlive it and block the host after a clean exit.
start_ks_client "${WORK_DIR}/client_killed.log"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ip netns exec vpn-client ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1 && break
    sleep 1
done
kill -9 "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true
CLIENT_PID=""
if [ -z "$(ks_rules)" ]; then
    echo "=== Killed client: FAIL — SIGKILL left no kill switch rule to recover ==="
    cat "${WORK_DIR}/client_killed.log"
    exit 1
fi
start_ks_client "${WORK_DIR}/client_after_kill.log"
expect_clean_stop "SIGTERM after a killed client" "${WORK_DIR}/client_after_kill.log" \
    'kill "$CLIENT_PID"'
if ! grep -q "was left by a client that is gone" "${WORK_DIR}/client_after_kill.log"; then
    echo "=== Killed client: FAIL — the next client did not report the leftover ==="
    cat "${WORK_DIR}/client_after_kill.log"
    exit 1
fi

echo ""
echo "=== A running client's kill switch survives another client starting ==="
start_ks_client "${WORK_DIR}/client_live.log"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ip netns exec vpn-client ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1 && break
    sleep 1
done
# No server on this port, and the running kill switch drops the attempt.
# Started under another name: the running client is recognised by its pid,
# not by what the two binaries are called.
ln -s "$MQVPN" "${WORK_DIR}/mqvpn-other"
ip netns exec vpn-client "${WORK_DIR}/mqvpn-other" --mode client --server "${SERVER_ADDR}:4499" \
    --auth-key "$PSK" --insecure --log-level debug > "${WORK_DIR}/client_other.log" 2>&1 &
OTHER_PID=$!
sleep 2
stop_and_check_sanitizer "$OTHER_PID" "second client" "${WORK_DIR}/client_other.log"
if [ "$(ks_rules | awk -v c=":MQVPN-KS-${CLIENT_PID}" '$1 == c' | wc -l)" -ne 2 ] ||
        ip netns exec vpn-client ping -c 1 -W 1 192.168.100.2 >/dev/null 2>&1 ||
        ! grep -q "kill switch MQVPN-KS-${CLIENT_PID} is kept, pid ${CLIENT_PID} is running" \
            "${WORK_DIR}/client_other.log"; then
    echo "=== Running client: FAIL — its kill switch was touched or not reported ==="
    ks_rules
    cat "${WORK_DIR}/client_other.log"
    exit 1
fi
expect_clean_stop "SIGTERM after another client started" "${WORK_DIR}/client_live.log" \
    'kill "$CLIENT_PID"'

echo ""
echo "=== Starting VPN client with --kill-switch --no-reconnect ==="
start_ks_client "${WORK_DIR}/client.log"
sleep 3

if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    echo "=== FAIL: Client process died ==="
    cat "${WORK_DIR}/client.log"
    exit 1
fi
echo "Client running (PID $CLIENT_PID)"

echo ""
echo "=== Test 1: Tunnel works (ping through NAT) ==="
if ip netns exec vpn-client ping -c 3 -W 2 172.16.0.2; then
    echo ""
    echo "=== Test 1 (Tunnel works): PASS ==="
else
    echo ""
    echo "=== Test 1 (Tunnel works): FAIL ==="
    echo "--- Client log ---"
    cat "${WORK_DIR}/client.log"
    exit 1
fi

echo ""
echo "=== Test 2: Kill switch iptables rules exist ==="
KS_RULES=$(ip netns exec vpn-client iptables -L OUTPUT -v -n 2>/dev/null | grep "mqvpn-ks:" || true)
if [ -z "$KS_RULES" ]; then
    echo "=== Test 2 (Kill switch rules exist): FAIL ==="
    echo "--- iptables OUTPUT ---"
    ip netns exec vpn-client iptables -L OUTPUT -v -n 2>/dev/null
    exit 1
fi
echo "Kill switch rules found:"
echo "$KS_RULES"
echo ""
echo "=== Test 2 (Kill switch rules exist): PASS ==="

echo ""
echo "=== Test 3: Kill server, verify traffic is blocked ==="
stop_server
echo "Server killed. Waiting for client to detect disconnect..."
sleep 5

# With --no-reconnect the client exits once it notices the server is gone, and
# a clean exit removes the kill switch rules. If it is still running, traffic
# must be blocked. The block while a client keeps reconnecting is Test 5.
if kill -0 "$CLIENT_PID" 2>/dev/null; then
    echo "Client still running — checking kill switch blocks traffic"
    if ip netns exec vpn-client ping -c 1 -W 2 172.16.0.2 >/dev/null 2>&1; then
        echo "=== Test 3 (Traffic blocked): FAIL — ping succeeded (leak!) ==="
        exit 1
    else
        echo "OK: ping to external blocked by kill switch"
    fi
    # Also verify underlay to server is blocked (except VPN port)
    if ip netns exec vpn-client ping -c 1 -W 2 192.168.100.2 >/dev/null 2>&1; then
        echo "=== Test 3 (Traffic blocked): FAIL — underlay ping succeeded (leak!) ==="
        exit 1
    else
        echo "OK: underlay ping also blocked"
    fi
    echo ""
    echo "=== Test 3 (Traffic blocked): PASS ==="

    # Stop client for cleanup test
    kill "$CLIENT_PID" 2>/dev/null || true
    wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
else
    check_closed_exit "$CLIENT_PID" "client" "${WORK_DIR}/client.log" || exit 1
    CLIENT_PID=""
    echo "Client exited (--no-reconnect mode, expected)"
    echo "=== Test 3 (Client exit): PASS ==="
fi

echo ""
echo "=== Test 4: Kill switch rules cleaned up after exit ==="
REMAINING=$(ks_rules)
if [ -n "$REMAINING" ]; then
    echo "=== Test 4 (Rules cleaned up): FAIL — rules still present ==="
    echo "$REMAINING"
    exit 1
fi
echo "OK: no kill switch rules remaining"
echo ""
echo "=== Test 4 (Rules cleaned up): PASS ==="

# The tunnel being down is when the kill switch matters: while the client
# connects for the first time and while it reconnects, nothing may leave in
# the clear. The clear-traffic probe is a ping to the server's underlay
# address over IPv4 and over IPv6; only the tunnel's own UDP may reach it.
expect_clear_blocked() {
    if [ -z "$(ks_rules)" ]; then
        echo "=== Test 5 ($1): FAIL — no kill switch rule ==="
        cat "${WORK_DIR}/client_down.log"
        exit 1
    fi
    if ip netns exec vpn-client ping -c 1 -W 1 192.168.100.2 >/dev/null 2>&1 ||
            ip netns exec vpn-client ping -6 -c 1 -W 1 fd00:77::2 >/dev/null 2>&1; then
        echo "=== Test 5 ($1): FAIL — clear traffic left the host ==="
        ks_rules
        ip netns exec vpn-client ip6tables -S OUTPUT
        exit 1
    fi
    echo "OK: clear traffic blocked $1"
}

wait_tunnel() {
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        ip netns exec vpn-client ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1 && return 0
        sleep 1
    done
    echo "=== FAIL ($1) — tunnel did not come up ==="
    cat "${2:-${WORK_DIR}/client_down.log}"
    exit 1
}

echo ""
echo "=== Test 5: Blocked while the tunnel is down (connecting, reconnecting) ==="
# A host firewall that accepts outgoing connections further down OUTPUT (ufw
# does) must not let traffic past the kill switch.
for ipt in iptables ip6tables; do
    ip netns exec vpn-client "$ipt" -A OUTPUT -m conntrack \
        --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
done
# The server is still down from Test 3.
KS_CLIENT_RECONNECT=" " start_ks_client "${WORK_DIR}/client_down.log"
for _ in $(seq 1 50); do
    grep -q "kill switch enabled" "${WORK_DIR}/client_down.log" && break
    sleep 0.2
done
if ! grep -q "kill switch enabled" "${WORK_DIR}/client_down.log" ||
        ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    echo "=== Test 5: FAIL — client did not set up the kill switch ==="
    cat "${WORK_DIR}/client_down.log"
    exit 1
fi
expect_clear_blocked "before the first connection"

start_server "$PSK"
wait_tunnel "first connection"
expect_clear_blocked "with the tunnel up"

# A server that restarts with another key resets the connection and then
# refuses the client: it stays in its reconnect loop.
stop_server
start_server "not-the-clients-key"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ip netns exec vpn-client ping -c 1 -W 1 172.16.0.2 >/dev/null 2>&1 || true
    grep -q "ESTABLISHED → RECONNECTING" "${WORK_DIR}/client_down.log" && break
    sleep 1
done
if ! grep -q "ESTABLISHED → RECONNECTING" "${WORK_DIR}/client_down.log"; then
    echo "=== Test 5: FAIL — client never started reconnecting ==="
    cat "${WORK_DIR}/client_down.log"
    exit 1
fi
expect_clear_blocked "while reconnecting"
sleep 3
expect_clear_blocked "while reconnecting (later attempt)"

stop_server
start_server "$PSK"
wait_tunnel "reconnection"
expect_clear_blocked "after reconnecting"
expect_clean_stop "SIGTERM after a reconnection" "${WORK_DIR}/client_down.log" \
    'kill "$CLIENT_PID"'
echo ""
echo "=== Test 5 (Blocked while the tunnel is down): PASS ==="

echo ""
echo "=== Test 6: IPv6 server, neighbour discovery passes the kill switch ==="
# The client has to find the server's link-layer address with the block
# already in place, and keep that neighbour entry alive afterwards.
stop_server
SERVER_ADDR="[fd00:77::2]"
start_server "$PSK"
ip netns exec vpn-client ip -6 neigh flush all
start_ks_client "${WORK_DIR}/client_down.log"
wait_tunnel "IPv6 server"
sleep 20
if ! ip netns exec vpn-client ping -c 1 -W 2 172.16.0.2 >/dev/null 2>&1; then
    echo "=== Test 6: FAIL — tunnel to the IPv6 server did not stay up ==="
    ip netns exec vpn-client ip -6 neigh
    cat "${WORK_DIR}/client_down.log"
    exit 1
fi
expect_clear_blocked "with an IPv6 server"
expect_clean_stop "SIGTERM with an IPv6 server" "${WORK_DIR}/client_down.log" \
    'kill "$CLIENT_PID"'
for ipt in iptables ip6tables; do
    ip netns exec vpn-client "$ipt" -D OUTPUT -m conntrack \
        --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
done
echo ""
echo "=== Test 6 (IPv6 server): PASS ==="

echo ""
echo "=== Test 7: Kill switch rules that cannot be removed are reported ==="
# An iptables that refuses to remove anything while the flag file exists.
mkdir "${WORK_DIR}/shim"
cat > "${WORK_DIR}/shim/iptables" <<SHIM
#!/bin/sh
if [ -e "${WORK_DIR}/ks-fail" ]; then
    case " \$* " in *" -D "*|*" -F "*|*" -X "*) exit 4 ;; esac
fi
exec "$(command -v iptables)" "\$@"
SHIM
chmod +x "${WORK_DIR}/shim/iptables"
start_ks_client "${WORK_DIR}/client_stuck.log" "env PATH=${WORK_DIR}/shim:${PATH}"
wait_tunnel "rules that cannot be removed" "${WORK_DIR}/client_stuck.log"
touch "${WORK_DIR}/ks-fail"
rc=0
kill "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || rc=$?
CLIENT_PID=""
rm "${WORK_DIR}/ks-fail"
if [ "$rc" -ne 1 ] || [ -z "$(ks_rules)" ] ||
        ! grep -q "kill switch rules could not be removed" "${WORK_DIR}/client_stuck.log" ||
        ! grep -q "exiting: cleanup failed" "${WORK_DIR}/client_stuck.log" ||
        grep -q "kill switch rules removed" "${WORK_DIR}/client_stuck.log" ||
        grep -qE "$_SANITIZER_RE" "${WORK_DIR}/client_stuck.log"; then
    echo "=== Test 7: FAIL — exit code ${rc}, rules left: ==="
    ks_rules
    cat "${WORK_DIR}/client_stuck.log"
    exit 1
fi
echo ""
echo "=== Test 7 (Rules that cannot be removed are reported): PASS ==="
