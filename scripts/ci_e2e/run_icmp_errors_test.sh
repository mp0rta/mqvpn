#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_icmp_errors_test.sh — E2E test for the ICMP errors mqvpn sends itself.
#
# client C == tunnel == server S -- host E, IPv4 and IPv6 in the tunnel. The
# TUN MTU is raised to 1500 on both ends, so a full-size packet reaches mqvpn
# and mqvpn (not a kernel) answers it with Fragmentation Needed / Packet Too
# Big. For each family:
#   1. alone, an oversize DF packet draws that error from the client (C -> E)
#      and from the server (E -> C);
#   2. while E sends 100 packets/s that expire at the client, a TCP upload
#      from C, which needs the client's Packet Too Big, completes, and DF
#      probes from C each draw one;
#   3. while C sends 100 TTL-1 packets/s, a TCP upload from E, which needs
#      the server's Packet Too Big, completes, and DF probes from E each
#      draw one;
#   4. the Time Exceeded those floods draw stays within the rate limit.
# mqvpn's own errors are counted where it writes them: tcpdump on mqvpn0.
#
# Usage: sudo ./run_icmp_errors_test.sh [path-to-mqvpn] [--log-level LEVEL]

set -e

source "$(dirname "$0")/sanitizer_check.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN=""
LOG_LEVEL="info"

while [ $# -gt 0 ]; do
    case "$1" in
        --log-level) LOG_LEVEL="$2"; shift 2 ;;
        *) [ -z "$MQVPN" ] && MQVPN="$1"; shift ;;
    esac
done

MQVPN="${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}"

if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
for tool in tcpdump python3 ss; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: $tool not found"
        exit 1
    fi
done

MQVPN="$(realpath "$MQVPN")"
WORK_DIR="$(mktemp -d)"

NS_C="vpn-client-ie"
NS_S="vpn-server-ie"
NS_E="vpn-host-ie"
C="ip netns exec $NS_C"
S="ip netns exec $NS_S"
E="ip netns exec $NS_E"
CLIENT4=10.0.0.2
CLIENT6=fd00:abcd::2
HOST4=172.16.0.2
HOST6=fd00:172::2
PORT=5201
TCP_BYTES=300000
# A transfer that gets its Packet Too Big at once takes well under 0.5 s;
# one that has to wait for it backs off (0.2 + 0.4 + 0.8 + 1.6 s) past 2 s.
TCP_LIMIT=2
PROBES=20    # oversize DF pings at 5/s during a flood
PROBES_MIN=18
RATE=10 # Time Exceeded per second per end (MQVPN_PTB_RATE_LIMIT)

SERVER_PID=""
CLIENT_PID=""
CAP_PIDS=""
FLOOD_PID=""
SINK_PIDS=""
SANITIZER_FAIL=0
FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    kill $FLOOD_PID $CAP_PIDS $SINK_PIDS 2>/dev/null || true
    stop_and_check_sanitizer "$CLIENT_PID" "client" \
        "${WORK_DIR}/client.log" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" \
        "${WORK_DIR}/server.log" || SANITIZER_FAIL=1
    sleep 1
    for ns in "$NS_C" "$NS_S" "$NS_E"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    if [ -n "${MQVPN_E2E_LOG_DIR:-}" ]; then
        mkdir -p "$MQVPN_E2E_LOG_DIR"
        cp "${WORK_DIR}/client.log" "${MQVPN_E2E_LOG_DIR}/icmp-errors-client.log" 2>/dev/null || true
        cp "${WORK_DIR}/server.log" "${MQVPN_E2E_LOG_DIR}/icmp-errors-server.log" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
}
trap cleanup EXIT

for ns in "$NS_C" "$NS_S" "$NS_E"; do
    ip netns del "$ns" 2>/dev/null || true
done

PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-icmp-test" 2>/dev/null

for ns in "$NS_C" "$NS_S" "$NS_E"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ip link add ie-c0 type veth peer name ie-s0
ip link set ie-c0 netns "$NS_C"
ip link set ie-s0 netns "$NS_S"
ip link add ie-s1 type veth peer name ie-e0
ip link set ie-s1 netns "$NS_S"
ip link set ie-e0 netns "$NS_E"
$C ip addr add 192.168.110.1/24 dev ie-c0
$S ip addr add 192.168.110.2/24 dev ie-s0
$S ip addr add 172.16.0.1/24 dev ie-s1
$S ip -6 addr add fd00:172::1/64 dev ie-s1 nodad
$E ip addr add "${HOST4}/24" dev ie-e0
$E ip -6 addr add "${HOST6}/64" dev ie-e0 nodad
$C ip link set ie-c0 up
$S ip link set ie-s0 up
$S ip link set ie-s1 up
$E ip link set ie-e0 up
$E ip route add 10.0.0.0/24 via 172.16.0.1
$E ip -6 route add fd00:abcd::/112 via fd00:172::1
$S sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

$S "$MQVPN" \
    --mode server \
    --listen 192.168.110.2:4433 \
    --subnet 10.0.0.0/24 \
    --subnet6 fd00:abcd::/112 \
    --cert "${WORK_DIR}/server.crt" \
    --key "${WORK_DIR}/server.key" \
    --auth-key "$PSK" \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 50); do
    $S ss -lun "sport = :4433" | grep -q 4433 && break
    sleep 0.1
done

$C "$MQVPN" \
    --mode client \
    --server 192.168.110.2:4433 \
    --auth-key "$PSK" \
    --insecure \
    --log-level "$LOG_LEVEL" >"${WORK_DIR}/client.log" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 60); do
    $C ip addr show mqvpn0 2>/dev/null | grep -q "inet6 ${CLIENT6}" && break
    sleep 0.25
done
$C ip route replace "${HOST4}/32" dev mqvpn0
$C ip -6 route replace "${HOST6}/128" dev mqvpn0
up=0
for _ in $(seq 20); do
    if $C ping -c 1 -W 1 "$HOST4" >/dev/null 2>&1 && $C ping -6 -c 1 -W 1 "$HOST6" >/dev/null 2>&1; then
        up=1
        break
    fi
    sleep 0.25
done
if [ "$up" -ne 1 ]; then
    echo "FAIL: tunnel did not come up"
    tail -5 "${WORK_DIR}/client.log" "${WORK_DIR}/server.log"
    exit 1
fi
echo "PASS: tunnel up, IPv4 and IPv6"

# full-size packets must reach mqvpn so that it, not the kernel, answers
$C ip link set mqvpn0 mtu 1500
$S ip link set mqvpn0 mtu 1500

# ── helpers ──

# TCP sink: reads each connection to EOF and answers the byte count
SINK_PY='
import socket, sys, threading
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(8)
def serve(c):
    n = 0
    while True:
        b = c.recv(65536)
        if not b:
            break
        n += len(b)
    c.sendall(str(n).encode())
    c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
'
# TCP upload of N bytes; prints the seconds it took, fails past the limit
UPLOAD_PY='
import socket, sys, time
addr, port, n, limit = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(limit)
t0 = time.time()
try:
    s.connect((addr, port))
    s.sendall(b"x" * n)
    s.shutdown(socket.SHUT_WR)
    got = s.recv(64)
except OSError as e:
    print("not done after %.1f s (%s)" % (time.time() - t0, e))
    sys.exit(1)
took = time.time() - t0
print("%.2f s, %s bytes acknowledged" % (took, got.decode()))
sys.exit(0 if got == str(n).encode() and took <= limit else 1)
'
for sink in "$NS_E $HOST4" "$NS_E $HOST6" "$NS_C $CLIENT4" "$NS_C $CLIENT6"; do
    set -- $sink
    ip netns exec "$1" python3 -c "$SINK_PY" "$2" "$PORT" &
    SINK_PIDS="$SINK_PIDS $!"
done
for ns in "$NS_E" "$NS_C"; do
    for _ in $(seq 50); do
        [ "$(ip netns exec "$ns" ss -ltnH "sport = :$PORT" | wc -l)" -ge 2 ] && break
        sleep 0.1
    done
done

# forget learnt path MTUs, so the next transfer needs Packet Too Big again
flush_pmtu() {
    local ns
    for ns in "$NS_C" "$NS_E"; do
        ip netns exec "$ns" ip route flush cache
        ip netns exec "$ns" ip -6 route flush cache
    done
}

# capture what mqvpn writes into each TUN (inbound on mqvpn0) until cap_stop
cap_start() {
    local ns
    CAP_PIDS=""
    for ns in "$NS_C" "$NS_S"; do
        # -Z root: Ubuntu's tcpdump otherwise drops to its own user, which
        # cannot write into WORK_DIR; the .pcap suffix is what its AppArmor
        # profile allows it to write
        ip netns exec "$ns" tcpdump -Z root -U -n -i mqvpn0 -Q in \
            -w "${WORK_DIR}/${ns}.pcap" 'icmp or icmp6' 2>"${WORK_DIR}/${ns}.tcpdump" &
        CAP_PIDS="$CAP_PIDS $!"
    done
    for ns in "$NS_C" "$NS_S"; do
        for _ in $(seq 50); do
            grep -q "listening on" "${WORK_DIR}/${ns}.tcpdump" && break
            sleep 0.1
        done
    done
}

cap_stop() {
    kill -INT $CAP_PIDS 2>/dev/null || true
    wait $CAP_PIDS 2>/dev/null || true
    CAP_PIDS=""
}

# cap_count <ns> <filter>: packets so far in that namespace's capture
cap_count() {
    tcpdump -n -r "${WORK_DIR}/${1}.pcap" "$2" 2>/dev/null | wc -l
}

# BPF filters for mqvpn's errors (ICMPv6 directly after the IPv6 header)
ptb_filter() {
    if [ "$1" = 4 ]; then
        echo "icmp[0] == 3 and icmp[1] == 4"
    else
        echo "icmp6 and ip6[40] == 2"
    fi
}
te_filter() { # <family> <source>
    if [ "$1" = 4 ]; then
        echo "src $2 and icmp[0] == 11"
    else
        echo "src $2 and icmp6 and ip6[40] == 3"
    fi
}

# probes <family> <ns> <dst> <count> [interval]: DF pings of 1500 bytes
# that ignore the learnt path MTU; prints how many drew Frag Needed / PTB
probes() {
    local size=1472 out
    if [ "$1" = 6 ]; then size=1452; fi
    out=$(ip netns exec "$2" ping -"$1" -n -M probe -s "$size" -c "$4" -i "${5:-0.2}" -W 1 "$3" 2>&1 || true)
    grep -cE "Frag needed|Packet too big" <<<"$out" || true
}

# flood_start <ns> <ttl> <dst> <family>: 100 pings/s with that TTL
flood_start() {
    ip netns exec "$1" ping -"$4" -q -n -i 0.01 -t "$2" "$3" >/dev/null 2>&1 &
    FLOOD_PID=$!
    FLOOD_T0=$(date +%s.%N)
}

flood_stop() {
    kill -INT "$FLOOD_PID" 2>/dev/null || true
    wait "$FLOOD_PID" 2>/dev/null || true
    FLOOD_PID=""
    FLOOD_SECS=$(echo "$(date +%s.%N) $FLOOD_T0" | awk '{ printf "%d", $1 - $2 }')
}

# wait_count <ns> <filter> <min>: poll the capture until it holds <min>
wait_count() {
    local n=0
    for _ in $(seq 50); do
        n=$(cap_count "$1" "$2")
        if [ "$n" -ge "$3" ]; then
            return 0
        fi
        sleep 0.1
    done
    echo "  (saw $n of $3)"
    return 1
}

check() { # <description> <ok: 0/1> <values>
    if [ "$2" -eq 1 ]; then
        echo "PASS: $1 ($3)"
    else
        echo "FAIL: $1 ($3)"
        FAIL=1
    fi
}

for fam in 4 6; do
    if [ "$fam" = 4 ]; then
        host=$HOST4 client=$CLIENT4 srv_tun=10.0.0.1
    else
        host=$HOST6 client=$CLIENT6 srv_tun=fd00:abcd::1
    fi
    ptb=$(ptb_filter "$fam")

    # ── 1. alone, each end answers an oversize packet itself ──
    flush_pmtu
    cap_start
    probes "$fam" "$NS_C" "$host" 3 >/dev/null
    probes "$fam" "$NS_E" "$client" 3 >/dev/null
    wait_count "$NS_C" "$ptb" 1 || true
    wait_count "$NS_S" "$ptb" 1 || true
    cap_stop
    n_cli=$(cap_count "$NS_C" "$ptb")
    n_svr=$(cap_count "$NS_S" "$ptb")
    check "IPv$fam: the client answers an oversize packet from C with its own error" \
        "$([ "$n_cli" -ge 1 ] && echo 1 || echo 0)" "$n_cli sent for 3 probes"
    check "IPv$fam: the server answers an oversize packet from E with its own error" \
        "$([ "$n_svr" -ge 1 ] && echo 1 || echo 0)" "$n_svr sent for 3 probes"

    # ── 2. packets expiring at the client do not starve its Packet Too Big ──
    cap_start
    flood_start "$NS_E" 3 "$client" "$fam" # E 3 -> S kernel 2 -> server 1
    te=$(te_filter "$fam" "$client")
    if ! wait_count "$NS_C" "$te" 1; then
        echo "FAIL: IPv$fam: the client sent no Time Exceeded for the flood"
        FAIL=1
    fi
    # probes first: the upload's own errors (one per segment in flight) may
    # use the Packet Too Big tokens of the current second
    n=$(probes "$fam" "$NS_C" "$host" "$PROBES")
    check "IPv$fam: client probes answered during the flood" \
        "$([ "$n" -ge "$PROBES_MIN" ] && echo 1 || echo 0)" "$n of $PROBES, need $PROBES_MIN"
    flush_pmtu
    out=$($C python3 -c "$UPLOAD_PY" "$host" "$PORT" "$TCP_BYTES" "$TCP_LIMIT" 2>&1) && ok=1 || ok=0
    check "IPv$fam: TCP upload from C during the flood (limit ${TCP_LIMIT} s)" "$ok" "$out"
    flood_stop
    cap_stop
    n=$(cap_count "$NS_C" "$te")
    max=$((RATE * (FLOOD_SECS + 2)))
    check "IPv$fam: the client's Time Exceeded stays rate-limited" \
        "$([ "$n" -ge "$RATE" ] && [ "$n" -le "$max" ] && echo 1 || echo 0)" \
        "$n in ${FLOOD_SECS} s of 100/s, allowed ${RATE}..${max}"

    # ── 3. TTL-1 packets from the client do not starve the server's ──
    cap_start
    flood_start "$NS_C" 1 "$host" "$fam"
    te=$(te_filter "$fam" "$srv_tun")
    if ! wait_count "$NS_C" "$te" 1; then
        echo "FAIL: IPv$fam: the server sent no Time Exceeded for the flood"
        FAIL=1
    fi
    n=$(probes "$fam" "$NS_E" "$client" "$PROBES")
    check "IPv$fam: server probes answered during the flood" \
        "$([ "$n" -ge "$PROBES_MIN" ] && echo 1 || echo 0)" "$n of $PROBES, need $PROBES_MIN"
    flush_pmtu
    out=$($E python3 -c "$UPLOAD_PY" "$client" "$PORT" "$TCP_BYTES" "$TCP_LIMIT" 2>&1) && ok=1 || ok=0
    check "IPv$fam: TCP upload from E during the flood (limit ${TCP_LIMIT} s)" "$ok" "$out"
    flood_stop
    cap_stop
    n=$(cap_count "$NS_C" "$te")
    max=$((RATE * (FLOOD_SECS + 2)))
    check "IPv$fam: the server's Time Exceeded stays rate-limited" \
        "$([ "$n" -ge "$RATE" ] && [ "$n" -le "$max" ] && echo 1 || echo 0)" \
        "$n in ${FLOOD_SECS} s of 100/s, allowed ${RATE}..${max}"
done

if [ "$FAIL" -ne 0 ]; then
    echo "=== ICMP errors test FAILED ==="
    exit 1
fi
echo "=== ICMP errors test PASSED ==="
