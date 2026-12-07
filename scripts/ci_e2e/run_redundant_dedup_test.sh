#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_redundant_dedup_test.sh — E2E netns coverage for redundant-mode dedup.
#
# In redundant mode the client sends every uplink packet on both paths. With
# dedup (RFC 9484 Context ID 4, a 32-bit sequence number) the server forwards
# the first copy and drops the rest. Every scenario sends numbered UDP packets
# (seqgen.py) client -> server through the tunnel and judges by what the
# receiver behind the server counted: received / missing / duplicate. Log
# markers are extra assertions, never the only one.
#
# Scenarios (2 paths, delays 5 ms / 20 ms unless noted):
#   1. off        client RedundantDedup = false: copies reach the receiver
#                 (duplicate > 0); missing is kept as miss_off.
#   2. on         defaults: both logs carry the negotiation markers,
#                 duplicate == 0, missing <= miss_off + 2, and the server's
#                 get_status shows dedup_dropped > 0.
#   3. server_off server RedundantDedup = false: the client logs "server did not
#                 accept mqvpn-dedup", the tunnel works, duplicate > 0.
#   4. stress     delays 5 ms / 120 ms, 0.5% loss on the fast path only, a high
#                 packet rate for 10 s; run with dedup off and on, same traffic
#                 and netem. On: duplicate == 0 and missing no more than 0.1% of
#                 the count above the off arm.
#   5. ipv6_mtu   IPv6 inside the tunnel with PathMTU 1378 (the smallest an IPv6
#                 tunnel accepts; datagram capacity 1280, below the 1284 dedup
#                 needs): the tunnel stays up, the client's TUN MTU is 1280,
#                 it logs "dedup off for this connection" once, duplicate > 0 and the server drops nothing.
#   6. pause      both paths rate-limited (P6_RATE_MBIT each) and a UDP load
#                 (iperf3, P6_LOAD_MBIT) above one path but below both: the
#                 client stops copying, and its management endpoint (mqvpnctl)
#                 reports multipath.redundant_paused true and the
#                 multipath.redundant_paused event; once the load stops, false
#                 and multipath.redundant_resumed. Prints the time to each.
#                 Opt-in (MQVPN_E2E_PAUSE=1), not in CI: over 20 local runs
#                 (sanitizer build) the time to the pause ranged from 3 s to 94 s.
#
# MQVPN_E2E_SKIP_PHASES="2 4" skips scenarios by number.
#
# Scenario 4's load is tunable; the defaults are the target (see S4_* below):
#   S4_PPS (20000)  S4_SECS (10)  S4_SIZE (100)  S4_DELAY_FAST_MS (5)
#   S4_DELAY_SLOW_MS (120)  S4_LOSS_PCT (0.5)
#   S4_MIN_PCT (50, lowest achieved sender rate, percent of S4_PPS)
#
# REQUIRES: root, python3, jq, nc; scenario 6 also iperf3 and mqvpnctl next to
# the mqvpn binary.
# Run manually:
#   sudo bash scripts/ci_e2e/run_redundant_dedup_test.sh [path/to/mqvpn]
# Exit code: 0 if all scenarios pass and no sanitizer error fired, 1 otherwise.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/sanitizer_check.sh"
source "${SCRIPT_DIR}/../../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}}"
SEQGEN="${SCRIPT_DIR}/seqgen.py"
LOG_DIR="$(mktemp -d)"
CTRL_PORT=9099
UDP_PORT=5305
SUBNET6="fd00:abcd::/112"
SERVER_TUN6="fd00:abcd::1"
SANITIZER_FAIL=0

# A shorter S4_SECS narrows the 0.1% slack (the loss in both arms is a roughly
# fixed amount at start-up), so short runs are expected to fail.
S4_PPS="${S4_PPS:-20000}"
S4_SECS="${S4_SECS:-10}"
S4_SIZE="${S4_SIZE:-100}"
S4_DELAY_FAST_MS="${S4_DELAY_FAST_MS:-5}"
S4_DELAY_SLOW_MS="${S4_DELAY_SLOW_MS:-120}"
S4_LOSS_PCT="${S4_LOSS_PCT:-0.5}"
# Floor for the sender's achieved rate, in percent of S4_PPS. Low on purpose: the scenario
# is about a delay gap far smaller than the window, which a slower sender keeps, while a
# tight floor on a shared sanitizer runner would only add flakes.
S4_MIN_PCT="${S4_MIN_PCT:-50}"
SKIP_PHASES=" ${MQVPN_E2E_SKIP_PHASES:-} "
[[ "${MQVPN_E2E_PAUSE:-0}" == 1 ]] || SKIP_PHASES+="6 "
P6_RATE_MBIT="${P6_RATE_MBIT:-10}"
P6_LOAD_MBIT="${P6_LOAD_MBIT:-15}"
P6_NETEM="${P6_NETEM:-limit 100}"
# Wait limits for scenario 6. Resume: about 3x the longest measured (4.1 s).
# Pause: above the longest measured (94 s) but not 3x it, which is why the
# scenario is opt-in; the load (iperf3 -t 120) runs at most this long.
P6_PAUSE_SECS="${P6_PAUSE_SECS:-120}"
P6_RESUME_SECS="${P6_RESUME_SECS:-15}"

cleanup() {
    local _rc=$?
    bench_cleanup
    if (( _rc != 0 || SANITIZER_FAIL != 0 )); then
        echo "Logs preserved at: $LOG_DIR" >&2
    else
        rm -rf "$LOG_DIR"
    fi
    if (( SANITIZER_FAIL != 0 )); then
        echo "FAIL: sanitizer errors detected" >&2
        exit 1
    fi
}
trap cleanup EXIT
echo "Logs: $LOG_DIR"

# --- Preflight ---

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (sudo)" >&2
    exit 2
fi
for _tool in python3 jq nc openssl; do
    if ! command -v "$_tool" >/dev/null 2>&1; then
        echo "ERROR: $_tool not on PATH" >&2
        exit 2
    fi
done
if [[ -z "$MQVPN" || ! -x "$MQVPN" ]]; then
    echo "ERROR: mqvpn binary not found (pass path as argv[1] or set MQVPN env)" >&2
    exit 2
fi
bench_check_deps

PASS=0
FAIL=0

PSK="$("$MQVPN" --genkey 2>/dev/null)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${LOG_DIR}/server.key" -out "${LOG_DIR}/server.crt" \
    -days 1 -nodes -subj "/CN=mqvpn-dedup-e2e" 2>/dev/null

# --- Helpers ---

wait_for() {
    local secs="$1"; shift
    local deadline=$(( $(date +%s) + secs ))
    while (( $(date +%s) < deadline )); do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# Same netem on both ends of one path slot's veth pair.
apply_path_netem() {
    local idx="$1" netem="$2"
    local vc vs
    vc="$(bench_path_veth_client "$idx")"
    vs="$(bench_path_veth_server "$idx")"
    ip netns exec "$NS_CLIENT" tc qdisc del dev "$vc" root 2>/dev/null || true
    ip netns exec "$NS_SERVER" tc qdisc del dev "$vs" root 2>/dev/null || true
    ip netns exec "$NS_CLIENT" tc qdisc add dev "$vc" root netem ${netem} || return 1
    ip netns exec "$NS_SERVER" tc qdisc add dev "$vs" root netem ${netem} || return 1
}

# value of key=<n> in a seqgen result line
kv() {
    local line="$1" key="$2"
    if [[ "$line" =~ ${key}=([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "-1"
    fi
}

# Sum of a per-client numeric field of the server's get_status.
server_stat() {
    local field="$1" resp
    resp=$(bench_query_control "$CTRL_PORT" get_status) || return 1
    jq -er "[.clients[].${field}] | add" <<<"$resp"
}

# setup_tunnel <tag> <netem_a> <netem_b> <server_ini_body> <client_ini_body> [v6]
# Fresh netns pair, server and client from INI files, both paths active.
# Sets SLOG and CLOG.
setup_tunnel() {
    local tag="$1" netem_a="$2" netem_b="$3" sbody="$4" cbody="$5" v6="${6:-}"
    local sini="${LOG_DIR}/${tag}_server.ini" cini="${LOG_DIR}/${tag}_client.ini"
    SLOG="${LOG_DIR}/${tag}_server.log"
    CLOG="${LOG_DIR}/${tag}_client.log"

    bench_cleanup
    bench_setup_netns
    if [[ -n "$netem_a" ]]; then
        apply_path_netem 0 "$netem_a" || return 1
        apply_path_netem 1 "$netem_b" || return 1
    fi
    printf '%s\n' "$sbody" >"$sini"
    printf '%s\n' "$cbody" >"$cini"

    local s6=()
    if [[ -n "$v6" ]]; then
        s6=(--subnet6 "$SUBNET6")
        ip netns exec "$NS_SERVER" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 || true
        ip netns exec "$NS_SERVER" sysctl -qw net.ipv6.conf.default.disable_ipv6=0 || true
    fi

    ip netns exec "$NS_SERVER" "$MQVPN" --mode server \
        --listen "0.0.0.0:${VPN_LISTEN_PORT}" --subnet 10.0.0.0/24 "${s6[@]}" \
        --cert "${LOG_DIR}/server.crt" --key "${LOG_DIR}/server.key" \
        --auth-key "$PSK" --log-level "$BENCH_LOG_LEVEL" \
        --control-port "$CTRL_PORT" --config "$sini" \
        >"$SLOG" 2>&1 &
    _BENCH_SERVER_PID=$!
    sleep 1
    if ! kill -0 "$_BENCH_SERVER_PID" 2>/dev/null; then
        echo "  ERROR: server failed to start; tail of $SLOG:" >&2
        tail -20 "$SLOG" >&2
        return 1
    fi

    ip netns exec "$NS_CLIENT" "$MQVPN" --mode client \
        --server "${IP_A_SERVER_ADDR}:${VPN_LISTEN_PORT}" \
        --auth-key "$PSK" --insecure \
        --path "$VETH_A0" --path "$VETH_B0" \
        --log-level "$BENCH_LOG_LEVEL" --config "$cini" \
        >"$CLOG" 2>&1 &
    _BENCH_CLIENT_PID=$!

    if ! wait_for 15 ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP"; then
        echo "  ERROR: tunnel never came up; tail of $CLOG:" >&2
        tail -30 "$CLOG" >&2
        return 1
    fi
    if [[ -n "$v6" ]] && ! wait_for 15 ip netns exec "$NS_CLIENT" ping -6 -c 1 -W 1 "$SERVER_TUN6"; then
        echo "  ERROR: IPv6 inside the tunnel never came up; tail of $CLOG:" >&2
        tail -30 "$CLOG" >&2
        return 1
    fi
    # Copies need both paths; sample nothing before the second one is up.
    if ! wait_for 15 grep -qE "activated:.*iface=${VETH_B0}" "$CLOG"; then
        echo "  ERROR: second path never activated; tail of $CLOG:" >&2
        tail -30 "$CLOG" >&2
        return 1
    fi
    return 0
}

# teardown_tunnel <desc>: stop both ends and check them for sanitizer errors.
teardown_tunnel() {
    local desc="$1"
    stop_and_check_sanitizer "$_BENCH_CLIENT_PID" "${desc} client" "$CLOG" \
        || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$_BENCH_SERVER_PID" "${desc} server" "$SLOG" \
        || SANITIZER_FAIL=1
    _BENCH_CLIENT_PID=""
    _BENCH_SERVER_PID=""
}

# send_numbered <tag> <dst> <count> <size> <pps>
# Receiver in the server namespace, sender in the client's. Sets R_RECV,
# R_MISS, R_DUP and R_ACHIEVED (the sender's own pps).
send_numbered() {
    local tag="$1" dst="$2" count="$3" size="$4" pps="$5"
    local out="${LOG_DIR}/${tag}_recv.out" err="${LOG_DIR}/${tag}_recv.err"
    local sent="${LOG_DIR}/${tag}_send.out"
    local v6=()
    if [[ "$dst" == *:* ]]; then v6=(--v6); fi
    # Twice the nominal duration covers a sender at the S4_MIN_PCT floor.
    local tmo=$(( 2 * count / pps + 60 ))

    ip netns exec "$NS_SERVER" python3 "$SEQGEN" recv --port "$UDP_PORT" \
        --count "$count" --bind "$dst" "${v6[@]}" --idle 3 --timeout "$tmo" >"$out" 2>"$err" &
    local rpid=$!
    if ! wait_for 10 grep -F "ready" "$err"; then
        echo "  ERROR: receiver never became ready"; cat "$err"
        kill "$rpid" 2>/dev/null || true
        return 1
    fi
    echo "  receiver: $(cat "$err")"
    ip netns exec "$NS_CLIENT" python3 "$SEQGEN" send --dst "$dst" --port "$UDP_PORT" \
        --count "$count" --size "$size" --pps "$pps" >"$sent" 2>&1
    local src=$?
    wait "$rpid"
    local rrc=$?
    if (( src != 0 )); then
        echo "  ERROR: sender exited with status $src: $(cat "$sent")"
        return 1
    fi
    if (( rrc != 0 )); then
        echo "  ERROR: receiver exited with status $rrc; stderr: $(cat "$err")"
        return 1
    fi
    local line
    line=$(cat "$out")
    echo "  sender:   $(cat "$sent")"
    echo "  receiver: $line"
    R_RECV=$(kv "$line" received)
    R_MISS=$(kv "$line" missing)
    R_DUP=$(kv "$line" duplicate)
    R_ACHIEVED=$(kv "$(cat "$sent")" achieved_pps)
    if (( R_RECV < 0 || R_MISS < 0 || R_DUP < 0 )); then
        echo "  ERROR: unparseable receiver output: '$line' (receiver stderr: $(cat "$err"))"
        return 1
    fi
    return 0
}

# expect_marker <file> <fixed string> <what>
expect_marker() {
    if ! grep -F "$2" "$1" >/dev/null; then
        echo "  FAIL: $3 log missing '$2'"
        return 1
    fi
    echo "  marker present in $3 log: '$2'"
    return 0
}

BASE_A="delay 5ms"
BASE_B="delay 20ms"
S_INI_DEFAULT=$'[Multipath]\nRedundantDedup = true'
C_INI_ON=$'[Multipath]\nRedundant = true'
C_INI_OFF=$'[Multipath]\nRedundant = true\nRedundantDedup = false'
COUNT_SMALL=5000
PPS_SMALL=1000
MISS_OFF=0

# --- Scenario 1: baseline, client dedup off ---

test_off() {
    local rc=0
    setup_tunnel off "$BASE_A" "$BASE_B" "$S_INI_DEFAULT" "$C_INI_OFF" || rc=1
    if (( rc == 0 )); then
        send_numbered off "$TUNNEL_SERVER_IP" "$COUNT_SMALL" 100 "$PPS_SMALL" || rc=1
    fi
    if (( rc == 0 )); then
        MISS_OFF=$R_MISS
        local dropped
        dropped=$(server_stat dedup_dropped) || dropped="unreadable"
        echo "  off: received=$R_RECV missing=$R_MISS duplicate=$R_DUP dedup_dropped=$dropped"
        if (( R_DUP <= 0 )); then
            echo "  FAIL: duplicate=$R_DUP with dedup off, expected > 0 (copies must reach the receiver)"
            rc=1
        fi
        if (( R_MISS > 2 )); then
            echo "  FAIL: missing=$R_MISS with dedup off, expected <= 2 (it is the bound for scenario 2)"
            rc=1
        fi
        if [[ "$dropped" != "0" ]]; then
            echo "  FAIL: dedup_dropped=$dropped with dedup off, expected 0"
            rc=1
        fi
    fi
    teardown_tunnel off
    return "$rc"
}

# --- Scenario 2: dedup on ---

test_on() {
    local rc=0
    setup_tunnel on "$BASE_A" "$BASE_B" "$S_INI_DEFAULT" "$C_INI_ON" || rc=1
    if (( rc == 0 )); then
        expect_marker "$SLOG" "client advertised mqvpn-dedup" server || rc=1
        expect_marker "$CLOG" "peer advertised mqvpn-dedup; redundant copies carry a sequence number" client || rc=1
        send_numbered on "$TUNNEL_SERVER_IP" "$COUNT_SMALL" 100 "$PPS_SMALL" || rc=1
        # Room for the header: dedup stays on, so the client must not claim otherwise.
        local off_lines
        off_lines=$(grep -c "dedup off for this connection" "$CLOG")
        if [[ "$off_lines" != "0" ]]; then
            echo "  FAIL: client log has $off_lines 'dedup off for this connection' lines, expected 0"
            rc=1
        fi
    fi
    if (( rc == 0 )); then
        local dropped too_old
        dropped=$(server_stat dedup_dropped) || dropped=-1
        too_old=$(server_stat dedup_too_old) || too_old=-1
        echo "  on: received=$R_RECV missing=$R_MISS duplicate=$R_DUP dedup_dropped=$dropped dedup_too_old=$too_old (miss_off=$MISS_OFF)"
        if (( R_DUP != 0 )); then
            echo "  FAIL: duplicate=$R_DUP with dedup on, expected 0"
            rc=1
        fi
        if (( R_MISS > MISS_OFF + 2 )); then
            echo "  FAIL: missing=$R_MISS exceeds miss_off+2=$(( MISS_OFF + 2 ))"
            rc=1
        fi
        if (( dropped <= 0 )); then
            echo "  FAIL: dedup_dropped=$dropped, expected > 0"
            rc=1
        fi
    fi
    teardown_tunnel on
    return "$rc"
}

# --- Scenario 3: server refuses dedup ---

test_server_off() {
    local rc=0
    setup_tunnel server_off "$BASE_A" "$BASE_B" $'[Multipath]\nRedundantDedup = false' "$C_INI_ON" || rc=1
    if (( rc == 0 )); then
        expect_marker "$CLOG" "server did not accept mqvpn-dedup; copies reach the application" client || rc=1
        send_numbered server_off "$TUNNEL_SERVER_IP" "$COUNT_SMALL" 100 "$PPS_SMALL" || rc=1
    fi
    if (( rc == 0 )); then
        local dropped
        dropped=$(server_stat dedup_dropped) || dropped="unreadable"
        echo "  server_off: received=$R_RECV missing=$R_MISS duplicate=$R_DUP dedup_dropped=$dropped"
        if (( R_DUP <= 0 )); then
            echo "  FAIL: duplicate=$R_DUP with the server refusing dedup, expected > 0"
            rc=1
        fi
        if [[ "$dropped" != "0" ]]; then
            echo "  FAIL: dedup_dropped=$dropped with the server refusing dedup, expected 0"
            rc=1
        fi
    fi
    teardown_tunnel server_off
    return "$rc"
}

# --- Scenario 4: window stress ---

# s4_arm <tag> <client_ini>: same traffic and netem for both arms. Sets
# S4_MISS, S4_DUP, S4_DROPPED, S4_TOO_OLD, S4_RECV, S4_ACH.
s4_arm() {
    local tag="$1" cbody="$2"
    # limit: netem's default queue of 1000 packets would drop on its own at this rate.
    local lim="limit 100000"
    local count=$(( S4_PPS * S4_SECS ))
    local rc=0
    setup_tunnel "$tag" "delay ${S4_DELAY_FAST_MS}ms loss ${S4_LOSS_PCT}% ${lim}" \
        "delay ${S4_DELAY_SLOW_MS}ms ${lim}" "$S_INI_DEFAULT" "$cbody" || rc=1
    if (( rc == 0 )); then
        send_numbered "$tag" "$TUNNEL_SERVER_IP" "$count" "$S4_SIZE" "$S4_PPS" || rc=1
    fi
    if (( rc == 0 )); then
        S4_RECV=$R_RECV; S4_MISS=$R_MISS; S4_DUP=$R_DUP; S4_ACH=$R_ACHIEVED
        S4_DROPPED=$(server_stat dedup_dropped) || S4_DROPPED=-1
        S4_TOO_OLD=$(server_stat dedup_too_old) || S4_TOO_OLD=-1
    fi
    teardown_tunnel "$tag"
    return "$rc"
}

test_stress() {
    local count=$(( S4_PPS * S4_SECS ))
    local diff_ms=$(( S4_DELAY_SLOW_MS - S4_DELAY_FAST_MS ))
    echo "  stress: ${S4_PPS} pps x ${S4_SECS} s = ${count} packets of ${S4_SIZE} B;" \
         "delay ${S4_DELAY_FAST_MS}/${S4_DELAY_SLOW_MS} ms, ${S4_LOSS_PCT}% loss on the fast path;" \
         "the ${diff_ms} ms difference is $(( S4_PPS * diff_ms / 1000 )) packets (window: 262144)"
    s4_arm stress_off "$C_INI_OFF" || return 1
    local off_recv=$S4_RECV off_miss=$S4_MISS off_dup=$S4_DUP off_ach=$S4_ACH
    s4_arm stress_on "$C_INI_ON" || return 1
    echo "  stress off: received=$off_recv missing=$off_miss duplicate=$off_dup achieved_pps=$off_ach"
    echo "  stress on:  received=$S4_RECV missing=$S4_MISS duplicate=$S4_DUP achieved_pps=$S4_ACH" \
         "dedup_dropped=$S4_DROPPED dedup_too_old=$S4_TOO_OLD"
    local rc=0 slack=$(( count / 1000 ))
    local min_ach=$(( S4_PPS * S4_MIN_PCT / 100 ))
    if (( off_ach < min_ach || S4_ACH < min_ach )); then
        echo "  FAIL: sender achieved off=$off_ach on=$S4_ACH pps, below S4_MIN_PCT=${S4_MIN_PCT}% of $S4_PPS = $min_ach"
        rc=1
    fi
    if (( S4_DROPPED <= 0 )); then
        echo "  FAIL: dedup_dropped=$S4_DROPPED in the on arm, expected > 0 (dedup did not engage)"
        rc=1
    fi
    if (( S4_DUP != 0 )); then
        echo "  FAIL: duplicate=$S4_DUP with dedup on, expected 0"
        rc=1
    fi
    if (( S4_MISS > off_miss + slack )); then
        echo "  FAIL: missing=$S4_MISS (dedup on) exceeds off arm missing=$off_miss + 0.1% of $count = $(( off_miss + slack ))"
        rc=1
    fi
    if (( off_dup <= 0 )); then
        echo "  FAIL: off arm duplicate=$off_dup, expected > 0 (the comparison arm saw no copies)"
        rc=1
    fi
    return "$rc"
}

# --- Scenario 5: IPv6 tunnel at the capacity where dedup cannot fit ---

test_ipv6_mtu() {
    local rc=0
    local ini_s=$'[Interface]\nPathMTU = 1378\n[Multipath]\nRedundantDedup = true'
    local ini_c=$'[Interface]\nPathMTU = 1378\n[Multipath]\nRedundant = true'
    setup_tunnel ipv6_mtu "$BASE_A" "$BASE_B" "$ini_s" "$ini_c" v6 || rc=1
    if (( rc == 0 )); then
        expect_marker "$SLOG" "client advertised mqvpn-dedup" server || rc=1
        # Capacity 1280 (inside 1280-1283): with no dedup header the TUN MTU is the capacity.
        expect_marker "$CLOG" "TUN mqvpn0: MTU=1280" client || rc=1
        local off_lines
        off_lines=$(grep -c "dedup off for this connection: no room for its header above the IPv6 minimum MTU" "$CLOG")
        if [[ "$off_lines" != "1" ]]; then
            echo "  FAIL: client log has $off_lines 'dedup off for this connection' lines, expected exactly 1"
            rc=1
        fi
        # A full 1280-byte inner IPv6 packet (1232 + 8 ICMPv6 + 40 IPv6) must fit unfragmented.
        if ! ip netns exec "$NS_CLIENT" ping -6 -M "do" -s 1232 -c 3 -W 2 "$SERVER_TUN6"; then
            echo "  FAIL: a 1280-byte IPv6 packet does not cross the tunnel at capacity 1280"
            rc=1
        fi
        send_numbered ipv6_mtu "$SERVER_TUN6" "$COUNT_SMALL" 100 "$PPS_SMALL" || rc=1
    fi
    if (( rc == 0 )); then
        local dropped
        dropped=$(server_stat dedup_dropped) || dropped="unreadable"
        echo "  ipv6_mtu: received=$R_RECV missing=$R_MISS duplicate=$R_DUP dedup_dropped=$dropped"
        if (( R_DUP <= 0 )); then
            echo "  FAIL: duplicate=$R_DUP with dedup off for the connection, expected > 0"
            rc=1
        fi
        if (( R_MISS > 2 )); then
            echo "  FAIL: missing=$R_MISS on the IPv6 tunnel, expected <= 2"
            rc=1
        fi
        if [[ "$dropped" != "0" ]]; then
            echo "  FAIL: dedup_dropped=$dropped, expected 0"
            rc=1
        fi
    fi
    teardown_tunnel ipv6_mtu
    return "$rc"
}

# --- Scenario 6: copies pause under a load no single path carries ---

# ctl_until <secs> <args> -- <python condition over r>: runs mqvpnctl --json
# <args> every 0.2 s until the condition holds. Sets CTL_WAITED (seconds).
ctl_until() {
    local secs="$1"; shift
    local args=()
    while [[ "$1" != "--" ]]; do args+=("$1"); shift; done
    local cond="$2" t0 now out
    t0=$(date +%s.%N)
    while :; do
        if out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json "${args[@]}" 2>/dev/null) &&
            python3 -c 'import json,sys; r=json.loads(sys.argv[1]); sys.exit(0 if eval(sys.argv[2]) else 1)' \
                "$out" "$cond" 2>/dev/null; then
            now=$(date +%s.%N)
            CTL_WAITED=$(python3 -c "print(f'{$now - $t0:.1f}')")
            return 0
        fi
        now=$(date +%s.%N)
        if python3 -c "import sys; sys.exit(0 if $now - $t0 >= $secs else 1)"; then
            echo "  last reply: ${out:-none}"
            return 1
        fi
        sleep 0.2
    done
}

# shape_path <idx> <rate> <netem>: netem under a tbf root on both ends of a
# path. netem counts its limit in skbs and a UDP GSO send is one skb of many
# packets; the tbf root (10gbit, never shapes) splits them so the limit holds
# packets (as scripts/benchmark_srt_common.sh shape_dev).
shape_path() {
    local idx="$1" rate="$2" netem="$3" ns dev
    for ns in "$NS_CLIENT" "$NS_SERVER"; do
        if [[ "$ns" == "$NS_CLIENT" ]]; then dev="$(bench_path_veth_client "$idx")"
        else dev="$(bench_path_veth_server "$idx")"; fi
        ip netns exec "$ns" tc qdisc del dev "$dev" root 2>/dev/null || true
        # shellcheck disable=SC2086  # netem args are intentionally word-split
        ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: tbf rate 10gbit burst 2000 latency 1ms &&
            ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:1 handle 10: netem $netem rate "$rate" ||
            return 1
    done
}

test_pause() {
    local rc=0 ipid=""
    CTL="$(dirname "$MQVPN")/mqvpnctl"
    SOCK="${LOG_DIR}/client.sock"
    if [[ ! -x "$CTL" ]] || ! command -v iperf3 >/dev/null 2>&1; then
        echo "  ERROR: scenario 6 needs $CTL and iperf3"
        return 1
    fi
    local cini=$'[Multipath]\nRedundant = true\n[ClientManagement]\nEnabled = true\nEndpoint = '"$SOCK"
    setup_tunnel pause "" "" "$S_INI_DEFAULT" "$cini" || rc=1
    if (( rc == 0 )); then
        shape_path 0 "${P6_RATE_MBIT}mbit" "delay 5ms ${P6_NETEM}" || rc=1
        shape_path 1 "${P6_RATE_MBIT}mbit" "delay 20ms ${P6_NETEM}" || rc=1
    fi
    if (( rc == 0 )) && ! ctl_until 10 status -- 'r["multipath"]["redundant_paused"] is False'; then
        echo "  FAIL: status.get never reported multipath.redundant_paused false before the load"
        rc=1
    fi
    if (( rc == 0 )); then
        ip netns exec "$NS_SERVER" iperf3 -s -1 -B "$TUNNEL_SERVER_IP" \
            >"${LOG_DIR}/pause_iperf_s.log" 2>&1 &
        sleep 1
        ip netns exec "$NS_CLIENT" iperf3 -c "$TUNNEL_SERVER_IP" -u -b "${P6_LOAD_MBIT}M" \
            -l 1200 -t 120 >"${LOG_DIR}/pause_iperf_c.log" 2>&1 &
        ipid=$!
        if ctl_until "$P6_PAUSE_SECS" status -- 'r["multipath"]["redundant_paused"] is True'; then
            echo "  paused after ${CTL_WAITED} s of load"
        else
            echo "  FAIL: multipath.redundant_paused not true within ${P6_PAUSE_SECS} s"
            rc=1
        fi
        if (( rc == 0 )) && ! ctl_until 5 events -- \
            'any(e["type"] == "multipath.redundant_paused" and e["severity"] == "warning" for e in r["events"])'; then
            echo "  FAIL: no multipath.redundant_paused event"
            rc=1
        fi
        kill "$ipid" 2>/dev/null; wait "$ipid" 2>/dev/null
        pkill -f "iperf3 -s -1 -B ${TUNNEL_SERVER_IP}" 2>/dev/null
    fi
    if (( rc == 0 )); then
        if ctl_until "$P6_RESUME_SECS" status -- 'r["multipath"]["redundant_paused"] is False'; then
            echo "  resumed ${CTL_WAITED} s after the load stopped"
        else
            echo "  FAIL: multipath.redundant_paused not false within ${P6_RESUME_SECS} s of the load stopping"
            rc=1
        fi
        if (( rc == 0 )) && ! ctl_until 5 events -- \
            '[e["type"] for e in r["events"] if e["type"].startswith("multipath.")] == ["multipath.redundant_paused", "multipath.redundant_resumed"] and r["events"][-1]["severity"] == "info"'; then
            echo "  FAIL: events are not one multipath.redundant_paused then one multipath.redundant_resumed"
            rc=1
        fi
    fi
    expect_marker "$CLOG" "redundant mode: no path can carry the stream alone; sending without copies" client || rc=1
    teardown_tunnel pause
    return "$rc"
}

maybe_run() {
    local n="$1"; shift
    if [[ "$SKIP_PHASES" == *" $n "* ]]; then
        echo ""
        echo "SKIP scenario $n — MQVPN_E2E_SKIP_PHASES or no MQVPN_E2E_PAUSE=1"
        return 0
    fi
    run_test "$@"
}

run_test() {
    local name="$1"
    shift
    echo ""
    echo "--- Test: $name ---"
    if "$@"; then
        echo "  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: $name"
        FAIL=$((FAIL + 1))
        if [[ -f "${CLOG:-}" ]]; then echo "  --- client log tail ---"; tail -30 "$CLOG"; fi
        if [[ -f "${SLOG:-}" ]]; then echo "  --- server log tail ---"; tail -30 "$SLOG"; fi
    fi
}

echo ""
echo "================================================================"
echo " Redundant dedup E2E"
echo " Binary: $MQVPN"
echo "================================================================"

maybe_run 1 "scenario 1 off — copies reach the receiver"            test_off
maybe_run 2 "scenario 2 on — one copy per packet, dedup_dropped > 0" test_on
maybe_run 3 "scenario 3 server_off — client falls back to copies"   test_server_off
maybe_run 4 "scenario 4 stress — window under delay gap and loss"   test_stress
maybe_run 5 "scenario 5 ipv6_mtu — dedup off, tunnel stays up"      test_ipv6_mtu
maybe_run 6 "scenario 6 pause — copies stop and resume, reported by the endpoint" test_pause

echo ""
echo "================================================================"
echo " Results: PASS=$PASS  FAIL=$FAIL"
echo "================================================================"

if (( FAIL > 0 )); then
    exit 1
fi
exit 0
