#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_client_mgmt_status_test.sh — status.get against a real client
#
# A dual-path client and a server in network namespaces; the client's
# management endpoint is read with `mqvpnctl --json status` and the JSON is
# checked with python3.
#
# Topology (as run_dellink_test.sh):
#   vpn-client                   vpn-server
#     veth-a0 ─────────────────── veth-a1       Path A (10.100.0.0/24)
#     veth-b0 ─────────────────── veth-b1       Path B (10.200.0.0/24)
#
# Cases:
#   S1   connected: session state, server scheduler, two active paths,
#        session.generation 1 (the start-up start)
#   S1b  the same with ManageRoutes = false (resolved address still reported)
#   S1c  reorder and TCP boost asked of a server that has neither: reorder
#        refused at once, hybrid on until a TCP connection through the lane is
#        answered 501, then refused (S1 checks both off when not asked for)
#   S2   path interface removed: the path stays listed as closed
#   S3   server stopped: reconnecting, last_error, next_retry_at
#   S4   server back: connected, reconnect_count 1, last_error null,
#        session.generation still 1 (automatic retries start nothing new)
#   S5   server unreachable: status.get answers before the first connection
#
# Event log (mqvpnctl --json events, and events --follow --json for S2-S4):
#   S1e  client.started, session.connecting, session.connected in order; two path.active;
#        client.started carries session_generation 0, every other record 1
#   S2e  the removed interface's path.closed
#   S3e  session.reconnecting with last_error 1012, then session.reconnect_scheduled
#   S4e  a second session.connected; sequences are 1.. without gaps
#   S4f  events --follow --json, started once the client is connected, saw every
#        event up to path.closed once, in order
#
# Usage: sudo ./run_client_mgmt_status_test.sh [path-to-mqvpn-binary]
#        (mqvpnctl is looked up next to the binary)

set -uo pipefail

source "$(dirname "$0")/sanitizer_check.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MQVPN="${1:-${SCRIPT_DIR}/../../build/mqvpn}"
if [ ! -f "$MQVPN" ]; then
    echo "error: mqvpn binary not found at $MQVPN"
    exit 1
fi
MQVPN="$(realpath "$MQVPN")"
CTL="$(dirname "$MQVPN")/mqvpnctl"
if [ ! -x "$CTL" ]; then
    echo "error: mqvpnctl not found at $CTL (build it first)"
    exit 1
fi

WORK_DIR="$(mktemp -d)"
chmod 755 "$WORK_DIR"
SOCK="${WORK_DIR}/client.sock"

NS_SERVER="vpn-server-ms"
NS_CLIENT="vpn-client-ms"
VETH_A0="veth-ma0"
VETH_A1="veth-ma1"
VETH_B0="veth-mb0"
VETH_B1="veth-mb1"
SERVER_ADDR="10.100.0.1"
SERVER_SCHED="minrtt" # not the client's default (wlb), so "applied" is distinguishable

SERVER_PID=""
SERVER_N=0
SERVER_LOG=""
CLIENT_PID=""
SANITIZER_FAIL=0
CLIENT_N=0
CLIENT_LOG=""
PASS=0
FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" "$SERVER_LOG" || SANITIZER_FAIL=1
    sleep 1
    ip netns del "$NS_SERVER" 2>/dev/null || true
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip link del "$VETH_A0" 2>/dev/null || true
    ip link del "$VETH_B0" 2>/dev/null || true
    rm -rf "$WORK_DIR"
    if [ "$SANITIZER_FAIL" -ne 0 ]; then
        echo "FAIL: sanitizer errors detected"
        exit 1
    fi
    if [ "$FAIL" -ne 0 ]; then exit 1; fi
}
trap cleanup EXIT

pass() { PASS=$((PASS + 1)); echo "PASS: $1"; }
fail() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
    shift
    local l
    for l in "$@"; do echo "      $l"; done
}

# Leftovers of an earlier run
ip netns del "$NS_SERVER" 2>/dev/null || true
ip netns del "$NS_CLIENT" 2>/dev/null || true
ip link del "$VETH_A0" 2>/dev/null || true
ip link del "$VETH_B0" 2>/dev/null || true

PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-mgmt-status-test" 2>/dev/null

# =================================================================
#  Helpers
# =================================================================

# status_get: `mqvpnctl --json status` on the endpoint; its one-line result goes
# to $WORK_DIR/status.json. Returns non-zero when mqvpnctl does not exit 0.
status_get() {
    local out
    out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json status 2>/dev/null) || return 1
    [ -n "$out" ] || return 1
    printf '%s\n' "$out" >"$WORK_DIR/status.json"
}

# jq_status <python expression over r = the status result>: prints it.
jq_status() {
    python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
v = eval(sys.argv[2])
print(json.dumps(v) if isinstance(v, (dict, list)) else v)
' "$WORK_DIR/status.json" "$1" 2>&1
}

# wait_status <timeout_sec> <python condition over r>: polls status.get once a
# second until the condition holds. Returns 1 on timeout (last status kept).
wait_status() {
    local timeout="$1" cond="$2" elapsed=0 v
    while [ "$elapsed" -lt "$timeout" ]; do
        if status_get; then
            v=$(jq_status "bool($cond)")
            if [ "$v" = "True" ]; then return 0; fi
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

dump_status() {
    echo "      --- last status.get ---"
    if [ -s "$WORK_DIR/status.json" ]; then
        python3 -m json.tool "$WORK_DIR/status.json" 2>&1 | sed 's/^/      /'
    fi
    echo "      --- client log (tail) ---"
    tail -n 25 "$CLIENT_LOG" 2>/dev/null | sed 's/^/      /'
    echo "      --- server log (tail) ---"
    tail -n 25 "$SERVER_LOG" 2>/dev/null | sed "s/^/      /"
}

# check <name> <timeout> <python condition>: PASS when it holds within timeout.
check() {
    local name="$1" timeout="$2" cond="$3"
    if wait_status "$timeout" "$cond"; then
        pass "$name"
    else
        fail "$name" "condition: $cond"
        dump_status
    fi
}

# events_get: the event log (mqvpnctl --json events) to $WORK_DIR/events.json as the
# list of records. Returns non-zero when mqvpnctl or the reply fails.
events_get() {
    local out
    out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json events 2>/dev/null) || return 1
    printf '%s\n' "$out" >"$WORK_DIR/events.raw"
    python3 -c '
import json, sys
json.dump(json.loads(open(sys.argv[1]).read())["events"], open(sys.argv[2], "w"))
' "$WORK_DIR/events.raw" "$WORK_DIR/events.json" 2>/dev/null
}

# check_events <name> <python body over ev = the records; sets ok = True/False>:
# PASS when ok holds. subseq(list) = the types occur in this order (not
# necessarily adjacent).
check_events() {
    local name="$1" body="$2" v
    if ! events_get; then
        fail "$name" "mqvpnctl events did not answer"
        return
    fi
    v=$(python3 -c '
import json, sys
ev = json.load(open(sys.argv[1]))
types = [e["type"] for e in ev]
def subseq(want):
    it = iter(types)
    return all(any(t == w for t in it) for w in want)
ok = False
exec(sys.argv[2])
print(ok)
' "$WORK_DIR/events.json" "$body" 2>&1)
    if [ "$v" = "True" ]; then
        pass "$name"
    else
        fail "$name" "result: $v" "types: $(python3 -c 'import json,sys; print([e["type"] for e in json.load(open(sys.argv[1]))])' "$WORK_DIR/events.json" 2>&1)"
    fi
}

write_client_config() {
    local extra_iface="$1" address="$2" path_a="${3-$VETH_A0}"
    cat >"${WORK_DIR}/client.conf" <<CONF
[Server]
Address = ${address}
Insecure = true

[Auth]
Key = ${PSK}

[Interface]
LogLevel = info
${extra_iface}

[Multipath]
${path_a:+Path = ${path_a}}
Path = ${VETH_B0}

[ClientManagement]
Enabled = true
Endpoint = ${SOCK}
CONF
}

start_client() {
    CLIENT_N=$((CLIENT_N + 1))
    CLIENT_LOG="${WORK_DIR}/client${CLIENT_N}.log"
    ip netns exec "$NS_CLIENT" "$MQVPN" --config "${WORK_DIR}/client.conf" \
        >"$CLIENT_LOG" 2>&1 &
    CLIENT_PID=$!
}

stop_client() {
    stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
    CLIENT_PID=""
}

start_server() {
    SERVER_N=$((SERVER_N + 1))
    SERVER_LOG="${WORK_DIR}/server${SERVER_N}.log"
    ip netns exec "$NS_SERVER" "$MQVPN" \
        --mode server \
        --listen "0.0.0.0:4433" \
        --subnet 10.0.0.0/24 \
        --cert "${WORK_DIR}/server.crt" \
        --key "${WORK_DIR}/server.key" \
        --auth-key "$PSK" \
        --scheduler "$SERVER_SCHED" \
        --log-level info >"$SERVER_LOG" 2>&1 &
    SERVER_PID=$!
    sleep 2
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "=== FAIL: server process died ==="
        cat "$SERVER_LOG"
        exit 1
    fi
}

# =================================================================
#  Topology
# =================================================================

echo "=== Setting up network namespaces ==="
ip netns add "$NS_SERVER"
ip netns add "$NS_CLIENT"

ip link add "$VETH_A0" type veth peer name "$VETH_A1"
ip link set "$VETH_A0" netns "$NS_CLIENT"
ip link set "$VETH_A1" netns "$NS_SERVER"
ip netns exec "$NS_CLIENT" ip addr add 10.100.0.2/24 dev "$VETH_A0"
ip netns exec "$NS_SERVER" ip addr add 10.100.0.1/24 dev "$VETH_A1"
ip netns exec "$NS_CLIENT" ip link set "$VETH_A0" up
ip netns exec "$NS_SERVER" ip link set "$VETH_A1" up

ip link add "$VETH_B0" type veth peer name "$VETH_B1"
ip link set "$VETH_B0" netns "$NS_CLIENT"
ip link set "$VETH_B1" netns "$NS_SERVER"
ip netns exec "$NS_CLIENT" ip addr add 10.200.0.2/24 dev "$VETH_B0"
ip netns exec "$NS_SERVER" ip addr add 10.200.0.1/24 dev "$VETH_B1"
ip netns exec "$NS_CLIENT" ip link set "$VETH_B0" up
ip netns exec "$NS_SERVER" ip link set "$VETH_B1" up

ip netns exec "$NS_CLIENT" ip link set lo up
ip netns exec "$NS_SERVER" ip link set lo up
ip netns exec "$NS_SERVER" sysctl -w net.ipv4.ip_forward=1 >/dev/null

# The server address also lives on lo, so it survives veth-ma1 going away; the
# client reaches it through Path B once Path A is gone.
ip netns exec "$NS_SERVER" ip addr add "${SERVER_ADDR}/32" dev lo
ip netns exec "$NS_CLIENT" ip route add 10.100.0.0/24 via 10.200.0.1 dev "$VETH_B0" metric 200

ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$SERVER_ADDR" >/dev/null || {
    echo "=== FAIL: underlay not reachable ==="
    exit 1
}
echo "OK: netns topology created"

start_server

# Both paths active, tunnel up, server scheduler known
READY='r["session"]["state"]=="connected" and len(r["paths"])==2 and all(p["state"]=="active" for p in r["paths"])'

# =================================================================
#  S1: connected
# =================================================================

echo ""
echo "=== S1: connected client ==="
write_client_config "" "${SERVER_ADDR}:4433"
start_client
check "S1  session connected, scheduler applied $SERVER_SCHED, two active paths" 20 \
    "$READY and r['multipath']['scheduler']['applied']=='$SERVER_SCHED' and all(p['local_address'] for p in r['paths'])"
if status_get; then
    echo "--- S1 status.get ---"
    python3 -m json.tool "$WORK_DIR/status.json"
fi
# the first path goes active before the session is connected, the second after it
check_events "S1e client.started, connecting, connected in order, two path.active" '
ok = subseq(["client.started", "session.connecting", "session.connected"]) and types.count("path.active") == 2'
check_events "S1e client.started carries session_generation 0, every other record 1" '
started = [e["session_generation"] for e in ev if e["type"] == "client.started"]
others = {e["session_generation"] for e in ev if e["type"] != "client.started"}
ok = started == [0] and others == {1}'
check "S1  session.generation 1" 5 "r['session']['generation']==1"
check "S1  negotiated: reorder and hybrid off (neither asked for)" 5 \
    "r['negotiated']=={'reorder':'off','hybrid':'off'}"
# The pre-shared key must not appear anywhere in a reply (substring on purpose).
# A case pattern, not a pipe into grep -q, and the failure never prints the key.
if status_get; then
    replies=$(cat "$WORK_DIR/status.json")
    secret_ok=1
    for sub in "paths" "stats"; do
        # the reply must exist: an empty one would pass the absence check unseen
        if ! sub_out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json "$sub" 2>"$WORK_DIR/ctl.err") ||
            [ -z "$sub_out" ]; then
            fail "S1  mqvpnctl --json $sub for the pre-shared key check" "no reply (stderr: $(cat "$WORK_DIR/ctl.err"))"
            secret_ok=0
            break
        fi
        replies+=$'\n'$sub_out
    done
    if [ "$secret_ok" -eq 1 ]; then
        case $replies in
            *"$PSK"*) fail "S1  the pre-shared key appears in a status, paths or stats reply" ;;
            *) pass "S1  the pre-shared key is absent from status, paths and stats replies" ;;
        esac
    fi
else
    fail "S1  status.get for the pre-shared key check" "mqvpnctl did not exit 0"
fi
stop_client

# =================================================================
#  S1b: ManageRoutes = false
# =================================================================

echo ""
echo "=== S1b: ManageRoutes = false ==="
write_client_config "ManageRoutes = false" "${SERVER_ADDR}:4433"
start_client
check "S1b connected without route management, resolved/remote address reported" 20 \
    "$READY and r['server']['resolved_address']=='${SERVER_ADDR}' and all(p['remote_address']=='${SERVER_ADDR}:4433' for p in r['paths'])"
stop_client

# =================================================================
#  S1c: reorder and TCP boost asked of a server that has neither
# =================================================================

echo ""
echo "=== S1c: reorder and TCP boost against a server without them ==="
write_client_config "" "${SERVER_ADDR}:4433"
cat >>"${WORK_DIR}/client.conf" <<CONF

[Reorder]
Enabled = true

[ReorderRule]
Proto = udp
Port = 5000
Profile = quic_bulk

[Hybrid]
Enabled = true
Tcp = stream
CONF
start_client
check "S1c negotiated: reorder refused, hybrid on before any TCP connection" 20 \
    "$READY and r['negotiated']=={'reorder':'refused','hybrid':'on'}"
# Not the tunnel subnet nor the server address (both stay on the raw lane), so
# the lane takes it; no listener is needed: the server's 501 comes first.
ip netns exec "$NS_CLIENT" curl -s --max-time 5 http://10.222.0.1:8070/ >/dev/null || true
check "S1c negotiated: hybrid refused after the server answered 501" 10 \
    "r['negotiated']['hybrid']=='refused'"
stop_client

# =================================================================
#  S2, S3, S4: one client, default routes
# =================================================================

echo ""
echo "=== S2-S4: path loss, server loss, server back ==="
write_client_config "" "${SERVER_ADDR}:4433"
start_client
FOLLOW_PID=""
if ! wait_status 20 "$READY"; then
    fail "S2-S4 setup: client did not reach connected with two active paths"
    dump_status
else
    # one capture across the server loss and the reconnect
    "$CTL" --endpoint "$SOCK" --json events --follow >"$WORK_DIR/follow.out" \
        2>"$WORK_DIR/follow.err" &
    FOLLOW_PID=$!
    echo "Stopping server (PID $SERVER_PID)..."
    stop_and_check_sanitizer "$SERVER_PID" "server" "$SERVER_LOG" || SANITIZER_FAIL=1
    SERVER_PID=""
    # The server sends no CONNECTION_CLOSE when it exits, so the client only
    # learns of it from the QUIC idle timeout (120 s): the wait is that long.
    check "S3  server gone: reconnecting, last_error 1012, next_retry_at set" 150 \
        "r['session']['state']=='reconnecting' and r['session']['last_error'] is not None and r['session']['last_error']['code']==1012 and r['session']['next_retry_at'] is not None"
    if [ -s "$WORK_DIR/status.json" ]; then
        # next_retry_at is a time after the status timestamp, not just present
        if [ "$(jq_status "r['session']['next_retry_at'] > r['timestamp']")" = "True" ]; then
            pass "S3b next_retry_at is later than the status timestamp"
        else
            fail "S3b next_retry_at is later than the status timestamp"
            dump_status
        fi
        echo "--- S3 status.get ---"
        python3 -m json.tool "$WORK_DIR/status.json"
    fi

    check_events "S3e session.reconnecting (last_error 1012) then session.reconnect_scheduled" '
r = [e for e in ev if e["type"] == "session.reconnecting"]
ok = bool(r) and r[0]["data"]["last_error"]["code"] == 1012 and subseq(["session.reconnecting", "session.reconnect_scheduled"])'

    start_server
    check "S4  server back: connected, reconnect_count 1, last_error null" 60 \
        "r['session']['state']=='connected' and r['session']['reconnect_count']==1 and r['session']['last_error'] is None and r['session']['next_retry_at'] is None"
    check "S4  session.generation still 1 after the automatic retries" 5 "r['session']['generation']==1"

    check_events "S4e second session.connected, sequences 1.. without gaps" '
ok = types.count("session.connected") == 2 and [e["sequence"] for e in ev] == list(range(1, len(ev) + 1))'

    ip netns exec "$NS_CLIENT" ip link del "$VETH_A0"
    check "S2  removed path stays listed: closed, interface kept" 10 \
        "any(p['interface']=='${VETH_A0}' and p['state']=='closed' for p in r['paths'])"
    check_events "S2e path.closed for ${VETH_A0}" "
ok = any(e['type'] == 'path.closed' and e['data']['interface'] == '${VETH_A0}' for e in ev)"
    # the follow output must reach the last event the list saw, with no gap or repeat
    follow_ok=0
    for _ in $(seq 1 50); do
        if python3 -c '
import json, sys
last = json.load(open(sys.argv[1]))[-1]["sequence"]
seq = [json.loads(l)["sequence"] for l in open(sys.argv[2]).read().splitlines()]
sys.exit(0 if seq == list(range(1, len(seq) + 1)) and len(seq) >= last else 1)
' "$WORK_DIR/events.json" "$WORK_DIR/follow.out" 2>/dev/null; then
            follow_ok=1
            break
        fi
        sleep 0.1
    done
    if [ "$follow_ok" -eq 1 ]; then
        pass "S4f events --follow --json: every sequence once, in order, up to the last listed"
    else
        fail "S4f events --follow --json" "follow.out sequences: $(python3 -c 'import json,sys; print([json.loads(l)["sequence"] for l in open(sys.argv[1]).read().splitlines()])' "$WORK_DIR/follow.out" 2>&1)" "stderr: $(cat "$WORK_DIR/follow.err")"
    fi
fi
if [ -n "$FOLLOW_PID" ]; then
    kill "$FOLLOW_PID" 2>/dev/null
    wait "$FOLLOW_PID" 2>/dev/null
fi
stop_client

# =================================================================
#  S5: nothing to connect to
# =================================================================

echo ""
echo "=== S5: server unreachable ==="
# Path A is gone since S2: Path B only
write_client_config "" "10.250.0.1:4433" ""
start_client
check "S5  status.get answers while connecting" 15 \
    "r['session']['state']=='connecting'"
stop_client

echo ""
echo "=== ${PASS} passed, ${FAIL} failed ==="
