#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_client_session_control_test.sh — a persistent client driven over its
# management endpoint (mqvpnctl connect / disconnect / reconnect)
#
# A client started with [ClientManagement] Persistent = true and no server
# stays up without a session; sessions are started and stopped with mqvpnctl
# and with raw JSON-RPC lines. Progress is read from status.get, never from
# timing. The client's resolv.conf is a per-namespace file
# (/etc/netns/<ns>/resolv.conf) and resolvectl is stubbed out, so the DNS
# override never touches the host's.
#
# Topology:
#   vpn-client-sc                vpn-server-sc
#     veth-sc0 ─────────────────── veth-sc1      10.100.0.0/24
#
# Cases:
#   C1   persistent, no server: closed, no last_error, no paths, capability session,
#        session.generation 0, client_process.instance_id 32 lowercase hex digits
#   C2   connect: exit 0, connected, reconnect_count 0, ping through the tunnel,
#        session.generation G1 >= 1 and every event of the start carries G1
#   C3   connect again: exit 6, error 1015
#   C4   disconnect: exit 0, closed, no last_error, session.closed is info,
#        process alive, no kill switch, route or DNS override left
#   C5   disconnect again: exit 0
#   C5b  a config whose dns is a host name: exit 6, error 1002 naming the DNS
#        server, still closed
#   C6   connect, then reconnect: connected, reconnect_count 0 both times, the
#        generation above G1; reconnect --no-wait --json prints only
#        session_generation N, a larger number; the session reaches N connected
#        and the newest session.connected carries N; instance_id unchanged
#   C7   wrong key, no reconnect, --json: exit 6, one JSON error line, empty
#        stderr, last_error set, process alive; disconnect, then connect works;
#        a new process: instance_id differs from C1's
#   C8   wrong key with reconnect: exit 6, last_error; disconnect clears it.
#        C8b: disconnect while reconnecting (timer armed): closed, no
#        last_error, session.closed info, still alive past the timer
#   C9   unresolvable host: exit 6, last_error 1005; again with --no-wait --json:
#        prints generation N, status.get reaches N closed, and the one
#        session.closed of that start carries N
#   C10  unknown interface in paths: exit 6, last_error, next connect works
#   C10b tunnel setup fails (TUN named "lo"): exit 6, last_error 1003, the
#        session.closed it records is error with last_error 1003; next
#        connect works
#   C11  server gone, no reconnect: closed with last_error, connect again works
#   C12  disconnect and connect written back to back on one connection: the
#        connect succeeds and the session reaches connected (the scheduled stop
#        is flushed before the next line is dispatched)
#   C12b the same on two connections: either outcome the read order allows is
#        consistent (connect ok -> connected; connect 1015 -> closed, then a
#        fresh connect works); the branch taken is printed
#   C13  subscribed connection: the reply to session.disconnect and to
#        session.reconnect arrives before the session.closed notification
#   C14  the auth key appears in no client log (one at LogLevel = debug) and
#        not in events.list
#   C15  signals: two SIGINTs 20 ms apart while connected; SIGTERM while closed;
#        SIGTERM right after connect --no-wait and reconnect --no-wait; SIGTERM
#        after a failed start, after a disconnect and after a reconnect: exit 0,
#        nothing left behind
#   C16  disconnect while mqvpnctl connect waits: the waiting side exits 6
#   C17  restart after SIGKILL with the DNS override and kill switch applied:
#        both removed at start, before any connect
#   C18  default mode: no session capability, session.disconnect is -32006
#   C19  a --config file under 60 KiB whose config is over 60 KiB as sent
#        (1e9 is sent as 1000000000.0): exit 2, code -32602, refused before
#        sending
#   C20  a server address that never answers: no reconnect, closed with
#        last_error 1004, and the path that got no answer says so in a
#        path.* event (last_error 1004) recorded before session.closed; with
#        reconnect, every session.reconnecting carries 1004 and status.get's
#        path has last_error 1004; the disconnect clears the session's
#
# Usage: sudo ./run_client_session_control_test.sh [path-to-mqvpn-binary]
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

NS_SERVER="vpn-server-sc"
NS_CLIENT="vpn-client-sc"
VETH_C="veth-sc0"
VETH_S="veth-sc1"
SERVER_ADDR="10.100.0.1"
TUN_PEER="10.0.0.1"
NETNS_ETC="/etc/netns/${NS_CLIENT}"
RESOLV="${NETNS_ETC}/resolv.conf"
# the namespace has no DNS server: 127.0.0.1 refuses at once, so a lookup fails fast
RESOLV_ORIG="nameserver 127.0.0.1"
DNS_BACKUP="/etc/resolv.conf.mqvpn.bak"

SERVER_PID=""
SERVER_N=0
SERVER_LOG=""
CLIENT_PID=""
CLIENT_N=0
CLIENT_LOG=""
SANITIZER_FAIL=0
PASS=0
FAIL=0

cleanup() {
    echo ""
    echo "Cleaning up..."
    stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
    stop_and_check_sanitizer "$SERVER_PID" "server" "$SERVER_LOG" || SANITIZER_FAIL=1
    ip netns del "$NS_SERVER" 2>/dev/null || true
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip link del "$VETH_C" 2>/dev/null || true
    rm -rf "$NETNS_ETC"
    rm -f "$DNS_BACKUP"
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
ip link del "$VETH_C" 2>/dev/null || true
if [ -e "$DNS_BACKUP" ]; then
    echo "error: $DNS_BACKUP exists (another mqvpn owns DNS here); not touching it"
    echo "       With no mqvpn running: if /etc/resolv.conf starts with '# Generated by mqvpn',"
    echo "       copy $DNS_BACKUP over /etc/resolv.conf first; then rm $DNS_BACKUP"
    trap - EXIT
    rm -rf "$WORK_DIR"
    exit 1
fi

PSK=$("$MQVPN" --genkey 2>/dev/null)
BAD_PSK=$("$MQVPN" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "${WORK_DIR}/server.key" -out "${WORK_DIR}/server.crt" \
    -days 365 -nodes -subj "/CN=mqvpn-session-control-test" 2>/dev/null

# resolvectl would reach the host's systemd-resolved: make it absent
mkdir -p "${WORK_DIR}/bin"
printf '#!/bin/sh\nexit 1\n' >"${WORK_DIR}/bin/resolvectl"
chmod 755 "${WORK_DIR}/bin/resolvectl"

# =================================================================
#  Helpers
# =================================================================

# ctl <args...>: mqvpnctl on the endpoint. stdout in $WORK_DIR/ctl.out, stderr
# in $WORK_DIR/ctl.err, exit status in CTL_RC.
CTL_RC=0
ctl() {
    CTL_RC=0
    "$CTL" --endpoint "$SOCK" "$@" >"$WORK_DIR/ctl.out" 2>"$WORK_DIR/ctl.err" || CTL_RC=$?
}

ctl_report() { echo "exit $CTL_RC, stdout: $(cat "$WORK_DIR/ctl.out"), stderr: $(cat "$WORK_DIR/ctl.err")"; }

# py_file <file> <python expression over r = the JSON in file>: prints it.
py_file() {
    python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
v = eval(sys.argv[2])
print(json.dumps(v) if isinstance(v, (dict, list)) else v)
' "$1" "$2" 2>&1
}

# the error code of a --json error reply in ctl.out ("none" if there is none)
ctl_error_code() {
    py_file "$WORK_DIR/ctl.out" "r['error']['code'] if isinstance(r, dict) and 'error' in r else 'none'"
}

status_get() {
    local out
    out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json status 2>/dev/null) || return 1
    [ -n "$out" ] || return 1
    printf '%s\n' "$out" >"$WORK_DIR/status.json"
}

jq_status() { py_file "$WORK_DIR/status.json" "$1"; }

# wait_status <timeout_sec> <python condition over r>: polls status.get until
# the condition holds. Returns 1 on timeout (last status kept).
wait_status() {
    local timeout="$1" cond="$2" end v
    end=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$end" ]; do
        if status_get; then
            v=$(jq_status "bool($cond)")
            if [ "$v" = "True" ]; then return 0; fi
        fi
        sleep 0.2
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
}

check() {
    local name="$1" timeout="$2" cond="$3"
    if wait_status "$timeout" "$cond"; then
        pass "$name"
    else
        fail "$name" "condition: $cond"
        dump_status
    fi
}

# expect_ctl <name> <want exit> <want --json error code or "-"> <args...>
expect_ctl() {
    local name="$1" want_rc="$2" want_code="$3"
    shift 3
    ctl "$@"
    local code="-"
    [ "$want_code" = "-" ] || code=$(ctl_error_code)
    if [ "$CTL_RC" -eq "$want_rc" ] && [ "$code" = "$want_code" ]; then
        pass "$name"
    else
        fail "$name" "want exit $want_rc code $want_code, got code $code" "$(ctl_report)"
        dump_status
    fi
}

alive() { kill -0 "$CLIENT_PID" 2>/dev/null; }

check_alive() {
    if alive; then pass "$1"; else fail "$1" "client exited"; dump_status; fi
}

# events_get: the event records to $WORK_DIR/events.json. The raw reply stays
# in $WORK_DIR/events.raw.
events_get() {
    local out
    out=$("$CTL" --endpoint "$SOCK" --timeout 3 --json events 2>/dev/null) || return 1
    printf '%s\n' "$out" >"$WORK_DIR/events.raw"
    python3 -c '
import json, sys
json.dump(json.loads(open(sys.argv[1]).read())["events"], open(sys.argv[2], "w"))
' "$WORK_DIR/events.raw" "$WORK_DIR/events.json" 2>/dev/null
}

# mark_events: EV_MARK = the newest event sequence now (0 for an empty log).
EV_MARK=0
mark_events() {
    EV_MARK=0
    if events_get; then
        EV_MARK=$(py_file "$WORK_DIR/events.json" "max([e['sequence'] for e in r], default=0)")
    fi
}

# check_events <name> <python expression over r = the event records> <want>:
# PASS when the expression prints want.
check_events() {
    local v
    if ! events_get; then
        fail "$1" "mqvpnctl events did not answer"
        return
    fi
    v=$(py_file "$WORK_DIR/events.json" "$2")
    if [ "$v" = "$3" ]; then pass "$1"; else fail "$1" "want $3, got $v"; fi
}

# check_closed_info_since_mark <name>: exactly one session.closed newer than
# EV_MARK, and it is info.
check_closed_info_since_mark() {
    local v
    if ! events_get; then
        fail "$1" "mqvpnctl events did not answer"
        return
    fi
    v=$(py_file "$WORK_DIR/events.json" "[e['severity'] for e in r if e['type'] == 'session.closed' and e['sequence'] > ${EV_MARK}]")
    if [ "$v" = '["info"]' ]; then pass "$1"; else fail "$1" "session.closed severities after sequence ${EV_MARK}: $v"; fi
}

ks_rules() {
    {
        ip netns exec "$NS_CLIENT" iptables -S 2>/dev/null
        ip netns exec "$NS_CLIENT" ip6tables -S 2>/dev/null
    } | awk '/mqvpn-ks:|MQVPN-KS-/'
}

# leftovers: prints what a stopped session left in the client namespace.
leftovers() {
    local ks
    ks=$(ks_rules)
    [ -z "$ks" ] || echo "kill switch rules: $ks"
    if ip netns exec "$NS_CLIENT" ip link show mqvpn0 >/dev/null 2>&1; then echo "mqvpn0 exists"; fi
    local rt
    rt=$(ip netns exec "$NS_CLIENT" ip route show 0.0.0.0/1)
    [ -z "$rt" ] || echo "route 0.0.0.0/1: $rt"
    local rc
    rc=$(cat "$RESOLV" 2>&1)
    [ "$rc" = "$RESOLV_ORIG" ] || echo "resolv.conf: $rc"
    if [ -e "$DNS_BACKUP" ]; then echo "$DNS_BACKUP exists"; fi
}

check_no_leftovers() {
    local l
    l=$(leftovers)
    if [ -z "$l" ]; then pass "$1"; else fail "$1" "$l"; fi
}

write_json() { # <file> <python dict literal>
    python3 -c 'import json, sys; json.dump(eval(sys.argv[2]), open(sys.argv[1], "w"))' "$1" "$2"
}

GOOD_BASE="{'server_addr': '${SERVER_ADDR}:4433', 'insecure': True, 'auth_key': '${PSK}', 'kill_switch': True, 'dns': ['${TUN_PEER}']}"

write_persistent_config() {
    cat >"${WORK_DIR}/persistent.conf" <<CONF
[Interface]
LogLevel = info

[ClientManagement]
Enabled = true
Persistent = true
Endpoint = ${SOCK}
CONF
}

start_client() { # <config file>
    CLIENT_N=$((CLIENT_N + 1))
    CLIENT_LOG="${WORK_DIR}/client${CLIENT_N}.log"
    PATH="${WORK_DIR}/bin:$PATH" ip netns exec "$NS_CLIENT" "$MQVPN" --config "$1" \
        >"$CLIENT_LOG" 2>&1 &
    CLIENT_PID=$!
}

# start_persistent: a persistent client with no server, up to a listening endpoint
start_persistent() {
    start_client "${WORK_DIR}/persistent.conf"
    if ! wait_status 15 "r['session']['state'] == 'closed'"; then
        fail "persistent client did not answer status.get as closed"
        dump_status
        return 1
    fi
}

# signal_exit <name> <signals...>: sends each signal (20 ms apart) and wants
# exit 0, no sanitizer report and nothing left behind.
signal_exit() {
    local name="$1" rc=0 s first=1
    shift
    for s in "$@"; do
        [ "$first" -eq 1 ] || sleep 0.02
        first=0
        kill "-$s" "$CLIENT_PID" 2>/dev/null
    done
    local end=$((SECONDS + 30))
    while kill -0 "$CLIENT_PID" 2>/dev/null && [ "$SECONDS" -lt "$end" ]; do sleep 0.2; done
    if kill -0 "$CLIENT_PID" 2>/dev/null; then
        fail "$name" "still running 30 s after the signal"
        status_get && dump_status # the endpoint may already be closed
        echo "      --- client log (tail) ---"
        tail -n 25 "$CLIENT_LOG" 2>/dev/null | sed 's/^/      /'
        kill -KILL "$CLIENT_PID" 2>/dev/null
        wait "$CLIENT_PID" 2>/dev/null
        CLIENT_PID=""
        return
    fi
    wait "$CLIENT_PID" 2>/dev/null || rc=$?
    CLIENT_PID=""
    local l
    l=$(leftovers)
    if [ "$rc" -eq 0 ] && [ -z "$l" ] && ! grep -qE "$_SANITIZER_RE" "$CLIENT_LOG"; then
        pass "$name"
    else
        fail "$name" "exit $rc" "$l"
        _dump_sanitizer_log "client" "$CLIENT_LOG"
        if grep -qE "$_SANITIZER_RE" "$CLIENT_LOG"; then SANITIZER_FAIL=1; fi
    fi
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
        --log-level info >"$SERVER_LOG" 2>&1 &
    SERVER_PID=$!
    sleep 2
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "=== FAIL: server process died ==="
        cat "$SERVER_LOG"
        exit 1
    fi
}

stop_server() {
    stop_and_check_sanitizer "$SERVER_PID" "server" "$SERVER_LOG" || SANITIZER_FAIL=1
    SERVER_PID=""
}

# bounce_server: a new server instance with the same key. The client's next
# packets reach a server that does not know the connection, and its stateless
# reset (keyed from the same TLS key) tells the client the connection is gone
# (a stopped server alone is noticed only at the 120 s idle timeout).
bounce_server() {
    stop_server
    start_server
    ip netns exec "$NS_CLIENT" ping -c 5 -i 0.2 -W 1 "$TUN_PEER" >/dev/null 2>&1 || true
}

# rawc.py <socket> pipeline|window <config json file> | <method for the order check>
cat >"${WORK_DIR}/rawc.py" <<'PY'
import json, socket, sys

def conn(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    s.connect(path)
    f = s.makefile("r")
    send(s, 1, "system.hello", {"cmp_versions": ["1.0"]})
    r = json.loads(f.readline())
    assert "result" in r, r
    return s, f

def send(s, i, method, params=None):
    m = {"jsonrpc": "2.0", "id": i, "method": method}
    if params is not None:
        m["params"] = params
    s.sendall((json.dumps(m) + "\n").encode())

path, mode = sys.argv[1], sys.argv[2]
if mode == "pipeline":
    cfg = json.load(open(sys.argv[3]))
    s, f = conn(path)
    # one write: both lines are in the endpoint's buffer before either is dispatched
    s.sendall((json.dumps({"jsonrpc": "2.0", "id": 2, "method": "session.disconnect"}) + "\n" +
               json.dumps({"jsonrpc": "2.0", "id": 3, "method": "session.connect",
                           "params": {"config": cfg}}) + "\n").encode())
    print(json.dumps({"disconnect": json.loads(f.readline()),
                      "connect": json.loads(f.readline())}))
elif mode == "window":
    cfg = json.load(open(sys.argv[3]))
    s1, f1 = conn(path)
    s2, f2 = conn(path)
    send(s1, 2, "session.disconnect")
    send(s2, 2, "session.connect", {"config": cfg})
    print(json.dumps({"disconnect": json.loads(f1.readline()),
                      "connect": json.loads(f2.readline())}))
else:
    s, f = conn(path)
    send(s, 2, "events.subscribe", {"types": ["session.closed"]})
    r = json.loads(f.readline())
    assert "result" in r, r
    send(s, 3, mode)
    order = []
    while len(order) < 2:
        m = json.loads(f.readline())
        if m.get("id") == 3:
            order.append("reply")
        elif m.get("method") == "events.notify":
            order.append("closed")
    print(" ".join(order))
PY

# =================================================================
#  Topology
# =================================================================

echo "=== Setting up network namespaces ==="
ip netns add "$NS_SERVER"
ip netns add "$NS_CLIENT"
ip link add "$VETH_C" type veth peer name "$VETH_S"
ip link set "$VETH_C" netns "$NS_CLIENT"
ip link set "$VETH_S" netns "$NS_SERVER"
ip netns exec "$NS_CLIENT" ip addr add 10.100.0.2/24 dev "$VETH_C"
ip netns exec "$NS_SERVER" ip addr add "${SERVER_ADDR}/24" dev "$VETH_S"
ip netns exec "$NS_CLIENT" ip link set "$VETH_C" up
ip netns exec "$NS_SERVER" ip link set "$VETH_S" up
ip netns exec "$NS_CLIENT" ip link set lo up
ip netns exec "$NS_SERVER" ip link set lo up
ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$SERVER_ADDR" >/dev/null || {
    echo "=== FAIL: underlay not reachable ==="
    exit 1
}
mkdir -p "$NETNS_ETC"
printf '%s\n' "$RESOLV_ORIG" >"$RESOLV"
echo "OK: netns topology created"

start_server
write_persistent_config
write_json "$WORK_DIR/good.json" "$GOOD_BASE"
write_json "$WORK_DIR/good_noreconnect.json" "dict($GOOD_BASE, reconnect=False)"
write_json "$WORK_DIR/good_reconnect.json" "dict($GOOD_BASE, reconnect=True, reconnect_interval=10)"
write_json "$WORK_DIR/badkey_noreconnect.json" "dict($GOOD_BASE, auth_key='${BAD_PSK}', reconnect=False)"
write_json "$WORK_DIR/badkey_reconnect.json" "dict($GOOD_BASE, auth_key='${BAD_PSK}', reconnect=True)"
write_json "$WORK_DIR/unresolvable.json" "dict($GOOD_BASE, server_addr='no-such-host.invalid:4433')"
write_json "$WORK_DIR/badiface.json" "dict($GOOD_BASE, paths=['nosuchif0'])"
write_json "$WORK_DIR/tunfail.json" "dict($GOOD_BASE, tun_name='lo')"
write_json "$WORK_DIR/baddns.json" "dict($GOOD_BASE, dns=['dns.example'])"
write_json "$WORK_DIR/unreachable.json" "dict($GOOD_BASE, server_addr='10.100.0.99:4433', reconnect=False)"
write_json "$WORK_DIR/unreachable_reconnect.json" "dict($GOOD_BASE, server_addr='10.100.0.99:4433', reconnect=True, reconnect_interval=1)"

CONNECTED='r["session"]["state"] == "connected"'
CLOSED_CLEAN='r["session"]["state"] == "closed" and r["session"]["last_error"] is None'

# =================================================================
#  P1: C1-C6, C19, then two SIGINTs while connected (C15)
# =================================================================

echo ""
echo "=== C1: persistent client without a server ==="
start_persistent || exit 1
check "C1  closed, no last_error, no paths" 5 "$CLOSED_CLEAN and r['paths'] == []"
ctl --json version
if [ "$CTL_RC" -eq 0 ] && [ "$(py_file "$WORK_DIR/ctl.out" "'session' in r['endpoint']['capabilities']")" = "True" ]; then
    pass "C1  capability session"
else
    fail "C1  capability session" "$(ctl_report)"
fi
if [ "$CTL_RC" -eq 0 ] && [ "$(py_file "$WORK_DIR/ctl.out" "r['endpoint']['role']")" = "user" ]; then
    pass "C1  endpoint role user"
else
    fail "C1  endpoint role user" "$(ctl_report)"
fi
check "C1  session.generation 0" 5 "r['session']['generation'] == 0"
check "C1  client_process.instance_id is 32 lowercase hex digits" 5 \
    "__import__('re').fullmatch('[0-9a-f]{32}', r['client_process']['instance_id'])"
IID=$(jq_status "r['client_process']['instance_id']")

echo ""
echo "=== C2: connect ==="
mark_events
expect_ctl "C2  connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C2  connected, reconnect_count 0" 5 "$CONNECTED and r['session']['reconnect_count'] == 0"
check "C2  session.generation >= 1" 5 "r['session']['generation'] >= 1"
G1=$(jq_status "r['session']['generation']")
check_events "C2  every event of the start carries session_generation G1" \
    "sorted(set(e['session_generation'] for e in r if e['sequence'] > ${EV_MARK}))" "[$G1]"
if ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUN_PEER" >/dev/null 2>&1; then
    pass "C2  ping through the tunnel"
else
    fail "C2  ping through the tunnel"
fi

echo ""
echo "=== C3: connect while connected ==="
expect_ctl "C3  second connect: exit 6, error 1015" 6 1015 --json connect --config "$WORK_DIR/good.json"

echo ""
echo "=== C4/C5: disconnect ==="
mark_events
expect_ctl "C4  disconnect exits 0" 0 - disconnect
check "C4  closed, no last_error" 10 "$CLOSED_CLEAN"
check_closed_info_since_mark "C4  the disconnect's session.closed is info"
check_alive "C4  process alive"
check_no_leftovers "C4  no kill switch, route or DNS override left"
expect_ctl "C5  disconnect again exits 0" 0 - disconnect

echo ""
echo "=== C5b: dns that is not an IP address ==="
expect_ctl "C5b host name in dns: exit 6, error 1002" 6 1002 --json connect --config "$WORK_DIR/baddns.json"
if [ "$(py_file "$WORK_DIR/ctl.out" "'invalid DNS server 1' in r['error']['message']")" = "True" ]; then
    pass "C5b the message names the DNS server"
else
    fail "C5b the message names the DNS server" "$(ctl_report)"
fi
check "C5b still closed" 5 "$CLOSED_CLEAN"

echo ""
echo "=== C19: a config that grows past 60 KiB as sent ==="
python3 -c 'import sys; open(sys.argv[1], "w").write("{\"pad\":[" + ",".join(["1e9"] * (59 * 1024 // 4)) + "]}")' "$WORK_DIR/big.json"
expect_ctl "C19 config over 60 KiB as sent: exit 2, code -32602" 2 -32602 --json connect --config "$WORK_DIR/big.json"

echo ""
echo "=== C6: connect again, reconnect ==="
expect_ctl "C6  connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C6  connected, reconnect_count 0" 5 "$CONNECTED and r['session']['reconnect_count'] == 0"
check "C6  session.generation above G1" 5 "r['session']['generation'] > $G1"
expect_ctl "C6  reconnect exits 0" 0 - reconnect
check "C6  connected after reconnect, reconnect_count 0" 5 "$CONNECTED and r['session']['reconnect_count'] == 0"
G_PREV=$(jq_status "r['session']['generation']")
ctl --json reconnect --no-wait
if [ "$CTL_RC" -eq 0 ] && [ "$(py_file "$WORK_DIR/ctl.out" "list(r) == ['session_generation'] and type(r['session_generation']) is int and r['session_generation'] > $G_PREV")" = "True" ]; then
    pass "C6  reconnect --no-wait --json prints only session_generation, above $G_PREV"
else
    fail "C6  reconnect --no-wait --json prints only session_generation, above $G_PREV" "$(ctl_report)"
fi
N=$(py_file "$WORK_DIR/ctl.out" "r['session_generation']")
check "C6  session.generation N, connected" 10 "r['session']['generation'] == $N and $CONNECTED"
check_events "C6  the newest session.connected carries N" \
    "[e['session_generation'] for e in r if e['type'] == 'session.connected'][-1:]" "[$N]"
check "C6  instance_id unchanged since C1" 5 "r['client_process']['instance_id'] == '$IID'"

echo ""
echo "=== C15a: two SIGINTs 20 ms apart while connected (after a reconnect) ==="
signal_exit "C15 SIGINT x2 after a reconnect: exit 0, nothing left" INT INT

# =================================================================
#  P2: C7-C9, then SIGTERM after a failed start (C15)
# =================================================================

echo ""
echo "=== C7: wrong key, no reconnect ==="
start_persistent || exit 1
check "C7  a new process: instance_id differs from C1's" 5 "r['client_process']['instance_id'] != '$IID'"
ctl --json connect --config "$WORK_DIR/badkey_noreconnect.json"
lines=$(wc -l <"$WORK_DIR/ctl.out")
if [ "$CTL_RC" -eq 6 ] && [ "$lines" -eq 1 ] && [ ! -s "$WORK_DIR/ctl.err" ] &&
    [ "$(ctl_error_code)" != "none" ]; then
    pass "C7  exit 6, one JSON error line on stdout, empty stderr"
else
    fail "C7  exit 6, one JSON error line on stdout, empty stderr" "lines $lines" "$(ctl_report)"
fi
check "C7  last_error set" 5 "r['session']['last_error'] is not None"
check_alive "C7  process alive"
expect_ctl "C7  disconnect exits 0" 0 - disconnect
expect_ctl "C7  connect with the right key exits 0" 0 - connect --config "$WORK_DIR/good.json"
expect_ctl "C7  disconnect exits 0 (again)" 0 - disconnect
check "C7  closed" 10 "$CLOSED_CLEAN"

echo ""
echo "=== C8: wrong key, reconnect on ==="
expect_ctl "C8  connect exits 6" 6 - connect --config "$WORK_DIR/badkey_reconnect.json"
check "C8  last_error set" 5 "r['session']['last_error'] is not None"
expect_ctl "C8  disconnect exits 0" 0 - disconnect
check "C8  closed, no last_error" 10 "$CLOSED_CLEAN"

echo ""
echo "=== C8b: disconnect while waiting to reconnect ==="
expect_ctl "C8b connect exits 0" 0 - connect --config "$WORK_DIR/good_reconnect.json"
bounce_server
if wait_status 30 "r['session']['state'] == 'reconnecting' and r['session']['next_retry_at'] is not None"; then
    pass "C8b reconnecting with next_retry_at"
    mark_events
    expect_ctl "C8b disconnect exits 0" 0 - disconnect
    check "C8b closed, no last_error" 10 "$CLOSED_CLEAN"
    check_closed_info_since_mark "C8b the disconnect's session.closed is info"
    # past the 10 s retry timer: it must not fire on the destroyed client
    sleep 12
    check_alive "C8b alive past the retry timer"
    check "C8b still closed past the retry timer" 3 "$CLOSED_CLEAN"
else
    fail "C8b reconnecting with next_retry_at"
    dump_status
fi

echo ""
echo "=== C9: unresolvable host ==="
expect_ctl "C9  connect exits 6" 6 - connect --config "$WORK_DIR/unresolvable.json"
check "C9  last_error 1005" 5 "r['session']['last_error'] is not None and r['session']['last_error']['code'] == 1005"
mark_events
ctl --json connect --no-wait --config "$WORK_DIR/unresolvable.json"
if [ "$CTL_RC" -eq 0 ] && [ "$(py_file "$WORK_DIR/ctl.out" "list(r) == ['session_generation'] and type(r['session_generation']) is int")" = "True" ]; then
    pass "C9  connect --no-wait --json prints session_generation"
else
    fail "C9  connect --no-wait --json prints session_generation" "$(ctl_report)"
fi
N=$(py_file "$WORK_DIR/ctl.out" "r['session_generation']")
# last_error is 1005 from the start above too: only the generation tells the two apart
check "C9  --no-wait start: session.generation N" 5 "r['session']['generation'] == $N"
check "C9  --no-wait start: closed" 5 "r['session']['state'] == 'closed'"
check_events "C9  the one session.closed of the failed start carries N" \
    "[e['session_generation'] for e in r if e['type'] == 'session.closed' and e['sequence'] > ${EV_MARK}]" "[$N]"
signal_exit "C15 SIGTERM after a failed start: exit 0, nothing left" TERM

# =================================================================
#  P3: C10-C14, C16, then SIGTERM after a disconnect (C15)
# =================================================================

echo ""
echo "=== C10: unknown interface ==="
start_persistent || exit 1
expect_ctl "C10 connect exits 6" 6 - connect --config "$WORK_DIR/badiface.json"
check "C10 last_error set" 5 "r['session']['last_error'] is not None"
check_alive "C10 process alive"
expect_ctl "C10 next connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C10 connected" 5 "$CONNECTED"
expect_ctl "C10 disconnect exits 0" 0 - disconnect

echo ""
echo "=== C10b: tunnel setup failure ==="
mark_events
expect_ctl "C10b connect exits 6" 6 - connect --config "$WORK_DIR/tunfail.json"
check "C10b closed with last_error 1003" 5 "r['session']['state'] == 'closed' and r['session']['last_error'] is not None and r['session']['last_error']['code'] == 1003"
if events_get; then
    v=$(py_file "$WORK_DIR/events.json" "[(e['severity'], (e['data']['last_error'] or {}).get('code')) for e in r if e['type'] == 'session.closed' and e['sequence'] > ${EV_MARK}][-1:]")
    if [ "$v" = '[["error", 1003]]' ]; then pass "C10b session.closed is error with 1003"; else fail "C10b session.closed is error with 1003" "newest session.closed after sequence ${EV_MARK}: $v"; fi
else
    fail "C10b session.closed is error with 1003" "mqvpnctl events did not answer"
fi
check_alive "C10b process alive"
expect_ctl "C10b next connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C10b connected" 5 "$CONNECTED"
expect_ctl "C10b disconnect exits 0" 0 - disconnect

echo ""
echo "=== C11: server gone, no reconnect ==="
expect_ctl "C11 connect exits 0" 0 - connect --config "$WORK_DIR/good_noreconnect.json"
bounce_server
check "C11 closed with last_error" 30 "r['session']['state'] == 'closed' and r['session']['last_error'] is not None"
check_alive "C11 process alive"
check_no_leftovers "C11 nothing left behind"
expect_ctl "C11 connect again exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C11 connected again" 5 "$CONNECTED"

echo ""
echo "=== C12: disconnect and connect back to back on one connection ==="
# outcome <rawc output>: ok (both succeed), active (disconnect ok, connect 1015), else other
outcome() {
    python3 -c '
import json, sys
r = json.loads(sys.argv[1])
d, c = r["disconnect"], r["connect"]
if "result" in d and "result" in c: print("ok")
elif "result" in d and c.get("error", {}).get("code") == 1015: print("active")
else: print("other")
' "$1" 2>&1
}
out=$(python3 "$WORK_DIR/rawc.py" "$SOCK" pipeline "$WORK_DIR/good.json" 2>&1)
if [ "$(outcome "$out")" = "ok" ]; then
    pass "C12 both replies succeed"
else
    fail "C12 both replies succeed" "$out"
fi
check "C12 connected after the connect" 10 "$CONNECTED"

echo ""
echo "=== C12b: disconnect, then connect on another connection ==="
out=$(python3 "$WORK_DIR/rawc.py" "$SOCK" window "$WORK_DIR/good.json" 2>&1)
branch=$(outcome "$out")
echo "C12b branch: $branch"
case $branch in
    ok)
        pass "C12b connect read after the disconnect: both replies succeed"
        check "C12b connected after the connect" 10 "$CONNECTED"
        ;;
    active)
        pass "C12b connect read before the disconnect: connect 1015, disconnect ok"
        check "C12b closed, no last_error" 10 "$CLOSED_CLEAN"
        check_alive "C12b process alive"
        expect_ctl "C12b fresh connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
        check "C12b connected after the fresh connect" 5 "$CONNECTED"
        ;;
    *) fail "C12b replies match a legal read order" "$out" ;;
esac

echo ""
echo "=== C13: reply before the session.closed notification ==="
for m in session.disconnect session.reconnect; do
    if [ "$m" = session.reconnect ]; then
        expect_ctl "C13 connect for $m" 0 - connect --config "$WORK_DIR/good.json"
    fi
    out=$(python3 "$WORK_DIR/rawc.py" "$SOCK" "$m" 2>&1)
    if [ "$out" = "reply closed" ]; then
        pass "C13 $m: reply, then session.closed"
    else
        fail "C13 $m: reply, then session.closed" "got: $out"
    fi
done
check "C13 connected after the reconnect" 10 "$CONNECTED"
expect_ctl "C13 disconnect exits 0" 0 - disconnect

echo ""
echo "=== C16: disconnect while connect waits ==="
"$CTL" --endpoint "$SOCK" --timeout 30 connect --config "$WORK_DIR/unreachable.json" \
    >"$WORK_DIR/wait.out" 2>"$WORK_DIR/wait.err" &
WAIT_PID=$!
if wait_status 10 "r['session']['state'] == 'connecting'"; then
    expect_ctl "C16 disconnect exits 0" 0 - disconnect
    wrc=0
    wait "$WAIT_PID" || wrc=$?
    if [ "$wrc" -eq 6 ]; then
        pass "C16 waiting connect exits 6"
    else
        fail "C16 waiting connect exits 6" "exit $wrc, stdout: $(cat "$WORK_DIR/wait.out"), stderr: $(cat "$WORK_DIR/wait.err")"
    fi
else
    fail "C16 session connecting"
    dump_status
    kill "$WAIT_PID" 2>/dev/null
    wait "$WAIT_PID" 2>/dev/null
fi
check "C16 closed, no last_error" 10 "$CLOSED_CLEAN"

echo ""
echo "=== C20: a server address that never answers ==="
# no ARP answer for .99: the handshake stalls until the watchdog gives up
mark_events
ctl --json connect --no-wait --config "$WORK_DIR/unreachable.json"
N=$(py_file "$WORK_DIR/ctl.out" "r['session_generation']")
wait_status 30 "r['session']['generation'] == $N and r['session']['state'] == 'closed'"
echo "C20 no reconnect: status.get last_error: $(jq_status "r['session']['last_error']")"
check "C20 no reconnect: closed with last_error 1004" 5 \
    "r['session']['state'] == 'closed' and r['session']['last_error'] is not None and r['session']['last_error']['code'] == 1004"
# [type, last_error code] of each path.* event with a last_error, and of the
# session.closed, in order
FAILED_PATHS="[[e['type'], (e['data'].get('last_error') or {}).get('code')] for e in r if e['sequence'] > ${EV_MARK} and (e['type'] == 'session.closed' or (e['type'].startswith('path.') and e['data'].get('last_error')))]"
echo "C20 no reconnect: path.* events with a last_error, and session.closed: $(events_get && py_file "$WORK_DIR/events.json" "$FAILED_PATHS")"
check_events "C20 no reconnect: a path.* event with last_error 1004, then session.closed" \
    "(lambda v: len(v) >= 2 and v[-1] == ['session.closed', 1004] and all(t.startswith('path.') and c == 1004 for t, c in v[:-1]))($FAILED_PATHS)" "True"

mark_events
ctl --json connect --no-wait --config "$WORK_DIR/unreachable_reconnect.json"
RECONNECTING="[e['data']['last_error'] for e in r if e['type'] == 'session.reconnecting' and e['sequence'] > ${EV_MARK}]"
end=$((SECONDS + 60))
seen=""
while [ "$SECONDS" -lt "$end" ]; do
    if status_get; then
        s=$(jq_status "[r['session']['state'], r['session']['last_error']]")
        if [ "$s" != "$seen" ]; then echo "C20 reconnect: status.get [state, last_error]: $s"; seen=$s; fi
    fi
    if events_get && [ "$(py_file "$WORK_DIR/events.json" "len($RECONNECTING) >= 2")" = "True" ]; then break; fi
    sleep 0.2
done
echo "C20 reconnect: last_error of each session.reconnecting: $(py_file "$WORK_DIR/events.json" "$RECONNECTING")"
check_events "C20 reconnect: two or more session.reconnecting, each with 1004" \
    "len($RECONNECTING) >= 2 and all(e is not None and e['code'] == 1004 for e in $RECONNECTING)" "True"
check "C20 reconnect: status.get's path has last_error 1004" 5 \
    "any(p['last_error'] is not None and p['last_error']['code'] == 1004 for p in r['paths'])"
echo "C20 reconnect: status.get paths [state, last_error]: $(jq_status "[[p['state'], p['last_error']] for p in r['paths']]")"
expect_ctl "C20 disconnect exits 0" 0 - disconnect
check "C20 closed, no last_error after the disconnect" 10 "$CLOSED_CLEAN"
echo "C20 after the disconnect: status.get last_error: $(jq_status "r['session']['last_error']")"

echo ""
echo "=== C14: the auth key is not in events.list ==="
if events_get; then
    case $(cat "$WORK_DIR/events.raw") in
        *"$PSK"*) fail "C14 the auth key appears in events.list" ;;
        *) pass "C14 the auth key is absent from events.list" ;;
    esac
else
    fail "C14 events.list answered"
fi
signal_exit "C15 SIGTERM while closed, after a disconnect: exit 0, nothing left" TERM

# =================================================================
#  C15: SIGTERM right after connect --no-wait / reconnect --no-wait
# =================================================================

echo ""
echo "=== C15: SIGTERM right after connect --no-wait ==="
start_persistent || exit 1
ctl connect --no-wait --config "$WORK_DIR/good.json"
[ "$CTL_RC" -eq 0 ] || fail "C15 connect --no-wait exits 0" "$(ctl_report)"
signal_exit "C15 SIGTERM right after connect --no-wait: exit 0, nothing left" TERM

echo ""
echo "=== C15: SIGTERM right after reconnect --no-wait ==="
start_persistent || exit 1
expect_ctl "C15 connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
ctl reconnect --no-wait
[ "$CTL_RC" -eq 0 ] || fail "C15 reconnect --no-wait exits 0" "$(ctl_report)"
signal_exit "C15 SIGTERM right after reconnect --no-wait: exit 0, nothing left" TERM

# =================================================================
#  C17: DNS override and kill switch left by a killed process
# =================================================================

echo ""
echo "=== C17: restart after SIGKILL with DNS and kill switch applied ==="
start_persistent || exit 1
expect_ctl "C17 connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
check "C17 connected" 5 "$CONNECTED"
if [ "$(cat "$RESOLV")" != "$RESOLV_ORIG" ] && [ -e "$DNS_BACKUP" ]; then
    pass "C17 DNS override applied"
else
    fail "C17 DNS override applied" "resolv.conf: $(cat "$RESOLV")"
fi
if [ -n "$(ks_rules)" ]; then
    pass "C17 kill switch applied"
else
    fail "C17 kill switch applied" "no MQVPN-KS rule in iptables or ip6tables"
fi
kill -KILL "$CLIENT_PID" 2>/dev/null
wait "$CLIENT_PID" 2>/dev/null
CLIENT_PID=""
start_persistent || exit 1
if [ "$(cat "$RESOLV")" = "$RESOLV_ORIG" ] && [ ! -e "$DNS_BACKUP" ]; then
    pass "C17 DNS restored at start"
else
    fail "C17 DNS restored at start" "resolv.conf: $(cat "$RESOLV")"
fi
KS_LEFT=$(ks_rules)
if [ -z "$KS_LEFT" ]; then
    pass "C17 kill switch removed at start"
else
    fail "C17 kill switch removed at start" "$KS_LEFT"
fi
stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
CLIENT_PID=""

# =================================================================
#  C14: a session at LogLevel = debug
# =================================================================

echo ""
echo "=== C14: a session logged at debug level ==="
sed 's/^LogLevel = info$/LogLevel = debug/' "${WORK_DIR}/persistent.conf" >"${WORK_DIR}/persistent_debug.conf"
start_client "${WORK_DIR}/persistent_debug.conf"
if wait_status 15 "r['session']['state'] == 'closed'"; then
    expect_ctl "C14 debug client: connect exits 0" 0 - connect --config "$WORK_DIR/good.json"
    expect_ctl "C14 debug client: disconnect exits 0" 0 - disconnect
    check "C14 debug client: closed" 10 "$CLOSED_CLEAN"
else
    fail "C14 debug client answered status.get"
    dump_status
fi
stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
CLIENT_PID=""
DEBUG_LOG="$CLIENT_LOG"
# the check below must not pass on a log that never reached debug level
case $(cat "$DEBUG_LOG") in
    *"[DBG]"*) pass "C14 debug client logged at debug level" ;;
    *) fail "C14 debug client logged at debug level" "no [DBG] line in $(basename "$DEBUG_LOG")" ;;
esac
case $(cat "$DEBUG_LOG") in
    *"$PSK"*) fail "C14 the auth key appears in the debug-level log" ;;
    *) pass "C14 the auth key is absent from the debug-level log" ;;
esac

# =================================================================
#  C18: default mode
# =================================================================

echo ""
echo "=== C18: default mode ==="
cat >"${WORK_DIR}/default.conf" <<CONF
[Server]
Address = ${SERVER_ADDR}:4433
Insecure = true

[Auth]
Key = ${PSK}

[Interface]
LogLevel = info

[ClientManagement]
Enabled = true
Endpoint = ${SOCK}
CONF
start_client "${WORK_DIR}/default.conf"
check "C18 default-mode client connected" 20 "$CONNECTED"
ctl --json version
if [ "$CTL_RC" -eq 0 ] && [ "$(py_file "$WORK_DIR/ctl.out" "'session' not in r['endpoint']['capabilities']")" = "True" ]; then
    pass "C18 no session capability"
else
    fail "C18 no session capability" "$(ctl_report)"
fi
ctl --json disconnect
if [ "$(ctl_error_code)" = "-32006" ]; then
    pass "C18 session.disconnect is -32006"
else
    fail "C18 session.disconnect is -32006" "$(ctl_report)"
fi
check "C18 still connected" 3 "$CONNECTED"
stop_and_check_sanitizer "$CLIENT_PID" "client" "$CLIENT_LOG" || SANITIZER_FAIL=1
CLIENT_PID=""

# =================================================================
#  C14: the auth key in the client logs
# =================================================================

key_hit=""
for f in "$WORK_DIR"/client*.log; do
    case $(cat "$f") in
        *"$PSK"*) key_hit="$key_hit $(basename "$f")" ;;
    esac
done
if [ -z "$key_hit" ]; then
    pass "C14 the auth key is absent from every client log"
else
    fail "C14 the auth key appears in client logs:$key_hit"
fi

echo ""
echo "=== ${PASS} passed, ${FAIL} failed ==="
