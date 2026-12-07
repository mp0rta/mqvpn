#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_desktop_service_test.sh — mqvpn-desktop.service with real systemd
#
# The packaged desktop unit runs a persistent client whose management socket
# is open to the mqvpn group. A drop-in replaces only ExecStart= to run the
# shipped command inside a network namespace (the kill switch would otherwise
# block this host); every other directive is the shipped one.
#
# Cases:
#   D1  start with no /etc/mqvpn and no DNS backup: active, the socket is
#       root:mqvpn 0660, session.generation 0, instance_id 32 hex digits
#   D2  a member of mqvpn: status is closed, role user, connect (generation
#       1), ping through the tunnel, disconnect
#   D3  a user outside mqvpn: permission denied on the socket
#   D4  connect with the kill switch on: connected (generation 2), then
#       disconnect; /run is writable in the unit's sandbox (legacy iptables
#       locks there); after systemctl restart: a new instance_id, generation 0
#   D5  a client whose config names no SocketGroup (mqvpn-client@test1 with
#       [ClientManagement] Enabled): even a member of mqvpn is denied
#   D6  mqvpn-desktop while test1 holds the endpoint: the unit fails with an
#       endpoint error and test1's socket stays usable
#
# Topology:
#   dt-client                  dt-server
#     dt-veth-c ──────────────── dt-veth-s     192.168.110.0/24
#
# Everything it adds to the host (users, group, drop-ins, namespaces, a
# moved /etc/mqvpn, the DNS backup) is put back by the EXIT trap.
#
# Prerequisites: systemd, jq, mqvpn installed via
#   `cmake --install . --prefix /usr/local`
# Usage: sudo scripts/ci_e2e/run_desktop_service_test.sh

set -euo pipefail
unset MQVPN_CLIENT_ENDPOINT

PREFIX=/usr/local
UNIT_DIR="$PREFIX/lib/systemd/system"
DESKTOP=mqvpn-desktop.service
TEST1=mqvpn-client@test1.service
SOCK=/run/mqvpn/client.sock
NS_C=dt-client
NS_S=dt-server
SERVER_ADDR=192.168.110.2
TUN_PEER=10.0.0.1
USER_IN=mqvpn-e2e-in
USER_OUT=mqvpn-e2e-out
ETC_SAVED=/etc/mqvpn.desktop-e2e-saved
DNS_BACKUP=/etc/resolv.conf.mqvpn.bak
DROPIN_NAME=desktop-e2e.conf

WORK=""
SERVER_PID=""
ETC_MOVED=0
ETC_CREATED=0
BAK_EXISTED=0
GROUP_CREATED=0
USERS_CREATED=0
DROPINS_WRITTEN=0

pass() { echo "PASS: $1"; }
fail() {
    echo "FAIL: $1"
    shift
    local l
    for l in "$@"; do echo "      $l"; done
    dump_logs
    exit 1
}

dump_logs() {
    echo ""
    echo "--- systemctl status ---"
    systemctl status "$DESKTOP" "$TEST1" --no-pager 2>&1 || true
    echo "--- journalctl $DESKTOP ---"
    journalctl -u "$DESKTOP" --no-pager -n 60 2>&1 || true
    echo "--- journalctl $TEST1 ---"
    journalctl -u "$TEST1" --no-pager -n 60 2>&1 || true
    if [ -n "$WORK" ] && [ -f "$WORK/server.log" ]; then
        echo "--- server log ---"
        tail -n 40 "$WORK/server.log"
    fi
}

cleanup() {
    set +e # one failing step must not skip the restores after it
    echo ""
    echo "=== Cleanup ==="
    if [ "$DROPINS_WRITTEN" = 1 ]; then
        systemctl stop "$DESKTOP" "$TEST1" 2>/dev/null || true
        systemctl reset-failed "$DESKTOP" "$TEST1" 2>/dev/null || true
        rm -f "/run/systemd/system/$DESKTOP.d/$DROPIN_NAME" "/run/systemd/system/$TEST1.d/$DROPIN_NAME"
        rmdir "/run/systemd/system/$DESKTOP.d" "/run/systemd/system/$TEST1.d" 2>/dev/null || true
        systemctl daemon-reload 2>/dev/null || true
    fi
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [ "$ETC_CREATED" = 1 ]; then rm -rf /etc/mqvpn; fi
    if [ "$ETC_MOVED" = 1 ]; then mv "$ETC_SAVED" /etc/mqvpn; fi
    # The unit creates an empty backup; keep the host's as it was.
    if [ "$BAK_EXISTED" = 1 ]; then
        touch "$DNS_BACKUP"
    elif [ -f "$DNS_BACKUP" ] && [ ! -s "$DNS_BACKUP" ]; then
        rm -f "$DNS_BACKUP"
    fi
    if [ "$USERS_CREATED" = 1 ]; then
        userdel "$USER_IN" 2>/dev/null || true
        userdel "$USER_OUT" 2>/dev/null || true
    fi
    if [ "$GROUP_CREATED" = 1 ]; then groupdel mqvpn 2>/dev/null || true; fi
    ip netns del "$NS_C" 2>/dev/null || true
    ip netns del "$NS_S" 2>/dev/null || true
    if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
    echo "Cleanup done"
}

refuse() { echo "error: $1; not touching this host"; exit 1; }

# wait_for <seconds> <command...>: polls the command every 0.5 s.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    while [ "$SECONDS" -lt "$end" ]; do
        if "$@"; then return 0; fi
        sleep 0.5
    done
    "$@"
}

# ctl <user|root> <args...>: mqvpnctl on the default endpoint. Output (stdout
# and stderr) in CTL_OUT, exit status in CTL_RC.
CTL_RC=0
CTL_OUT=""
ctl() {
    local who=$1
    shift
    CTL_RC=0
    if [ "$who" = root ]; then
        CTL_OUT=$("$PREFIX/bin/mqvpnctl" "$@" 2>&1) || CTL_RC=$?
    else
        CTL_OUT=$(setpriv --reuid="$who" --regid="$(id -g "$who")" --init-groups \
            "$PREFIX/bin/mqvpnctl" "$@" 2>&1) || CTL_RC=$?
    fi
}

# session_state <user>: prints session.state from status --json, or the error.
session_state() {
    ctl "$1" --json status
    if [ "$CTL_RC" -ne 0 ]; then
        echo "status exit $CTL_RC: $CTL_OUT"
        return
    fi
    jq -r '.session.state' <<<"$CTL_OUT" 2>&1 || true
}

# status_jq <user> <jq filter>: prints the filter over status --json, or the error.
status_jq() {
    ctl "$1" --json status
    if [ "$CTL_RC" -ne 0 ]; then
        echo "status exit $CTL_RC: $CTL_OUT"
        return
    fi
    jq -r "$2" <<<"$CTL_OUT" 2>&1 || true
}

expect_generation() { # <name> <user> <want>
    local got
    got=$(status_jq "$2" '.session.generation')
    if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "session.generation: want $3, got $got"; fi
}

state_is() { [ "$(session_state "$1")" = "$2" ]; } # <user> <want>

# The socket file appears at bind(), before its owner and mode are set and
# before listen(): wait for an answer, not for the file.
endpoint_up() { "$PREFIX/bin/mqvpnctl" status >/dev/null 2>&1; }

expect_state() { # <name> <user> <want>
    local got
    got=$(session_state "$2")
    if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "session.state: want $3, got $got"; fi
}

# expect_denied <name> <user> <args...>: exit 4 and "permission denied", so
# that a missing binary (127) or a dead endpoint (5) cannot pass.
expect_denied() {
    local name=$1 who=$2
    shift 2
    ctl "$who" "$@"
    if [ "$CTL_RC" -eq 4 ] && [[ "$CTL_OUT" == *"permission denied"* ]]; then
        pass "$name"
    else
        fail "$name" "want exit 4 and 'permission denied', got exit $CTL_RC: $CTL_OUT"
    fi
}

sock_owner_mode() { stat -c '%U:%G %a' "$SOCK" 2>&1 || true; }

# shipped_execstart <unit file>: the ExecStart= command as packaged
shipped_execstart() {
    local cmd
    cmd=$(sed -n 's/^ExecStart=//p' "$1")
    if [ -z "$cmd" ]; then fail "no ExecStart= in $1"; fi
    echo "$cmd"
}

write_dropin() { # <unit> <shipped unit file>
    local cmd
    cmd=$(shipped_execstart "$2")
    mkdir -p "/run/systemd/system/$1.d"
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/ip netns exec %s %s\n' "$NS_C" "$cmd" \
        >"/run/systemd/system/$1.d/$DROPIN_NAME"
}

# ── Prerequisites ────────────────────────────────────────────────────────────

echo "=== Prerequisites ==="
[ "$(id -u)" -eq 0 ] || refuse "must run as root"
systemctl --version >/dev/null 2>&1 || refuse "systemd not available"
command -v jq >/dev/null || refuse "jq not found"
for f in "$PREFIX/bin/mqvpn" "$PREFIX/bin/mqvpnctl" "$UNIT_DIR/$DESKTOP" \
    "$UNIT_DIR/mqvpn-client@.service" "$PREFIX/share/mqvpn/desktop.conf" \
    "$PREFIX/lib/sysusers.d/mqvpn.conf"; do
    if [ ! -f "$f" ]; then
        echo "FAIL: $f not found — run: cd build && sudo cmake --install . --prefix /usr/local"
        exit 1
    fi
done
echo "OK: installed files present"

# Refuse before changing anything if this host is using what the test needs.
for u in "$DESKTOP" "$TEST1"; do
    if systemctl is-active --quiet "$u"; then refuse "$u is running"; fi
done
[ ! -e "$ETC_SAVED" ] || refuse "$ETC_SAVED exists (an earlier run did not finish)"
[ ! -s "$DNS_BACKUP" ] || refuse "$DNS_BACKUP is not empty"
for u in "$USER_IN" "$USER_OUT"; do
    if id "$u" >/dev/null 2>&1; then refuse "user $u exists"; fi
done
for d in "/run/systemd/system/$DESKTOP.d/$DROPIN_NAME" "/run/systemd/system/$TEST1.d/$DROPIN_NAME"; do
    [ ! -e "$d" ] || refuse "$d exists (an earlier run did not finish)"
done
if ip netns list | awk -v a="$NS_C" -v b="$NS_S" '$1 == a || $1 == b { f = 1 } END { exit !f }'; then
    refuse "netns $NS_C or $NS_S exists"
fi
if [ -S "$SOCK" ]; then refuse "$SOCK exists (another client is listening)"; fi

systemd-analyze verify "$UNIT_DIR/$DESKTOP" 2>&1 || true

trap cleanup EXIT
WORK=$(mktemp -d)
chmod 755 "$WORK"

# ── Setup ────────────────────────────────────────────────────────────────────

echo ""
echo "=== Setup ==="
ip netns add "$NS_S"
ip netns add "$NS_C"
ip link add dt-veth-c type veth peer name dt-veth-s
ip link set dt-veth-c netns "$NS_C"
ip link set dt-veth-s netns "$NS_S"
ip netns exec "$NS_C" ip addr add 192.168.110.1/24 dev dt-veth-c
ip netns exec "$NS_S" ip addr add "$SERVER_ADDR/24" dev dt-veth-s
for ns in "$NS_C" "$NS_S"; do ip netns exec "$ns" ip link set lo up; done
ip netns exec "$NS_C" ip link set dt-veth-c up
ip netns exec "$NS_S" ip link set dt-veth-s up
ip netns exec "$NS_C" ping -c 1 -W 1 "$SERVER_ADDR" >/dev/null
echo "OK: underlay"

PSK=$("$PREFIX/bin/mqvpn" --genkey 2>/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$WORK/server.key" -out "$WORK/server.crt" \
    -days 1 -nodes -subj "/CN=mqvpn-desktop-test" 2>/dev/null
cat >"$WORK/server.conf" <<EOF
[Interface]
Listen = $SERVER_ADDR:4433
Subnet = 10.0.0.0/24
TunName = mqvpn0

[TLS]
Cert = $WORK/server.crt
Key  = $WORK/server.key

[Auth]
Key = $PSK
EOF
ip netns exec "$NS_S" "$PREFIX/bin/mqvpn" --config "$WORK/server.conf" >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
wait_for 10 ip netns exec "$NS_S" ip link show mqvpn0 >/dev/null 2>&1 ||
    fail "server TUN mqvpn0 did not appear"
echo "OK: server running"

# No dns: the client would rewrite this host's resolv.conf.
printf '{"server_addr": "%s:4433", "insecure": true, "auth_key": "%s"}\n' \
    "$SERVER_ADDR" "$PSK" >"$WORK/good.json"
jq '. + {kill_switch: true}' "$WORK/good.json" >"$WORK/good_ks.json"
chmod 644 "$WORK"/*.json

# cmake --install does not run postinst: create the group the way it does.
if getent group mqvpn >/dev/null; then
    echo "OK: group mqvpn already exists"
else
    GROUP_CREATED=1
    if command -v systemd-sysusers >/dev/null; then
        systemd-sysusers "$PREFIX/lib/sysusers.d/mqvpn.conf"
    else
        groupadd --system mqvpn
    fi
    getent group mqvpn >/dev/null || fail "group mqvpn was not created"
    echo "OK: group mqvpn created"
fi
USERS_CREATED=1
useradd --system --no-create-home --shell /usr/sbin/nologin -G mqvpn "$USER_IN"
useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_OUT"
echo "OK: users $USER_IN (in mqvpn) and $USER_OUT"

DROPINS_WRITTEN=1
write_dropin "$DESKTOP" "$UNIT_DIR/$DESKTOP"
write_dropin "$TEST1" "$UNIT_DIR/mqvpn-client@.service"
systemctl daemon-reload
echo "OK: drop-ins: $(sed -n 's/^ExecStart=\(..*\)/\1/p' "/run/systemd/system/$DESKTOP.d/$DROPIN_NAME")"

# ── D1: start without /etc/mqvpn and without the DNS backup ─────────────────

echo ""
echo "=== D1: start ==="
if [ -e /etc/mqvpn ]; then
    mv /etc/mqvpn "$ETC_SAVED"
    ETC_MOVED=1
fi
if [ -e "$DNS_BACKUP" ]; then
    BAK_EXISTED=1
    rm -f "$DNS_BACKUP"
fi
systemctl start "$DESKTOP"
wait_for 10 endpoint_up || fail "D1  socket" "$SOCK did not appear; unit is $(systemctl is-active "$DESKTOP" 2>&1)"
state=$(systemctl is-active "$DESKTOP" 2>&1) || true
if [ "$state" = active ]; then pass "D1  active"; else fail "D1  active" "is-active: $state"; fi
got=$(sock_owner_mode)
if [ "$got" = "root:mqvpn 660" ]; then pass "D1  socket root:mqvpn 0660"; else fail "D1  socket root:mqvpn 0660" "got: $got"; fi
expect_generation "D1  session.generation 0" root 0
IID=$(status_jq root '.client_process.instance_id')
if [[ "$IID" =~ ^[0-9a-f]{32}$ ]]; then pass "D1  instance_id is 32 lowercase hex digits"; else fail "D1  instance_id is 32 lowercase hex digits" "got: $IID"; fi

# ── D2: a member of mqvpn drives the session ─────────────────────────────────

echo ""
echo "=== D2: member of mqvpn ==="
expect_state "D2  status closed" "$USER_IN" closed
ctl "$USER_IN" --json version
role=$(jq -r '.endpoint.role' <<<"$CTL_OUT" 2>&1) || true
if [ "$CTL_RC" -eq 0 ] && [ "$role" = user ]; then
    pass "D2  endpoint role user"
else
    fail "D2  endpoint role user" "exit $CTL_RC, role $role: $CTL_OUT"
fi
ctl "$USER_IN" --timeout 20 connect --config "$WORK/good.json"
[ "$CTL_RC" -eq 0 ] || fail "D2  connect" "exit $CTL_RC: $CTL_OUT"
expect_state "D2  connected" "$USER_IN" connected
expect_generation "D2  session.generation 1" "$USER_IN" 1
if ip netns exec "$NS_C" ping -c 3 -W 2 "$TUN_PEER" >/dev/null 2>&1; then
    pass "D2  ping through the tunnel"
else
    fail "D2  ping through the tunnel" "$(ip netns exec "$NS_C" ip route 2>&1)"
fi
ctl "$USER_IN" disconnect
[ "$CTL_RC" -eq 0 ] || fail "D2  disconnect" "exit $CTL_RC: $CTL_OUT"
wait_for 5 state_is "$USER_IN" closed || true # disconnect answers at once
expect_state "D2  closed after disconnect" "$USER_IN" closed

# ── D3: a user outside mqvpn ─────────────────────────────────────────────────

echo ""
echo "=== D3: user outside mqvpn ==="
expect_denied "D3  outsider denied" "$USER_OUT" --json status

# ── D4: kill switch ──────────────────────────────────────────────────────────

echo ""
echo "=== D4: connect with the kill switch ==="
ctl "$USER_IN" --timeout 20 connect --config "$WORK/good_ks.json"
[ "$CTL_RC" -eq 0 ] || fail "D4  connect with the kill switch" "exit $CTL_RC: $CTL_OUT"
expect_state "D4  connected with the kill switch" "$USER_IN" connected
expect_generation "D4  session.generation 2" "$USER_IN" 2
ctl "$USER_IN" disconnect
[ "$CTL_RC" -eq 0 ] || fail "D4  disconnect" "exit $CTL_RC: $CTL_OUT"
wait_for 5 state_is "$USER_IN" closed || true
expect_state "D4  closed after disconnect" "$USER_IN" closed
# iptables-nft takes no lock, so D4 passes either way on an nf_tables host:
# check what legacy iptables needs (/run/xtables.lock) directly.
pid=$(systemctl show -p MainPID --value "$DESKTOP")
opts=$(findmnt -N "$pid" -no OPTIONS /run 2>&1) || true
if [[ "$opts" == rw,* ]]; then pass "D4  /run writable in the sandbox"; else fail "D4  /run writable in the sandbox" "pid $pid, /run options: $opts"; fi

# One restart only: StartLimitBurst=3 counts D1's start, this one and D6's.
systemctl restart "$DESKTOP"
wait_for 10 endpoint_up || fail "D4  socket after restart" "$SOCK did not answer; unit is $(systemctl is-active "$DESKTOP" 2>&1)"
got=$(status_jq root '.client_process.instance_id')
if [[ "$got" =~ ^[0-9a-f]{32}$ ]] && [ "$got" != "$IID" ]; then
    pass "D4  a new instance_id after restart"
else
    fail "D4  a new instance_id after restart" "before $IID, after $got"
fi
expect_generation "D4  session.generation 0 after restart" root 0

systemctl stop "$DESKTOP"
wait_for 10 test ! -e "$SOCK" || fail "desktop socket left after stop" "$(ls -l "$SOCK" 2>&1)"

# ── D5: a client with the default socket group ──────────────────────────────

echo ""
echo "=== D5: default SocketGroup (mqvpn-client@test1) ==="
mkdir /etc/mqvpn
ETC_CREATED=1
cat >/etc/mqvpn/client-test1.conf <<EOF
[Server]
Address  = $SERVER_ADDR:4433
Insecure = true

[Auth]
Key = $PSK

[ClientManagement]
Enabled = true
EOF
systemctl start "$TEST1"
wait_for 10 endpoint_up || fail "D5  test1 socket" "$SOCK did not appear; test1 is $(systemctl is-active "$TEST1" 2>&1)"
got=$(sock_owner_mode)
if [ "$got" = "root:root 660" ]; then pass "D5  socket root:root 0660"; else fail "D5  socket root:root 0660" "got: $got"; fi
expect_denied "D5  member of mqvpn denied" "$USER_IN" --json status
ctl root --json status
[ "$CTL_RC" -eq 0 ] || fail "D5  root reaches test1" "exit $CTL_RC: $CTL_OUT"
pass "D5  root reaches test1"

# ── D6: mqvpn-desktop while test1 holds the endpoint ───────────────────────

echo ""
echo "=== D6: endpoint in use ==="
inode=$(stat -c %i "$SOCK")
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl start "$DESKTOP"
# Restart=on-failure retries until StartLimitBurst= is spent.
if wait_for 40 systemctl is-failed --quiet "$DESKTOP"; then
    pass "D6  desktop failed"
else
    fail "D6  desktop failed" "$(systemctl show -p ActiveState,SubState,Result,NRestarts "$DESKTOP" 2>&1 | tr '\n' ' ')"
fi
journal=$(journalctl -u "$DESKTOP" --since "$since" --no-pager -o cat 2>&1) || true
if grep -q "mgmt ipc disabled: .*$SOCK" <<<"$journal" &&
    grep -q "persistent mode needs the management endpoint" <<<"$journal"; then
    pass "D6  journal has the endpoint error"
else
    fail "D6  journal has the endpoint error" "journal since $since:" "$journal"
fi
state=$(systemctl is-active "$TEST1" 2>&1) || true
now=$(stat -c %i "$SOCK" 2>&1) || true
ctl root --json status
if [ "$state" = active ] && [ "$now" = "$inode" ] && [ "$CTL_RC" -eq 0 ]; then
    pass "D6  test1 socket alive"
else
    fail "D6  test1 socket alive" "test1 $state, inode $inode -> $now, status exit $CTL_RC: $CTL_OUT"
fi

echo ""
echo "=========================================="
echo "  All desktop service tests passed!"
echo "=========================================="
