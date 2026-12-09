#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/ci_e2e/run_client_mgmt_ipc_test.sh [build-dir]      (default: build)
#
# Client management IPC integration test: mqvpnctl and a raw line client
# against mgmt_endpoint_host. No root, no netns, no VPN; runs on Linux, macOS
# and Windows (Git Bash). Every case prints PASS / FAIL / SKIP; the exit status
# is non-zero iff a case failed.
set -uo pipefail

BUILD_DIR=${1:-build}
PY=${PYTHON:-python3}
EXE=
HOST=$BUILD_DIR/tests/mgmt_endpoint_host
RAW=$BUILD_DIR/tests/mgmt_raw_client
CTL=$BUILD_DIR/mqvpnctl
IS_WIN=0
case "$(uname -s)" in
    MINGW* | MSYS*)
        IS_WIN=1
        EXE=.exe
        PY=${PYTHON:-python}
        HOST=$BUILD_DIR/tests/Release/mgmt_endpoint_host$EXE
        RAW=$BUILD_DIR/tests/Release/mgmt_raw_client$EXE
        CTL=$BUILD_DIR/Release/mqvpnctl$EXE
        ;;
esac
for b in "$HOST" "$RAW" "$CTL"; do
    if [ ! -x "$b" ]; then
        echo "missing binary: $b (build mqvpnctl mgmt_endpoint_host mgmt_raw_client first)"
        exit 2
    fi
done

# Short path: AF_UNIX sun_path is 104 bytes on macOS.
# T13 (root) also needs the build dir to be world-traversable so that
# $CTL is executable by nobody.
OWN_BASE=
T13D=
if [ -n "${RUNNER_TEMP:-}" ] && [ "${#RUNNER_TEMP}" -le 50 ]; then
    BASE=$RUNNER_TEMP
else
    BASE=$(mktemp -d /tmp/mgmt.XXXXXX)
    OWN_BASE=1
fi
[ -z "$OWN_BASE" ] || chmod 755 "$BASE"
TMPD=$BASE/mgmt-$$
mkdir -p "$TMPD" && chmod 755 "$TMPD"

PASS=0
FAIL=0
SKIP=0
PIDS=()

cleanup() {
    local p
    touch "$TMPD/t18.stop" 2>/dev/null
    for p in ${PIDS[@]+"${PIDS[@]}"}; do kill -KILL "$p" 2>/dev/null; done
    wait 2>/dev/null
    [ -z "$T13D" ] || rm -rf "$T13D"
    rm -rf "$TMPD"
    if [ -n "$OWN_BASE" ]; then rmdir "$BASE" 2>/dev/null; fi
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
skip() { SKIP=$((SKIP + 1)); echo "SKIP: $1 ($2)"; }

# -S is unreliable for an AF_UNIX reparse point under MSYS.
is_sock() { if [ "$IS_WIN" -eq 1 ]; then [ -e "$1" ]; else [ -S "$1" ]; fi; }

USE_PY_CLOCK=
_t=$(date +%s%N 2>/dev/null || true)
case "$_t" in '' | *[!0-9]*) USE_PY_CLOCK=1 ;; esac
now_ms() {
    if [ -n "$USE_PY_CLOCK" ]; then
        "$PY" -c 'import time;print(int(time.time()*1000))'
    else
        local t
        t=$(date +%s%N)
        echo $((t / 1000000))
    fi
}

# start_host NAME ARGS... : background host, stdout/stderr in $TMPD/NAME.{out,err}.
# Sets HPID. Returns 0 once "listening on" is in the file, 1 if it exited or
# never printed it within 10 s.
HPID=
# Windows has no SIGTERM that lets the host clean up: stop_host touches its stop
# file. Indexed by pid (plain array: macOS ships bash 3.2 without declare -A).
HSTOP=()
start_host() {
    local name=$1 i
    shift
    "$HOST" "$@" --stop-file "$TMPD/$name.stop" >"$TMPD/$name.out" 2>"$TMPD/$name.err" &
    HPID=$!
    HSTOP[$HPID]=$TMPD/$name.stop
    PIDS+=("$HPID")
    for i in $(seq 1 100); do
        if grep -q 'listening on' "$TMPD/$name.out"; then return 0; fi
        kill -0 "$HPID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

# wait_exit PID SECS : sets WRC to the exit status, or 999 after killing it.
WRC=
wait_exit() {
    local pid=$1 i
    for i in $(seq 1 $(($2 * 10))); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid"
            WRC=$?
            return 0
        fi
        sleep 0.1
    done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    WRC=999
    return 1
}

stop_host() {
    if [ "$IS_WIN" -eq 1 ]; then
        touch "${HSTOP[$1]}"
    else
        kill -TERM "$1" 2>/dev/null
    fi
    local r=0
    wait_exit "$1" 10 || r=1
    # the hosts are sanitizer builds: a non-zero exit at shutdown is a failure,
    # also for the callers that do not look at WRC
    if [ "$WRC" -ne 0 ]; then fail "host (PID $1) stopped uncleanly" "exit=$WRC"; fi
    return "$r"
}

# start_bind NAME ARGS... : background mgmt_raw_client --bind-only.
start_bind() {
    local name=$1 i
    shift
    "$RAW" --bind-only "$@" >"$TMPD/$name.out" 2>"$TMPD/$name.err" &
    HPID=$!
    PIDS+=("$HPID")
    for i in $(seq 1 100); do
        if grep -q '^bound ' "$TMPD/$name.out"; then return 0; fi
        kill -0 "$HPID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

HELLO='{"jsonrpc":"2.0","id":1,"method":"system.hello","params":{"cmp_versions":["1.0"]}}'
PING='{"jsonrpc":"2.0","id":%d,"method":"system.ping"}'
S=$TMPD/a.sock

# ---- T1: host up, socket and lock exist
if start_host h1 "$S" && is_sock "$S" && [ -e "$S.lock" ]; then
    pass "T1  host listens, socket and lock file exist"
    H1=$HPID
else
    fail "T1  host start" "stdout: $(cat "$TMPD/h1.out")" "stderr: $(cat "$TMPD/h1.err")"
    H1=$HPID
fi

# ---- T2: version, text
out=$("$CTL" --endpoint "$S" version 2>"$TMPD/err")
rc=$?
n=$(printf '%s\n' "$out" | wc -l)
if [ "$rc" -eq 0 ] && [ "$((n + 0))" -eq 3 ]; then
    pass "T2  mqvpnctl version (text): exit 0, 3 lines"
else
    fail "T2  mqvpnctl version (text)" "exit=$rc lines=$n" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T2b: --help / -h
out=$("$CTL" --help 2>"$TMPD/err")
rc=$?
if [ "$rc" -eq 0 ] && [ -n "$out" ]; then
    pass "T2b mqvpnctl --help: exit 0, non-empty stdout"
else
    fail "T2b mqvpnctl --help" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi
"$CTL" -h >/dev/null 2>"$TMPD/err"
rc=$?
if [ "$rc" -eq 0 ]; then
    pass "T2b mqvpnctl -h: exit 0"
else
    fail "T2b mqvpnctl -h" "exit=$rc" "stderr: $(cat "$TMPD/err")"
fi

# ---- T3: version, --json
out=$("$CTL" --endpoint "$S" --json version 2>"$TMPD/err")
rc=$?
if [ "$rc" -eq 0 ] && "$PY" -c '
import json, sys
d = json.load(sys.stdin)
assert d["schema_version"]
assert d["endpoint"]["role"] == "user"
' <<<"$out"; then
    pass "T3  mqvpnctl --json version: schema_version and endpoint.role"
else
    fail "T3  mqvpnctl --json version" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T4: no socket -> exit 5, JSON UNAVAILABLE, empty stderr
out=$("$CTL" --endpoint "$TMPD/none.sock" --json version 2>"$TMPD/err")
rc=$?
if [ "$rc" -eq 5 ] && [[ $out == *UNAVAILABLE* ]] && [ ! -s "$TMPD/err" ]; then
    pass "T4  no endpoint: exit 5, UNAVAILABLE in JSON, stderr empty"
else
    fail "T4  no endpoint" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T5: malformed line -> -32700, same connection still handshakes
out=$("$RAW" "$S" --lines 2 --payload "$(printf '{bad\n%s' "$HELLO")"$'\n' 2>"$TMPD/err")
rc=$?
l1=$(sed -n 1p <<<"$out")
l2=$(sed -n 2p <<<"$out")
if [ "$rc" -eq 0 ] && [[ $l1 == *-32700* ]] && [[ $l2 == *'"result"'* ]]; then
    pass "T5  malformed -> -32700, hello still works on the connection"
else
    fail "T5  malformed line" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T6: oversized line -> INVALID_REQUEST then EOF
out=$("$RAW" "$S" --lines 2 --fill 70000 2>"$TMPD/err")
rc=$?
if [ "$rc" -eq 3 ] && [[ $out == *INVALID_REQUEST* ]]; then
    pass "T6  70000-byte line: INVALID_REQUEST then EOF (exit 3)"
else
    fail "T6  oversized line" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T7: 4 requests in one payload, replies in order
p=$HELLO$'\n'
for i in 2 3 4; do p+=$(printf "$PING" "$i")$'\n'; done
out=$("$RAW" "$S" --lines 4 --payload "$p" 2>"$TMPD/err")
rc=$?
ids=$("$PY" -c '
import json, sys
print([json.loads(l)["id"] for l in sys.stdin if l.strip()])
' <<<"$out" 2>&1)
if [ "$rc" -eq 0 ] && [ "$ids" = "[1, 2, 3, 4]" ]; then
    pass "T7  4 requests in one payload: ids 1..4 in order"
else
    fail "T7  pipelined requests" "exit=$rc ids=$ids" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T8a: unsupported version -> -32002 with details.supported
out=$("$RAW" "$S" --lines 1 --payload '{"jsonrpc":"2.0","id":1,"method":"system.hello","params":{"cmp_versions":["9.9"]}}'$'\n' 2>"$TMPD/err")
rc=$?
if [ "$rc" -eq 0 ] && [[ $out == *-32002* ]] && [[ $out == *'"supported":["1.0"]'* ]]; then
    pass "T8a hello cmp_versions [9.9]: -32002, details.supported [1.0]"
else
    fail "T8a hello with an unsupported version" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T8c: reply followed by a junk line, both readable
out=$("$RAW" "$S" --lines 2 --payload "$HELLO"$'\njunk\n' 2>"$TMPD/err")
rc=$?
n=$(printf '%s\n' "$out" | wc -l)
if [ "$rc" -eq 0 ] && [ "$((n + 0))" -eq 2 ]; then
    pass "T8c reply + trailing junk line: both lines read"
else
    fail "T8c trailing junk" "exit=$rc lines=$n" "stdout: $out" "stderr: $(cat "$TMPD/err")"
fi

# ---- T9: mqvpnctl links no libmqvpn / xquic / libevent
case "$(uname -s)" in
    Linux)
        deps=$(ldd "$CTL" 2>&1)
        syms=$(nm -u "$CTL" 2>&1)
        ;;
    Darwin)
        deps=$(otool -L "$CTL" 2>&1)
        syms=$(nm -u "$CTL" 2>&1)
        ;;
    *) deps= syms= ;;
esac
if [ "$IS_WIN" -eq 1 ]; then
    skip "T9  link check" "Windows: dumpbin step in the workflow"
elif [ -z "$deps" ] || [ -z "$syms" ]; then
    fail "T9  link check" "ldd/otool or nm produced no output"
elif [[ $deps == *libmqvpn* || $deps == *xquic* || $deps == *libevent* ]] ||
    [[ $syms == *xqc_* || $syms == *mqvpn_client* || $syms == *mqvpn_server* || $syms == *event_base* ]]; then
    fail "T9  link check" "deps: $deps" "undefined symbols: $syms"
else
    pass "T9  mqvpnctl links no libmqvpn, xquic or libevent"
fi

# ---- T10: 4 concurrent versions
for i in 1 2 3 4; do
    "$CTL" --endpoint "$S" version >"$TMPD/t10.$i.out" 2>&1 &
    PIDS+=("$!")
    T10[i]=$!
done
bad=
for i in 1 2 3 4; do
    wait "${T10[i]}"
    r=$?
    [ "$r" -eq 0 ] || bad+=" #$i=$r($(cat "$TMPD/t10.$i.out"))"
done
if [ -z "$bad" ]; then pass "T10 4 concurrent mqvpnctl version: all exit 0"; else fail "T10 concurrent versions" "$bad"; fi

# ---- T10c: output that cannot be written is not a success
if [ "$IS_WIN" -eq 0 ] && [ -c /dev/full ]; then
    "$CTL" --endpoint "$S" version >/dev/full 2>"$TMPD/t10c.err"
    rc=$?
    if [ "$rc" -eq 1 ]; then pass "T10c stdout full -> exit 1"; else fail "T10c stdout full" "exit=$rc" "stderr: $(cat "$TMPD/t10c.err")"; fi
else
    skip "T10c stdout full" "no /dev/full (or Windows)"
fi

# ---- T10d: --json keeps a local error on stdout as JSON
long=$(printf 'a%.0s' $(seq 1 200))
out=$("$CTL" --json --endpoint "/tmp/$long" version 2>"$TMPD/t10d.err")
rc=$?
case "$out" in
    *MQVPN_CLIENT_INVALID_PARAMS*) json_ok=1 ;;
    *) json_ok=0 ;;
esac
if [ "$rc" -eq 2 ] && [ "$json_ok" -eq 1 ] && [ ! -s "$TMPD/t10d.err" ]; then
    pass "T10d --json long endpoint -> exit 2, JSON error on stdout"
else
    fail "T10d --json long endpoint" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/t10d.err")"
fi

# ---- T10b: connection limit reached -> BUSY reply (id null) -> exit 1, MQVPN_CLIENT_BUSY
BS=$TMPD/busy.sock
if start_host h10b "$BS" --max-conn 1 --handshake-ms 30000; then
    H10B=$HPID
    "$RAW" "$BS" --lines 0 --timeout-ms 20000 >/dev/null 2>&1 &
    HOLD=$!
    PIDS+=("$HOLD")
    sleep 0.5 # let the holder occupy the only slot
    out=$("$CTL" --endpoint "$BS" --json version 2>&1)
    rc=$?
    if [ "$rc" -eq 1 ] && [[ $out == *'"name":"MQVPN_CLIENT_BUSY"'* ]]; then
        pass "T10b --max-conn 1 held: mqvpnctl --json version -> exit 1, MQVPN_CLIENT_BUSY"
    else
        fail "T10b busy endpoint" "exit=$rc" "output: $out"
    fi
    kill -TERM "$HOLD" 2>/dev/null
    wait "$HOLD" 2>/dev/null
    stop_host "$H10B"
else
    fail "T10b host start" "stderr: $(cat "$TMPD/h10b.err")"
fi

# ---- T11: silent host, --timeout 1 -> exit 8 within 3 s
SS=$TMPD/silent.sock
if start_host h11 "$SS" --silent; then
    t0=$(now_ms)
    out=$("$CTL" --endpoint "$SS" --timeout 1 version 2>&1)
    rc=$?
    dt=$(($(now_ms) - t0))
    if [ "$rc" -eq 8 ] && [ "$dt" -le 3000 ]; then
        pass "T11 silent host: --timeout 1 -> exit 8 in ${dt} ms"
    else
        fail "T11 silent host" "exit=$rc elapsed=${dt}ms" "output: $out"
    fi
    stop_host "$HPID"
else
    fail "T11 silent host start" "stderr: $(cat "$TMPD/h11.err")"
fi

# ---- T12 / T12b: socket mode (POSIX)
if [ "$IS_WIN" -eq 1 ]; then
    skip "T12 SocketMode 0640" "Windows"
    skip "T12b default socket mode" "Windows"
else
    M=$TMPD/mode.sock
    if start_host h12 "$M" --mode 0640; then
        ls_out=$(ls -l "$M")
        if [ "${ls_out:0:10}" = "srw-r-----" ]; then
            pass "T12 --mode 0640 -> srw-r-----"
        else
            fail "T12 --mode 0640" "ls -l: $ls_out"
        fi
        stop_host "$HPID"
    else
        fail "T12 host start" "stderr: $(cat "$TMPD/h12.err")"
    fi
    ls_out=$(ls -l "$S")
    if [ "${ls_out:0:10}" = "srw-rw----" ]; then
        pass "T12b default socket mode -> srw-rw----"
    else
        fail "T12b default socket mode" "ls -l: $ls_out"
    fi
fi

# ---- T13: permission boundary (root + nobody only)
if [ "$IS_WIN" -eq 0 ] && [ "$(id -u)" -eq 0 ] && id nobody >/dev/null 2>&1; then
    AS_NOBODY='import os, pwd, sys
p = pwd.getpwnam("nobody")
os.setgroups([]); os.setgid(p.pw_gid); os.setuid(p.pw_uid)
os.execv(sys.argv[1], sys.argv[1:])'
    # nobody must traverse every parent of the binary and the socket: a runner
    # checkout or RUNNER_TEMP may sit under a 0750 home, so use a fresh /tmp dir
    # and a copy of the CLI there (absolute path, no cwd dependence).
    T13D=$(mktemp -d /tmp/mgmt13.XXXXXX)
    chmod 755 "$T13D"
    cp "$CTL" "$T13D/mqvpnctl" && chmod 755 "$T13D/mqvpnctl"
    CTL13=$T13D/mqvpnctl
    P13=$T13D/perm.sock
    ok=1
    detail=
    for m in 0600 0666; do
        if ! start_host h13 "$P13" --mode "$m"; then
            ok=0
            detail+=" host($m) failed: $(cat "$TMPD/h13.err");"
            continue
        fi
        out=$("$PY" -c "$AS_NOBODY" "$CTL13" --endpoint "$P13" version 2>&1)
        rc=$?
        if [ "$m" = 0600 ] && [ "$rc" -eq 0 ]; then ok=0; detail+=" mode 0600: nobody got in (rc=0: $out);"; fi
        if [ "$m" = 0666 ] && [ "$rc" -ne 0 ]; then ok=0; detail+=" mode 0666: nobody denied (rc=$rc: $out);"; fi
        stop_host "$HPID"
    done
    rm -rf "$T13D"
    if [ "$ok" -eq 1 ]; then
        pass "T13 nobody is denied on 0600 and allowed on 0666"
    else
        fail "T13 permission boundary" "$detail"
    fi
else
    skip "T13 permission boundary" "needs root and a nobody user"
fi

# ---- T14: kill -9, restart replaces the socket
K=$TMPD/k.sock
if start_host h14a "$K"; then
    kill -KILL "$HPID" 2>/dev/null
    wait "$HPID" 2>/dev/null
    if start_host h14b "$K"; then
        out=$("$CTL" --endpoint "$K" version 2>&1)
        rc=$?
        if [ "$rc" -eq 0 ]; then
            pass "T14 restart after kill -9 replaces the stale socket"
        else
            fail "T14 restart after kill -9" "mqvpnctl exit=$rc: $out"
        fi
        stop_host "$HPID"
    else
        fail "T14 restart after kill -9" "host B failed: $(cat "$TMPD/h14b.err")"
    fi
else
    fail "T14 host start" "stderr: $(cat "$TMPD/h14a.err")"
fi

# ---- T15: a regular file on the path -> host exit 1, file untouched
F=$TMPD/file.sock
printf 'precious\n' >"$F"
start_host h15 "$F" >/dev/null
wait_exit "$HPID" 5
if [ "$WRC" -eq 1 ] && [ "$(cat "$F")" = "precious" ]; then
    pass "T15 regular file on the path: host exit 1, file intact"
else
    fail "T15 regular file on the path" "host exit=$WRC" "file: $(cat "$F" 2>&1)" "stderr: $(cat "$TMPD/h15.err")"
fi

# ---- T16: second host on the same path -> exit 1, first keeps answering
start_host h16 "$S" >/dev/null
wait_exit "$HPID" 5
rc2=$WRC
out=$("$CTL" --endpoint "$S" version 2>&1)
rc=$?
if [ "$rc2" -eq 1 ] && [ "$rc" -eq 0 ]; then
    pass "T16 second host on the same path: exit 1, first still answers"
else
    fail "T16 second host" "host B exit=$rc2" "mqvpnctl exit=$rc: $out" "stderr: $(cat "$TMPD/h16.err")"
fi

# ---- T17: silent connection is dropped by the handshake deadline
HS=$TMPD/hs.sock
if start_host h17 "$HS" --handshake-ms 300; then
    t0=$(now_ms)
    out=$("$RAW" "$HS" --lines 0 --timeout-ms 5000 2>&1)
    rc=$?
    dt=$(($(now_ms) - t0))
    if [ "$rc" -eq 0 ] && [ "$dt" -le 1000 ]; then
        pass "T17 --handshake-ms 300: silent connection gets EOF in ${dt} ms"
    else
        fail "T17 handshake deadline" "exit=$rc elapsed=${dt}ms" "output: $out"
    fi
    stop_host "$HPID"
else
    fail "T17 host start" "stderr: $(cat "$TMPD/h17.err")"
fi

# ---- T18: ping flood from 24 clients must not starve mqvpnctl
: >"$TMPD/pings.ndjson"
for i in $(seq 1 1000); do printf '{"jsonrpc":"2.0","id":%d,"method":"system.ping"}\n' "$i"; done >"$TMPD/pings.ndjson"
total_lines() { cat "$TMPD"/t18.*.out | wc -l; }
LPIDS=()
for i in $(seq 1 24); do
    : >"$TMPD/t18.$i.out"
    (
        while [ ! -e "$TMPD/t18.stop" ]; do
            "$RAW" "$S" --lines 1000 --timeout-ms 8000 --payload-file "$TMPD/pings.ndjson" \
                >>"$TMPD/t18.$i.out" 2>>"$TMPD/t18.$i.err"
            echo $? >>"$TMPD/t18.$i.rc"
        done
    ) &
    LPIDS+=("$!")
    PIDS+=("$!")
done
t_start=$(now_ms)
sleep 1
bad=
info=
for r in 1 2 3; do
    b=$(($(total_lines) + 0))
    t0=$(now_ms)
    "$CTL" --endpoint "$S" version >"$TMPD/t18ctl.txt" 2>&1
    rc=$?
    dt=$(($(now_ms) - t0))
    a=$(($(total_lines) + 0))
    info+=" run$r:exit=$rc,${dt}ms,+$((a - b))lines"
    [ "$rc" -eq 0 ] || bad+=" run$r exit=$rc ($(cat "$TMPD/t18ctl.txt"));"
    [ "$dt" -le 2000 ] || bad+=" run$r took ${dt} ms;"
    [ "$((a - b))" -gt 0 ] || bad+=" run$r: load did not grow ($b -> $a lines);"
done
while [ $(($(now_ms) - t_start)) -lt 5500 ]; do sleep 0.2; done
touch "$TMPD/t18.stop"
for p in "${LPIDS[@]}"; do wait "$p" 2>/dev/null; done
lines=$(($(total_lines) + 0))
rcs=$(cat "$TMPD"/t18.*.rc | sort | uniq -c | tr '\n' ' ')
if grep -qv '^0$' "$TMPD"/t18.*.rc; then
    bad+=" raw client exit codes: $rcs; stderr: $(cat "$TMPD"/t18.*.err | sort | uniq -c | head -5 | tr '\n' ' ');"
fi
if [ -z "$bad" ]; then
    pass "T18 24 clients flooding: mqvpnctl stays prompt ($info; total $lines lines; raw exits: $rcs)"
else
    fail "T18 flood" "$bad" "$info" "raw exits: $rcs"
fi

# ---- T19: a foreign socket on the path -> host exit 1, socket survives
FP=$TMPD/foreign.sock
if start_bind b19 "$FP" --stop-file "$TMPD/b19.stop"; then
    BPID=$HPID
    start_host h19 "$FP" >/dev/null
    wait_exit "$HPID" 5
    hrc=$WRC
    "$RAW" "$FP" --timeout-ms 500 >/dev/null 2>&1
    crc=$? # 8 = connected, nobody answers
    if [ "$hrc" -eq 1 ] && is_sock "$FP" && [ "$crc" -eq 8 ]; then
        pass "T19 foreign socket on the path: host exit 1, socket intact and connectable"
    else
        fail "T19 foreign socket" "host exit=$hrc connect exit=$crc" "stderr: $(cat "$TMPD/h19.err")"
    fi
    touch "$TMPD/b19.stop"
    wait_exit "$BPID" 5
else
    fail "T19 --bind-only start" "stderr: $(cat "$TMPD/b19.err")"
fi

# ---- T20: path replaced under a running host -> host leaves the replacement alone
RP=$TMPD/repl.sock
if start_host h20 "$RP"; then
    H20=$HPID
    rm -f "$RP"
    if start_bind b20 "$RP" --stop-file "$TMPD/b20.stop"; then
        BPID=$HPID
        stop_host "$H20"
        hrc=$WRC
        "$RAW" "$RP" --timeout-ms 500 >/dev/null 2>&1
        crc=$?
        if [ "$hrc" -eq 0 ] && is_sock "$RP" && [ "$crc" -eq 8 ]; then
            pass "T20 replaced socket survives the host's shutdown"
        else
            fail "T20 replaced socket" "host exit=$hrc connect exit=$crc socket=$(is_sock "$RP" && echo present || echo gone)"
        fi
        touch "$TMPD/b20.stop"
        wait_exit "$BPID" 5
    else
        fail "T20 --bind-only start" "stderr: $(cat "$TMPD/b20.err")"
        stop_host "$H20"
    fi
else
    fail "T20 host start" "stderr: $(cat "$TMPD/h20.err")"
fi

# ---- T21: Windows ProgramData DACL (the Windows job covers it)
if [ "$IS_WIN" -eq 0 ]; then
    skip "T21 ProgramData DACL" "Windows only"
else
    D21W="$(cygpath -w "${PROGRAMDATA:-C:\\ProgramData}")\\mqvpn"
    D21U=$(cygpath -u "$D21W")
    if [ -e "$D21U" ]; then
        skip "T21 ProgramData DACL" "ProgramData\\mqvpn already exists"
    else
        ok21=1
        d21=
        # (a) a directory whose ACL admits Users is refused and left alone
        mkdir "$D21U" && MSYS2_ARG_CONV_EXCL='*' icacls "$D21W" /inheritance:r \
            /grant "*S-1-5-32-545:(OI)(CI)F" /grant "*S-1-5-32-544:(OI)(CI)F" >/dev/null
        start_host h21a "$D21W\\client.sock" >/dev/null
        wait_exit "$HPID" 5
        if [ "$WRC" -ne 1 ] || ! grep -q 'unexpected owner or ACL' "$TMPD/h21a.err"; then
            ok21=0
            d21="foreign ACL: host exit=$WRC stderr: $(cat "$TMPD/h21a.err")"
        fi
        rmdir "$D21U" 2>/dev/null || rm -rf "$D21U"
        # (b) the host creates the directory and the socket with SYSTEM/Administrators only
        if start_host h21b "$D21W\\client.sock"; then
            H21=$HPID
            out=$("$CTL" --endpoint "$D21W\\client.sock" version 2>&1)
            rc=$?
            dir_acl=$(MSYS2_ARG_CONV_EXCL='*' icacls "$D21W" 2>&1)
            sock_acl=$(MSYS2_ARG_CONV_EXCL='*' icacls "$D21W\\client.sock" /L 2>&1)
            acl_out="$dir_acl
$sock_acl"
            aces=$(printf '%s\n' "$acl_out" | grep ':(')
            sock_aces=$(printf '%s\n' "$sock_acl" | grep ':(')
            others=$(printf '%s\n' "$aces" | grep -v -e 'SYSTEM' -e 'Administrators')
            if [ "$rc" -ne 0 ] || [ -z "$aces" ] || [ -z "$sock_aces" ] || [ -n "$others" ]; then
                ok21=0
                d21="$d21 created: mqvpnctl exit=$rc: $out; icacls:
$acl_out"
            fi
            stop_host "$H21"
        else
            ok21=0
            d21="$d21 host start failed: $(cat "$TMPD/h21b.err")"
        fi
        rm -rf "$D21U"
        if [ "$ok21" -eq 1 ]; then
            pass "T21 ProgramData DACL: foreign ACL refused, created directory and socket allow SYSTEM/Administrators only"
        else
            fail "T21 ProgramData DACL" "$d21"
        fi
    fi
fi

# ---- T22: full backlog owner -> second host refuses, owner unlinks on stop
BP=$TMPD/backlog.sock
if start_host h22a "$BP" --no-accept; then
    A=$HPID
    CP=()
    for i in $(seq 1 24); do
        "$RAW" "$BP" --timeout-ms 1500 >/dev/null 2>&1 &
        CP+=("$!")
        PIDS+=("$!")
    done
    sleep 0.3
    start_host h22b "$BP" >/dev/null
    wait_exit "$HPID" 5
    brc=$WRC
    stop_host "$A"
    arc=$WRC
    for p in "${CP[@]}"; do wait "$p" 2>/dev/null; done
    if [ "$brc" -eq 1 ] && [ "$arc" -eq 0 ] && [ ! -e "$BP" ]; then
        pass "T22 full backlog: second host exit 1, owner exits 0 and unlinks its socket"
    else
        fail "T22 full backlog" "host B exit=$brc owner exit=$arc" "path: $(ls -l "$BP" 2>&1)" "stderr B: $(cat "$TMPD/h22b.err")"
    fi
else
    fail "T22 host start" "stderr: $(cat "$TMPD/h22a.err")"
fi

# ---- T23: owner stalled between bind and listen
SP=$TMPD/stall.sock
if start_bind b23 "$SP" --hold-lock; then
    BPID=$HPID
    start_host h23a "$SP" >/dev/null
    wait_exit "$HPID" 5
    r1=$WRC
    kill -KILL "$BPID" 2>/dev/null
    wait "$BPID" 2>/dev/null
    if [ "$r1" -eq 1 ] && is_sock "$SP" && start_host h23b "$SP"; then
        out=$("$CTL" --endpoint "$SP" version 2>&1)
        rc=$?
        if [ "$rc" -eq 0 ]; then
            pass "T23 stalled owner: refused while it lives; after kill -9 the stale socket is replaced"
        else
            fail "T23 after kill -9" "mqvpnctl exit=$rc: $out"
        fi
        stop_host "$HPID"
    else
        fail "T23 stalled owner" "first host exit=$r1 socket=$(is_sock "$SP" && echo present || echo gone)" \
            "stderr A: $(cat "$TMPD/h23a.err")" "stderr B: $(cat "$TMPD/h23b.err" 2>&1)"
    fi
else
    fail "T23 --bind-only --hold-lock start" "stderr: $(cat "$TMPD/b23.err")"
fi

# json_check NAME JSON PYEXPR : PYEXPR sees the parsed document as d. The bytes
# are decoded by json itself, so the interpreter's stdin charset (Windows code
# page) never matters; failure output is ASCII-escaped for the same reason.
json_check() {
    local name=$1 out=$2 expr=$3
    if "$PY" -c 'import json, sys
d = json.loads(sys.stdin.buffer.read())
assert '"$expr" <<<"$out" 2>"$TMPD/jc.err"; then
        pass "$name"
    else
        fail "$name" "check: $expr" "stdout: $(printf '%s' "$out" | "$PY" -c 'import sys; print(ascii(sys.stdin.buffer.read().decode("utf-8", "backslashreplace")))')" "py: $(cat "$TMPD/jc.err")"
    fi
}

# ---- T24..T33: status / paths / stats against the fake provider (fixed values)
FS=$TMPD/fake.sock
JA=$(printf '\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88 2')
LONGNAME=0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789
if start_host h24 "$FS" --fake-provider; then
    H24=$HPID

    out=$("$CTL" --endpoint "$FS" --json status 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T24 status --json: reconnecting, last_error 1007, next_retry_at, applied minrtt" "$out" \
            'd["session"]["state"] == "reconnecting" and d["session"]["last_error"]["code"] == 1007 and isinstance(d["session"]["next_retry_at"], str) and d["multipath"]["scheduler"]["applied"] == "minrtt"'
    else
        fail "T24 status --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    out=$("$CTL" --endpoint "$FS" status 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ] && [[ $out == *reconnecting* ]] && [[ $out == *'server applied: minrtt'* ]]; then
        pass "T25 status (text): exit 0, reconnecting and server applied: minrtt"
    else
        fail "T25 status (text)" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    out=$("$CTL" --endpoint "$FS" --json paths 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        # Raw bytes first, then the parsed document.
        if [[ $out == *'"interface":"'"$JA"'"'* ]]; then
            json_check "T26 paths --json: 3 rows, handle 7 closed with the Japanese interface" "$out" \
                'len(d["paths"]) == 3 and [p for p in d["paths"] if p["handle"] == 7][0]["state"] == "closed"'
        else
            fail "T26 paths --json" "Japanese interface bytes missing" "stdout: $out"
        fi
    else
        fail "T26 paths --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    json_check "T26b paths --json: handle 7 interface equals the Japanese name" "$out" \
        '[p for p in d["paths"] if p["handle"] == 7][0]["interface"].encode("utf-8") == bytes.fromhex("e382a4e383bce382b5e3838de38383e38388") + b" 2"'

    for spec in "3:path_id:1" "1:path_id:3" "eth0:handle:3" "$LONGNAME:handle:1"; do
        arg=${spec%%:*}
        rest=${spec#*:}
        key=${rest%%:*}
        want=${rest#*:}
        out=$("$CTL" --endpoint "$FS" --json paths show "$arg" 2>"$TMPD/err")
        rc=$?
        label=${arg:0:12}
        if [ "$rc" -eq 0 ]; then
            json_check "T27 paths show $label --json: $key == $want" "$out" "d[\"$key\"] == $want"
        else
            fail "T27 paths show $label" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
        fi
    done

    out=$("$CTL" --endpoint "$FS" --json paths show 99 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 6 ]; then
        json_check "T27b paths show 99: exit 6, error.code 1009, message 'path 99 not found'" "$out" 'd["error"]["code"] == 1009 and d["error"]["message"] == "path 99 not found"'
    else
        fail "T27b paths show 99" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    out=$("$CTL" --endpoint "$FS" --json paths show nosuch 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 6 ]; then
        json_check "T27c2 paths show nosuch: message quotes a name" "$out" 'd["error"]["message"] == "path \"nosuch\" not found"'
    else
        fail "T27c2 paths show nosuch --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    # pins only the exit code and error for an empty argument; the fake host has no
    # path with an unknown interface, so "must not match such a path" is not covered here
    out=$("$CTL" --endpoint "$FS" --json paths show "" 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 6 ]; then
        json_check "T27c3 paths show \"\": exit 6, error.code 1009" "$out" 'd["error"]["code"] == 1009'
    else
        fail "T27c3 paths show \"\"" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    out=$("$CTL" --endpoint "$FS" paths show nosuch 2>&1)
    rc=$?
    if [ "$rc" -eq 6 ]; then pass "T27c paths show nosuch: exit 6"; else fail "T27c paths show nosuch" "exit=$rc" "output: $out"; fi

    # 40 x 3-byte characters: the 100-byte cut in the error message falls inside one
    LONGJA=
    for _ in $(seq 40); do LONGJA+=$'\xe3\x81\x82'; done
    out=$("$CTL" --endpoint "$FS" --json paths show "$LONGJA" 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 6 ]; then
        json_check "T27d paths show <long non-ASCII> --json: exit 6, error.code 1009" "$out" 'd["error"]["code"] == 1009'
    else
        fail "T27d paths show <long non-ASCII> --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    # A message that carries bytes which are not valid UTF-8 still yields the error object
    # on stdout and nothing on stderr. Skipped on Windows: Git-Bash may rewrite argv bytes.
    if [ "$IS_WIN" -eq 0 ]; then
        out=$("$CTL" --endpoint "$FS" --json paths show $'eth\xff' 2>"$TMPD/err")
        rc=$?
        if [ "$rc" -eq 6 ] && [ ! -s "$TMPD/err" ]; then
            json_check "T27e paths show <invalid UTF-8> --json: exit 6, error.code 1009, stderr empty" "$out" 'd["error"]["code"] == 1009'
        else
            fail "T27e paths show <invalid UTF-8> --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
        fi
        out=$("$CTL" --endpoint $'/tmp/nope\xff.sock' --json status 2>"$TMPD/err")
        rc=$?
        if [ "$rc" -eq 5 ] && [ ! -s "$TMPD/err" ]; then
            json_check "T27f status --endpoint <invalid UTF-8> --json: exit 5, error object, stderr empty" "$out" 'd["error"]["code"] == 1000'
        else
            fail "T27f status --endpoint <invalid UTF-8> --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
        fi
    else
        skip "T27e/T27f invalid UTF-8 in --json errors" "Git-Bash may alter argv bytes"
    fi

    for spec in "stats:rx_bytes" "stats hybrid:tcp_flows_total" "stats reorder:gap_timeout"; do
        args=${spec%%:*}
        key=${spec#*:}
        # shellcheck disable=SC2086
        out=$("$CTL" --endpoint "$FS" --json $args 2>"$TMPD/err")
        rc=$?
        if [ "$rc" -eq 0 ]; then
            json_check "T28 $args --json: exit 0, has $key" "$out" "\"$key\" in d"
        else
            fail "T28 $args --json" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
        fi
    done
    out=$("$CTL" --endpoint "$FS" stats reorder 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ] && [[ $out == *'residence_buckets: 0,1,2,3,4,5,6,7,8,9,10,11'* ]]; then
        pass "T28c stats reorder (text): exit 0, residence_buckets joined by ','"
    else
        fail "T28c stats reorder (text)" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    out=$("$CTL" --endpoint "$FS" stats bogus 2>&1)
    rc=$?
    if [ "$rc" -eq 2 ]; then pass "T28b stats bogus: exit 2"; else fail "T28b stats bogus" "exit=$rc" "output: $out"; fi

    out=$("$CTL" --endpoint "$FS" --json version 2>"$TMPD/err")
    rc=$?
    [ "$rc" -eq 0 ] || fail "T29 version --json" "exit=$rc" "stdout: $out"
    json_check "T29 hello capabilities are status, paths, stats, events" "$out" \
        'd["endpoint"]["capabilities"] == ["status", "paths", "stats", "events"]'

    # T29b: mqvpnctl version --json does not print instance_id: ask with raw lines
    out=$("$RAW" "$FS" --lines 2 --payload "$HELLO"$'\n''{"jsonrpc":"2.0","id":2,"method":"system.version"}'$'\n' 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T29b hello and version: the same instance_id, 32 lowercase hex digits" \
            "[$(printf '%s\n' "$out" | paste -sd, -)]" \
            'len(d) == 2 and d[0]["result"]["instance_id"] == d[1]["result"]["instance_id"] and __import__("re").fullmatch("[0-9a-f]{32}", d[0]["result"]["instance_id"])'
    else
        fail "T29b raw hello and version" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    # T30: two processes, 20 status calls each; each loop reports through its own file.
    for k in 1 2; do
        (
            bad=0
            for i in $(seq 1 20); do
                "$CTL" --endpoint "$FS" --json status >/dev/null 2>&1 || bad=$((bad + 1))
            done
            echo "$bad" >"$TMPD/t30.$k.res"
            [ "$bad" -eq 0 ]
        ) &
        T30[k]=$!
        PIDS+=("$!")
    done
    wait "${T30[1]}"
    r1=$?
    wait "${T30[2]}"
    r2=$?
    if [ "$r1" -eq 0 ] && [ "$r2" -eq 0 ]; then
        pass "T30 2 processes x 20 status --json: all exit 0"
    else
        fail "T30 concurrent status" "loop exits: $r1 $r2" "failures: $(cat "$TMPD"/t30.*.res 2>&1)"
    fi
    stop_host "$H24"
else
    fail "T24 fake-provider host start" "stderr: $(cat "$TMPD/h24.err")"
fi

# ---- T31: --fake-provider=noclient
NS=$TMPD/noclient.sock
if start_host h31 "$NS" --fake-provider=noclient; then
    out=$("$CTL" --endpoint "$NS" --json status 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T31 noclient: status --json exit 0, session.state starting" "$out" 'd["session"]["state"] == "starting"'
    else
        fail "T31 noclient status" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    out=$("$CTL" --endpoint "$NS" --json paths 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 6 ]; then
        json_check "T31b noclient: paths exit 6, error.code 1000" "$out" 'd["error"]["code"] == 1000'
    else
        fail "T31b noclient paths" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi
    stop_host "$HPID"
else
    fail "T31 noclient host start" "stderr: $(cat "$TMPD/h31.err")"
fi

# ---- T32: silent host, status --timeout 1 -> exit 8
if start_host h32 "$TMPD/silent2.sock" --silent; then
    out=$("$CTL" --endpoint "$TMPD/silent2.sock" --timeout 1 status 2>&1)
    rc=$?
    if [ "$rc" -eq 8 ]; then pass "T32 silent host: status --timeout 1 -> exit 8"; else fail "T32 silent host status" "exit=$rc" "output: $out"; fi
    stop_host "$HPID"
else
    fail "T32 silent host start" "stderr: $(cat "$TMPD/h32.err")"
fi

# ---- T34..T40: events / events --follow
EV=$TMPD/ev.sock
if start_host h34 "$EV" --fake-provider --events 250; then
    H34=$HPID
    "$CTL" --endpoint "$EV" events >"$TMPD/ev.out" 2>"$TMPD/err"
    rc=$?
    n=$(wc -l <"$TMPD/ev.out")
    if [ "$rc" -eq 0 ] && [ "$n" -eq 250 ]; then
        pass "T34 events (text): exit 0, 250 lines"
    else
        fail "T34 events (text)" "exit=$rc" "lines=$n" "stderr: $(cat "$TMPD/err")"
    fi

    out=$("$CTL" --endpoint "$EV" --json events 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T35 events --json: 250 events, sequence 1..250, latest_sequence 250" "$out" \
            'd["schema_version"] == "1.0" and [e["sequence"] for e in d["events"]] == list(range(1, 251)) and d["latest_sequence"] == 250 and d["oldest_sequence"] == 1'
    else
        fail "T35 events --json" "exit=$rc" "stderr: $(cat "$TMPD/err")"
    fi

    out=$("$CTL" --endpoint "$EV" --json events --since 240 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T36 events --since 240: 10 events" "$out" 'len(d["events"]) == 10 and d["events"][0]["sequence"] == 241'
    else
        fail "T36 events --since 240" "exit=$rc" "stderr: $(cat "$TMPD/err")"
    fi

    out=$("$CTL" --endpoint "$EV" --json events --type 'nope.*' 2>"$TMPD/err")
    rc=$?
    if [ "$rc" -eq 0 ]; then
        json_check "T36b events --type nope.*: 0 events, exit 0" "$out" 'len(d["events"]) == 0'
    else
        fail "T36b events --type nope.*" "exit=$rc" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    # --type takes 1..47 bytes; the CLI rejects the rest itself (exit 2)
    p47=$(printf 'a%.0s' $(seq 1 47))
    p48=${p47}a
    for pat in "" "$p48"; do
        "$CTL" --endpoint "$EV" events --type "$pat" >"$TMPD/out" 2>"$TMPD/err"
        rc=$?
        if [ "$rc" -eq 2 ]; then pass "T37b events --type (${#pat} bytes) -> exit 2"; else fail "T37b events --type (${#pat} bytes)" "exit=$rc (want 2)" "stderr: $(cat "$TMPD/err")"; fi
    done
    badpat=$(printf 'path.\xff')
    for jf in "" "--json"; do
        # shellcheck disable=SC2086
        "$CTL" --endpoint "$EV" $jf events --type "$badpat" >"$TMPD/out" 2>"$TMPD/err"
        rc=$?
        if [ "$rc" -eq 2 ]; then pass "T37d events ${jf:-text} --type invalid UTF-8 -> exit 2"; else fail "T37d events ${jf:-text} --type invalid UTF-8" "exit=$rc (want 2)" "stderr: $(cat "$TMPD/err")"; fi
    done
    "$CTL" --endpoint "$EV" events --type "$p47" >"$TMPD/out" 2>"$TMPD/err"
    rc=$?
    if [ "$rc" -eq 0 ]; then pass "T37c events --type (47 bytes) -> exit 0"; else fail "T37c events --type (47 bytes)" "exit=$rc (want 0)" "stderr: $(cat "$TMPD/err")"; fi

    for args in "status --follow" "events --since x" "--follow events" "events --since -1" "events --bogus"; do
        # shellcheck disable=SC2086
        "$CTL" --endpoint "$EV" $args >"$TMPD/out" 2>"$TMPD/err"
        rc=$?
        if [ "$rc" -eq 2 ]; then pass "T37 '$args' -> exit 2"; else fail "T37 '$args'" "exit=$rc (want 2)" "stdout: $(cat "$TMPD/out")"; fi
    done
    stop_host "$H34"
else
    fail "T34 events host start" "stderr: $(cat "$TMPD/h34.err")"
fi

# --follow: paged read, then live events, none missing or repeated
if start_host h38 "$EV" --fake-provider --events 3 --event-interval-ms 100; then
    H38=$HPID
    "$CTL" --endpoint "$EV" --json events --follow >"$TMPD/fol.out" 2>"$TMPD/fol.err" &
    CPID=$!
    PIDS+=("$CPID")
    for i in $(seq 1 100); do
        if [ "$(wc -l <"$TMPD/fol.out")" -ge 8 ]; then break; fi
        sleep 0.1
    done
    kill -KILL "$CPID" 2>/dev/null
    wait "$CPID" 2>/dev/null
    out=$(cat "$TMPD/fol.out")
    if "$PY" -c 'import json, sys
seq = [json.loads(l)["sequence"] for l in sys.stdin.buffer.read().splitlines()]
assert len(seq) >= 8, seq
assert seq == list(range(1, len(seq) + 1)), seq' <"$TMPD/fol.out" 2>"$TMPD/jc.err"; then
        pass "T38 events --follow --json: sequence 1.. without gaps, 8 or more"
    else
        fail "T38 events --follow --json" "stdout: $out" "py: $(cat "$TMPD/jc.err")" "stderr: $(cat "$TMPD/fol.err")"
    fi
    stop_host "$H38"
else
    fail "T38 events follow host start" "stderr: $(cat "$TMPD/h38.err")"
fi

# --follow: the endpoint going away is exit 1
if start_host h39 "$EV" --fake-provider --events 1 --event-interval-ms 1000; then
    H39=$HPID
    "$CTL" --endpoint "$EV" events --follow >"$TMPD/fol.out" 2>"$TMPD/fol.err" &
    CPID=$!
    PIDS+=("$CPID")
    # the 2nd line is a live notification (unless the CLI starts over a second late), so the CLI is subscribed by then
    for i in $(seq 1 100); do
        if [ "$(wc -l <"$TMPD/fol.out")" -ge 2 ]; then break; fi
        sleep 0.1
    done
    stop_host "$H39"
    if wait_exit "$CPID" 5 && [ "$WRC" -eq 1 ] && grep -q 'endpoint closed the connection' "$TMPD/fol.err"; then
        pass "T39 events --follow: host stops -> exit 1, endpoint closed the connection"
    else
        fail "T39 events --follow host stop" "exit=$WRC" "stdout: $(cat "$TMPD/fol.out")" "stderr: $(cat "$TMPD/fol.err")"
    fi
else
    fail "T39 events host start" "stderr: $(cat "$TMPD/h39.err")"
fi

# a host without an event ring
if start_host h40 "$EV" --fake-provider; then
    "$CTL" --endpoint "$EV" --json events >"$TMPD/out" 2>"$TMPD/err"
    rc=$?
    if [ "$rc" -eq 6 ]; then
        pass "T40 events without a ring -> exit 6"
    else
        fail "T40 events without a ring" "exit=$rc (want 6)" "stdout: $(cat "$TMPD/out")" "stderr: $(cat "$TMPD/err")"
    fi
    stop_host "$HPID"
else
    fail "T40 host start" "stderr: $(cat "$TMPD/h40.err")"
fi

# text: an event's last_error message follows its message (none for null)
if start_host h40b "$EV" --failed-attempt; then
    "$CTL" --endpoint "$EV" events >"$TMPD/out" 2>"$TMPD/err"
    rc=$?
    got=$(tr -d '\r' <"$TMPD/out" | cut -d' ' -f2-)
    want='info path.adding Path did not come up: no answer from the server on this path (eth0)
warning session.reconnecting Session state changed to reconnecting: handshake timed out: no answer from the server
info session.closed Session state changed to closed'
    if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
        pass "T40b events (text): MESSAGE: LAST_ERROR (INTERFACE)"
    else
        fail "T40b events (text)" "exit=$rc" "got: $got" "stderr: $(cat "$TMPD/err")"
    fi
    stop_host "$HPID"
else
    fail "T40b host start" "stderr: $(cat "$TMPD/h40b.err")"
fi

# ---- status --watch
if start_host h41 "$EV" --fake-provider --events 1; then
    H41=$HPID
    # no Rate line without --watch
    out=$("$CTL" --endpoint "$EV" status 2>"$TMPD/err")
    if [ -n "$out" ] && ! grep -q '^Rate:' <<<"$out"; then
        pass "T41 status without --watch: no Rate line"
    else
        fail "T41 status without --watch" "stdout: $out" "stderr: $(cat "$TMPD/err")"
    fi

    # argument errors are exit 2
    for args in "status --interval 5" "status --watch --interval 0" "status --watch --interval 3601" "status --watch --interval x" "status --watch --interval" "status --watch extra"; do
        # shellcheck disable=SC2086
        "$CTL" --endpoint "$EV" $args >"$TMPD/out" 2>"$TMPD/err"
        rc=$?
        if [ "$rc" -eq 2 ]; then pass "T42 '$args' -> exit 2"; else fail "T42 '$args'" "exit=$rc (want 2)" "stdout: $(cat "$TMPD/out")"; fi
    done

    # --json: one status.get result per line
    "$CTL" --endpoint "$EV" --json status --watch --interval 1 >"$TMPD/w.out" 2>"$TMPD/w.err" &
    CPID=$!
    PIDS+=("$CPID")
    for i in $(seq 1 100); do
        if [ "$(wc -l <"$TMPD/w.out")" -ge 3 ]; then break; fi
        sleep 0.1
    done
    kill -KILL "$CPID" 2>/dev/null
    wait "$CPID" 2>/dev/null
    if "$PY" -c 'import json, sys
lines = sys.stdin.buffer.read().splitlines()
assert len(lines) >= 3, len(lines)
for l in lines:
    assert "schema_version" in json.loads(l)' <"$TMPD/w.out" 2>"$TMPD/jc.err"; then
        pass "T43 status --watch --json: 3 or more lines, each a status.get result"
    else
        fail "T43 status --watch --json" "stdout: $(cat "$TMPD/w.out")" "py: $(cat "$TMPD/jc.err")" "stderr: $(cat "$TMPD/w.err")"
    fi

    # text (not a terminal): blank line between rounds, Rate: - first, a value after
    "$CTL" --endpoint "$EV" status --watch --interval 1 >"$TMPD/w.out" 2>"$TMPD/w.err" &
    CPID=$!
    PIDS+=("$CPID")
    for i in $(seq 1 100); do
        if [ "$(grep -c '^Rate:' "$TMPD/w.out")" -ge 2 ]; then break; fi
        sleep 0.1
    done
    kill -KILL "$CPID" 2>/dev/null
    wait "$CPID" 2>/dev/null
    # mqvpnctl.exe ends text lines with CRLF
    first=$(grep '^Rate:' "$TMPD/w.out" | tr -d '\r' | sed -n 1p)
    second=$(grep '^Rate:' "$TMPD/w.out" | tr -d '\r' | sed -n 2p)
    if [ "$first" = "Rate: -" ] && grep -Eq '^Rate: rx [0-9]+\.[0-9] Mbit/s, tx [0-9]+\.[0-9] Mbit/s$' <<<"$second"; then
        pass "T44 status --watch text: first Rate '-', then a value"
    else
        fail "T44 status --watch text" "first: $first" "second: $second" "stdout: $(cat "$TMPD/w.out")"
    fi

    # a pipe reader that goes away ends the pipeline (SIGPIPE or exit 1)
    (
        set +e +o pipefail
        "$CTL" --endpoint "$EV" --json status --watch --interval 1 2>/dev/null | head -n 2 >"$TMPD/hd.out"
    ) &
    CPID=$!
    PIDS+=("$CPID")
    if wait_exit "$CPID" 10 && [ "$(wc -l <"$TMPD/hd.out")" -eq 2 ]; then
        pass "T45 status --watch --json | head -n 2: 2 lines, pipeline ends"
    else
        fail "T45 status --watch | head" "wait=$WRC" "lines: $(wc -l <"$TMPD/hd.out")"
    fi

    # the endpoint going away is exit 1
    "$CTL" --endpoint "$EV" status --watch --interval 30 >"$TMPD/w.out" 2>"$TMPD/w.err" &
    CPID=$!
    PIDS+=("$CPID")
    for i in $(seq 1 100); do
        if grep -q '^Rate:' "$TMPD/w.out"; then break; fi
        sleep 0.1
    done
    stop_host "$H41"
    if wait_exit "$CPID" 10 && [ "$WRC" -eq 1 ] && grep -q 'endpoint closed the connection' "$TMPD/w.err"; then
        pass "T46 status --watch: host stops -> exit 1, endpoint closed the connection"
    else
        fail "T46 status --watch host stop" "exit=$WRC" "stdout: $(cat "$TMPD/w.out")" "stderr: $(cat "$TMPD/w.err")"
    fi
else
    fail "T41 status --watch host start" "stderr: $(cat "$TMPD/h41.err")"
fi

# ---- last: the main host stops on SIGTERM and unlinks its socket
stop_host "$H1"
if [ "$WRC" -eq 0 ] && [ ! -e "$S" ]; then
    pass "T1b host stops on SIGTERM (exit 0) and removes its socket"
else
    fail "T1b host shutdown" "exit=$WRC" "path: $(ls -l "$S" 2>&1)" "stderr: $(cat "$TMPD/h1.err")"
fi

echo "=== Results: PASS=$PASS FAIL=$FAIL ==="
echo "(SKIP=$SKIP)"
[ "$FAIL" -eq 0 ]
