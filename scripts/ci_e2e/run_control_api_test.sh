#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_control_api_test.sh — end-to-end test for the v0.5.0 server control API.
#
# Verifies all 8 control commands (add_user / remove_user / list_users / get_stats /
# get_status / get_build_info / get_fec_stats / get_all_fec_stats), the
# --status CLI, security boundaries (bind addr, malformed input, max-users,
# max-conns), restart resilience, a scheduler smoke pass across
# minrtt / wlb / backup_fec, INI-driven config (Phase G), the extended
# get_stats wire format (dgram_*, uptime_sec), get_fec_stats 3-outcome
# tolerance, and the new state_label / mp_state_label string fields plus
# the bulk get_all_fec_stats variant.
#
# REQUIRES:
#   - root (TUN + netns)
#   - GNU netcat (`nc` with the `-q` flag)
#   - python3
#   - iperf3 (used by Phase B; preflight requires it unconditionally)
#   - openssl (used transitively via bench_env_setup.sh for cert generation)
#   - mqvpn binary built with FEC + XOR enabled (Phase F backup_fec iteration);
#     when built without FEC the script skips that iteration with a clear
#     diagnostic (preflight probes for support).
#
# Run manually:
#   sudo bash scripts/ci_e2e/run_control_api_test.sh [path/to/mqvpn]
#
# Skip phases (CI / fast local runs):
#   MQVPN_E2E_SKIP_PHASES="B F" sudo -E bash scripts/ci_e2e/run_control_api_test.sh
#
# Exit code: 0 if all run phases pass, 1 if any fails.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "${SCRIPT_DIR}/../../benchmarks/bench_env_setup.sh"
source "${SCRIPT_DIR}/e2e_lib.sh"

# Phase opt-out for CI: space-separated list of phase letters (e.g. "B F").
SKIP_PHASES=" ${MQVPN_E2E_SKIP_PHASES:-} "

# Default MQVPN to ../../build/mqvpn so sibling ci_e2e scripts' convention works.
MQVPN="${1:-${MQVPN:-${SCRIPT_DIR}/../../build/mqvpn}}"
LOG_DIR="$(mktemp -d)"
CTRL_PORT=9090

# Preserve LOG_DIR on failure so the operator can post-mortem; clean up on
# success. `set -e` exit codes propagate to the trap via $?.
trap '_rc=$?; bench_cleanup; if (( _rc != 0 )); then echo "Logs preserved at: $LOG_DIR" >&2; else rm -rf "$LOG_DIR"; fi' EXIT
echo "Logs: $LOG_DIR"

# --- Preflight ---

if [[ "$EUID" -ne 0 ]]; then
    echo "ERROR: must run as root (sudo)" >&2
    exit 2
fi
if ! command -v nc >/dev/null 2>&1; then
    echo "ERROR: nc (netcat) not on PATH" >&2
    exit 2
fi
if ! nc -h 2>&1 | grep -q '\-q'; then
    echo "ERROR: nc lacks the '-q' flag — install GNU netcat (apt: netcat-openbsd works too if it ships -q)" >&2
    exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not on PATH" >&2
    exit 2
fi
if ! command -v iperf3 >/dev/null 2>&1; then
    echo "ERROR: iperf3 not on PATH" >&2
    exit 2
fi
if [[ -z "$MQVPN" || ! -x "$MQVPN" ]]; then
    echo "ERROR: mqvpn binary not found (pass path as argv[1] or set MQVPN env)" >&2
    exit 2
fi

bench_check_deps

# Probe whether the mqvpn binary supports the backup_fec scheduler. Two cases
# get caught:
#   (1) FEC-disabled current build → main.c emits "requires rebuild ..." at
#       --scheduler parse (see resolve_names() in src/main.c).
#   (2) Pre-backup_fec ancient build → --help has only "minrtt|wlb" and the
#       parser rejects backup_fec with a generic "must be 'minrtt' or 'wlb'".
# The cleanest discriminator is the --help text: backup_fec is mentioned
# only when the binary actually supports it.
MQVPN_HAS_FEC=1
if ! "$MQVPN" --help 2>&1 | grep -q 'backup_fec'; then
    MQVPN_HAS_FEC=0
    echo "NOTE: mqvpn binary lacks backup_fec support; Phase F will skip that iteration."
    echo "      (Build with -DXQC_ENABLE_FEC=ON -DXQC_ENABLE_XOR=ON, or rebuild from"
    echo "      a current source tree if you are using a stale binary.)"
fi

PASS=0
FAIL=0

# --- Control-API helpers ---

# ctrl_send <ns> <addr> <port> <json>  → echoes the response (one JSON object)
# Sends one request, reads up to 16 KiB of response, strips trailing newline.
ctrl_send() {
    local ns="$1" addr="$2" port="$3" json="$4"
    if [[ -n "$ns" ]]; then
        printf '%s' "$json" | ip netns exec "$ns" nc -q1 "$addr" "$port" 2>/dev/null \
            | head -c 16384
    else
        printf '%s' "$json" | nc -q1 "$addr" "$port" 2>/dev/null | head -c 16384
    fi
}

# assert_json_field <response> <key> <expected_json>  → returns 0 if d[key] == expected
assert_json_field() {
    python3 - "$1" "$2" "$3" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
try:
    expected = json.loads(sys.argv[3])
except Exception:
    sys.exit(1)
sys.exit(0 if d.get(sys.argv[2]) == expected else 1)
PY
}

# jget <field>: read top-level field from stdin JSON.
# Booleans → 'true'/'false' (lowercase, NOT Python's 'True'/'False').
# Numbers and strings → bare value. Missing field → empty string.
# Field must be a scalar; nested dicts/lists are printed as Python repr,
# which won't match clean string comparisons — fine for current wire shape
# where all top-level fields are scalars.
# The field name is passed via sys.argv (not string-interpolated) to avoid
# shell injection if a caller ever feeds it a dynamic value.
jget() {
    # NOTE: do NOT pass `-- "$1"`. With `python3 -c "code"`, Python sets
    # `sys.argv = ['-c', '--', "$1"]` — the `--` becomes argv[1], so
    # `sys.argv[1]` is "--" instead of the field name, and every lookup
    # silently returns "". Pass the field name as the first positional
    # arg to make it argv[1].
    python3 -c "
import sys, json
v = json.loads(sys.stdin.read()).get(sys.argv[1], '')
if isinstance(v, bool):
    print('true' if v else 'false')
elif v is None:
    print('')
else:
    print(v)
" "$1"
}

# assert_json_users_eq <response> <comma-separated user list>  → ignores order
assert_json_users_eq() {
    python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
got = sorted(d.get("users", []))
want = sorted([u for u in sys.argv[2].split(",") if u])
sys.exit(0 if got == want else 1)
PY
}

# assert_json_users_contains <response> <username>
assert_json_users_contains() {
    python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
sys.exit(0 if sys.argv[2] in d.get("users", []) else 1)
PY
}

# assert_json_users_excludes <response> <username>
assert_json_users_excludes() {
    python3 - "$1" "$2" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
sys.exit(0 if sys.argv[2] not in d.get("users", []) else 1)
PY
}

# wait_for <secs> <bash-cmd>  → polls every 0.2s up to <secs>, returns 0 when cmd succeeds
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

# expect_refused <ns> <addr> <port>  → returns 0 if connection is refused/timed-out
expect_refused() {
    local ns="$1" addr="$2" port="$3"
    if [[ -n "$ns" ]]; then
        ! ip netns exec "$ns" nc -w 2 -z "$addr" "$port" >/dev/null 2>&1
    else
        ! nc -w 2 -z "$addr" "$port" >/dev/null 2>&1
    fi
}

# --- Server launcher (kill+restart pattern; takes flags directly) ---
#
# Generates cert/key/PSK once via bench_start_vpn_server, then kills its server
# and re-launches with the supplied extra flags so we can pass --user / --control-port.
# Caller MUST pass at least: --auth-key "$_BENCH_PSK" --control-port $CTRL_PORT
# Caller MAY pass: --user NAME:KEY (repeatable), --scheduler X, --control-addr Y
#
# After this returns, the server runs as $_BENCH_SERVER_PID, log goes to $1.
start_server_with_flags() {
    local server_log="$1"
    shift
    # Run bench_start_vpn_server with output captured to a per-call log so
    # cert/PSK setup failures (e.g., openssl missing) can be inspected after
    # the fact. The function's own success/failure is reflected in `_BENCH_PSK`
    # and the server.crt/.key files; don't `|| true` it without re-checking.
    if ! bench_start_vpn_server >"${server_log}.bringup" 2>&1; then
        echo "  bench_start_vpn_server failed; tail of bringup log:" >&2
        tail -20 "${server_log}.bringup" >&2
        return 1
    fi
    kill "$_BENCH_SERVER_PID" 2>/dev/null || true
    wait "$_BENCH_SERVER_PID" 2>/dev/null || true

    ip netns exec "$NS_SERVER" "$MQVPN" --mode server \
        --listen "0.0.0.0:${VPN_LISTEN_PORT}" \
        --subnet 10.0.0.0/24 \
        --cert "$_BENCH_WORK_DIR/server.crt" \
        --key "$_BENCH_WORK_DIR/server.key" \
        --log-level "$BENCH_LOG_LEVEL" \
        "$@" \
        >"$server_log" 2>&1 &
    _BENCH_SERVER_PID=$!
    sleep 1

    # Confirm the server is alive
    if ! kill -0 "$_BENCH_SERVER_PID" 2>/dev/null; then
        echo "  ERROR: server failed to start; tail of $server_log:" >&2
        tail -20 "$server_log" >&2
        return 1
    fi
    return 0
}

# --- Launch-only server helper ---
#
# Kills any existing _BENCH_SERVER_PID and starts a new mqvpn inside $NS_SERVER
# with the supplied CLI args. Does NOT call bench_start_vpn_server — the caller
# must already have seeded $_BENCH_WORK_DIR/server.crt|key and $_BENCH_PSK
# (typically by calling bench_start_vpn_server once at the start of the phase
# and then killing its server).
#
# Used by phase_g (--config-driven server) where calling bench_start_vpn_server
# inside the helper would re-roll _BENCH_PSK and invalidate any INI that already
# embedded the prior PSK.
relaunch_server_in_ns() {
    local server_log="$1"
    shift

    kill "$_BENCH_SERVER_PID" 2>/dev/null || true
    wait "$_BENCH_SERVER_PID" 2>/dev/null || true

    ip netns exec "$NS_SERVER" "$MQVPN" "$@" \
        >"$server_log" 2>&1 &
    _BENCH_SERVER_PID=$!
    sleep 1

    if ! kill -0 "$_BENCH_SERVER_PID" 2>/dev/null; then
        echo "  ERROR: server failed to start; tail of $server_log:" >&2
        tail -20 "$server_log" >&2
        return 1
    fi
    return 0
}

# --- Client launcher with a custom auth-key ---
#
# bench_start_vpn_client always uses $_BENCH_PSK; we need to authenticate as
# alice / dave / etc. with their per-user keys. Mirrors the helper
# bench_start_vpn_client in bench_env_setup.sh but takes the auth-key as the first argument.
#
# Tracks PID in $_BENCH_CLIENT_PID so bench_cleanup still works.
start_client_with_auth_key() {
    local auth_key="$1"
    local client_log="$2"
    local extra_flags="$3"  # e.g. "--scheduler backup_fec"

    # Stop any prior client
    if [[ -n "$_BENCH_CLIENT_PID" ]]; then
        kill "$_BENCH_CLIENT_PID" 2>/dev/null || true
        wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
        _BENCH_CLIENT_PID=""
    fi

    # NOTE: --server uses IP_A_SERVER_ADDR (the physical Path-A listen IP, 10.100.0.1),
    # NOT TUNNEL_SERVER_IP (which is the VPN VIP — that doesn't exist until the tunnel
    # is up). bench_start_vpn_client also uses IP_A_SERVER_ADDR (bench_env_setup.sh).
    # shellcheck disable=SC2086
    ip netns exec "$NS_CLIENT" "$MQVPN" --mode client \
        --server "${IP_A_SERVER_ADDR}:${VPN_LISTEN_PORT}" \
        --auth-key "$auth_key" \
        --insecure \
        --path "$VETH_A0" --path "$VETH_B0" \
        --log-level "$BENCH_LOG_LEVEL" \
        $extra_flags \
        >"$client_log" 2>&1 &
    _BENCH_CLIENT_PID=$!
    sleep 2
    return 0
}

# Convenience: send a control-API command from inside NS_SERVER on 127.0.0.1.
# Guards against empty responses (which usually mean the server died) so the
# resulting assertion fails at the source instead of in some downstream JSON
# parse.
ctrl_local() {
    local r
    r=$(ctrl_send "$NS_SERVER" 127.0.0.1 "$CTRL_PORT" "$1")
    if [[ -z "$r" ]]; then
        echo "  ctrl_local: empty response (server may be dead)" >&2
        return 1
    fi
    printf '%s' "$r"
}

# --- run_test wrapper ---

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
    fi
    # Each phase is responsible for its own teardown — main runner doesn't
    # call bench_cleanup here, because some phases share a server across calls.
}

# --- Phase A: basic command coverage (no client) ---

test_phase_a_basic() {
    local server_log="${LOG_DIR}/phase_a_server.log"

    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        --user alice:secret_a \
        --user bob:secret_b \
        || return 1

    # list_users baseline
    local resp
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  list_users: bad response: $resp"; return 1
    fi
    if ! assert_json_users_eq "$resp" "alice,bob"; then
        echo "  list_users baseline mismatch: $resp"; return 1
    fi
    echo "  list_users baseline: OK"

    # add_user carol
    resp=$(ctrl_local '{"cmd":"add_user","name":"carol","key":"secret_c"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  add_user carol failed: $resp"; return 1
    fi
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_contains "$resp" "carol"; then
        echo "  list_users does not include carol: $resp"; return 1
    fi
    echo "  add_user carol: OK"

    # remove_user carol
    resp=$(ctrl_local '{"cmd":"remove_user","name":"carol"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  remove_user carol failed: $resp"; return 1
    fi
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_excludes "$resp" "carol"; then
        echo "  list_users still has carol: $resp"; return 1
    fi
    echo "  remove_user carol: OK"

    # A 64-byte name must neither alias nor duplicate an existing 63-byte name.
    local name
    printf -v name '%063d' 0
    resp=$(ctrl_local "{\"cmd\":\"add_user\",\"name\":\"$name\",\"key\":\"boundary_key\"}")
    if ! assert_json_field "$resp" ok true; then
        echo "  add_user 63-byte name failed: $resp"; return 1
    fi
    resp=$(ctrl_local "{\"cmd\":\"add_user\",\"name\":\"${name}x\",\"key\":\"other_key\"}")
    if ! assert_json_field "$resp" ok false ||
       ! assert_json_field "$resp" error '"name exceeds 63 bytes"'; then
        echo "  add_user 64-byte name error incorrect: $resp"; return 1
    fi
    resp=$(ctrl_local "{\"cmd\":\"remove_user\",\"name\":\"${name}x\"}")
    if ! assert_json_field "$resp" ok false ||
       ! assert_json_field "$resp" error '"name exceeds 63 bytes"'; then
        echo "  remove_user 64-byte name error incorrect: $resp"; return 1
    fi
    resp=$(ctrl_local "{\"cmd\":\"get_fec_stats\",\"user\":\"${name}x\"}")
    if ! assert_json_field "$resp" ok false ||
       ! assert_json_field "$resp" error '"name exceeds 63 bytes"'; then
        echo "  get_fec_stats 64-byte name error incorrect: $resp"; return 1
    fi
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_eq "$resp" "alice,bob,$name"; then
        echo "  user table changed after overlong name: $resp"; return 1
    fi
    resp=$(ctrl_local "{\"cmd\":\"remove_user\",\"name\":\"$name\"}")
    if ! assert_json_field "$resp" ok true; then
        echo "  remove_user 63-byte name failed: $resp"; return 1
    fi
    echo "  user name length boundary: OK"

    # add_user with missing key
    resp=$(ctrl_local '{"cmd":"add_user","name":"eve"}')
    if ! assert_json_field "$resp" ok false; then
        echo "  add_user-missing-key should have ok=false: $resp"; return 1
    fi
    if [[ "$resp" != *"required"* ]]; then
        echo "  add_user-missing-key error not 'required': $resp"; return 1
    fi
    echo "  add_user missing key: OK"

    # remove_user nonexistent
    resp=$(ctrl_local '{"cmd":"remove_user","name":"ghost"}')
    if ! assert_json_field "$resp" ok false; then
        echo "  remove_user-ghost should have ok=false: $resp"; return 1
    fi
    if [[ "$resp" != *"not found"* ]]; then
        echo "  remove_user-ghost error not 'not found': $resp"; return 1
    fi
    echo "  remove_user nonexistent: OK"

    # get_stats baseline
    resp=$(ctrl_local '{"cmd":"get_stats"}')
    if ! assert_json_field "$resp" ok true; then echo "  get_stats: $resp"; return 1; fi
    if ! assert_json_field "$resp" n_clients 0; then echo "  n_clients != 0: $resp"; return 1; fi
    if ! assert_json_field "$resp" bytes_tx 0; then echo "  bytes_tx != 0: $resp"; return 1; fi
    if ! assert_json_field "$resp" bytes_rx 0; then echo "  bytes_rx != 0: $resp"; return 1; fi
    echo "  get_stats baseline: OK"

    # get_status baseline
    resp=$(ctrl_local '{"cmd":"get_status"}')
    if ! assert_json_field "$resp" ok true; then echo "  get_status: $resp"; return 1; fi
    if ! assert_json_field "$resp" n_clients 0; then echo "  n_clients != 0: $resp"; return 1; fi
    if ! assert_json_field "$resp" clients '[]'; then echo "  clients != []: $resp"; return 1; fi
    echo "  get_status baseline: OK"

    # --status CLI must run inside NS_SERVER
    if ! ip netns exec "$NS_SERVER" "$MQVPN" --status --control-port "$CTRL_PORT" >/dev/null 2>&1; then
        echo "  --status CLI exit nonzero"; return 1
    fi
    echo "  --status CLI: OK"

    return 0
}

# --- Phase B: active session counters ---

test_phase_b_active_session() {
    # Reuse the server left running by phase A (same netns, same CTRL_PORT).
    # If bench_cleanup was called in between, this will fail — that is intentional.
    local client_log="${LOG_DIR}/phase_b_client.log"

    # Connect a client as alice
    start_client_with_auth_key "secret_a" "$client_log" || return 1

    # Wait up to 10s for tunnel to come up via ping
    if ! wait_for 10 ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP"; then
        echo "  tunnel never came up"; tail -20 "$client_log"; return 1
    fi
    echo "  client connected: OK"

    # Offload counters BEFORE the traffic. The tunnel handshake and the ping
    # above have already moved all four off zero, so a ">0 afterwards" check
    # would pass even if post-accept accounting were entirely broken. The
    # delta below is what actually tests "counting under traffic".
    local resp_pre
    resp_pre=$(ctrl_local '{"cmd":"get_stats"}')

    # Drive 5s of iperf3 traffic (client NS → server VIP)
    ip netns exec "$NS_SERVER" iperf3 -s -1 -D --logfile "${LOG_DIR}/phase_b_iperf3_server.log" || true
    sleep 0.2
    ip netns exec "$NS_CLIENT" iperf3 -c "$TUNNEL_SERVER_IP" -t 5 \
        >"${LOG_DIR}/phase_b_iperf3_client1.log" 2>&1 || true
    sleep 1

    # get_stats: n_clients >= 1 and bytes_tx + bytes_rx > 0
    local resp
    resp=$(ctrl_local '{"cmd":"get_stats"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  get_stats failed: $resp"; return 1
    fi
    local bytes_total
    bytes_total=$(python3 - "$resp" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(d.get("bytes_tx", 0) + d.get("bytes_rx", 0))
PY
)
    if (( bytes_total <= 0 )); then
        echo "  bytes_tx + bytes_rx == 0 after iperf3 burst (got $bytes_total): $resp"; return 1
    fi
    echo "  get_stats bytes_total=$bytes_total: OK"

    # Outer-UDP offload counters, under real traffic. Phase H.2 only proves
    # the four keys exist; this proves they are wired to something that
    # actually counts during the traffic above — the "present but always 0"
    # and "counted once at startup, then frozen" classes that the
    # hand-written get_stats snprintf keeps inviting. Deliberately NOT
    # asserting a ratio > 1: batching depends on the kernel and the offered
    # load, and this phase must pass with UdpGso/UdpGro off, where datagrams
    # and syscalls are exactly equal.
    local offload_check
    offload_check=$(python3 - "$resp_pre" "$resp" <<'PY'
import json, sys
KEYS = ("udp_tx_sends", "udp_tx_datagrams", "udp_rx_receives", "udp_rx_datagrams")
pre, post = json.loads(sys.argv[1]), json.loads(sys.argv[2])
errs = []
for k in KEYS:
    if k not in post:
        errs.append(f"{k} absent")
        continue
    # Strictly greater, not just non-zero: the handshake and the tunnel ping
    # already made all four positive before the traffic started.
    d = post[k] - pre.get(k, 0)
    if d <= 0:
        errs.append(f"{k} did not advance ({pre.get(k)} -> {post[k]})")
ts, td = post.get("udp_tx_sends", 0), post.get("udp_tx_datagrams", 0)
rr, rd = post.get("udp_rx_receives", 0), post.get("udp_rx_datagrams", 0)
if td < ts: errs.append(f"tx datagrams<sends ({td}<{ts})")
if rd < rr: errs.append(f"rx datagrams<receives ({rd}<{rr})")
print("; ".join(errs) if errs
      else f"OK tx=+{td - pre.get('udp_tx_datagrams', 0)}/+{ts - pre.get('udp_tx_sends', 0)}"
           f" rx=+{rd - pre.get('udp_rx_datagrams', 0)}/+{rr - pre.get('udp_rx_receives', 0)}")
PY
)
    case "$offload_check" in
        OK\ *) echo "  get_stats offload counters $offload_check" ;;
        *) echo "  get_stats offload counters: $offload_check ($resp)"; return 1 ;;
    esac

    # get_status: clients[0].user == "alice", paths populated, pkt_sent > 0
    resp=$(ctrl_local '{"cmd":"get_status"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  get_status failed: $resp"; return 1
    fi
    local check_status
    check_status=$(python3 - "$resp" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
clients = d.get("clients", [])
if not clients:
    print("no clients"); sys.exit(1)
c = clients[0]
if c.get("user") != "alice":
    print(f"user={c.get('user')} want alice"); sys.exit(1)
paths = c.get("paths") or []
if not paths:
    print("paths empty"); sys.exit(1)
# pkt_sent is per-path (ctrl_cmd_get_status() in control_socket.c); sum across paths.
total_pkt_sent = sum(p.get("pkt_sent", 0) for p in paths)
if total_pkt_sent <= 0:
    print(f"total pkt_sent across paths = {total_pkt_sent}"); sys.exit(1)
# The client's bytes_tx is what the server sent it: the sum over its paths
# (every path is listed here), not sent plus received.
paths_tx = sum(p.get("bytes_tx", 0) for p in paths)
if c.get("bytes_tx") != paths_tx:
    print(f"bytes_tx={c.get('bytes_tx')} != sum of the paths' bytes_tx={paths_tx}"); sys.exit(1)
# state_label was added in v0.5.0 — every path must carry one.
ALLOWED_STATES = {"init", "validating", "active", "closing", "closed", "unknown"}
for p in paths:
    sl = p.get("state_label")
    if sl not in ALLOWED_STATES:
        print(f"bad state_label={sl!r}"); sys.exit(1)
print("ok")
PY
)
    if [[ "$check_status" != "ok" ]]; then
        echo "  get_status check failed ($check_status): $resp"; return 1
    fi
    echo "  get_status alice/paths/pkt_sent: OK"

    # Second iperf3 burst — byte total must grow
    ip netns exec "$NS_SERVER" iperf3 -s -1 -D --logfile "${LOG_DIR}/phase_b_iperf3_server2.log" || true
    sleep 0.2
    ip netns exec "$NS_CLIENT" iperf3 -c "$TUNNEL_SERVER_IP" -t 5 \
        >"${LOG_DIR}/phase_b_iperf3_client2.log" 2>&1 || true
    sleep 1

    local resp2
    resp2=$(ctrl_local '{"cmd":"get_stats"}')
    local bytes_total2
    bytes_total2=$(python3 - "$resp2" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(d.get("bytes_tx", 0) + d.get("bytes_rx", 0))
PY
)
    if (( bytes_total2 <= bytes_total )); then
        echo "  byte total did not grow after 2nd burst ($bytes_total2 <= $bytes_total)"; return 1
    fi
    echo "  byte total grew ($bytes_total -> $bytes_total2): OK"

    # --status CLI must exit 0 AND print non-empty output (run inside NS_SERVER).
    # run_test calls phase functions via `if "$@"`, which silences `set -e`,
    # so we cannot rely on it for exit-code propagation; check explicitly.
    local status_out
    if ! status_out=$(ip netns exec "$NS_SERVER" "$MQVPN" --status --control-port "$CTRL_PORT" 2>&1); then
        echo "  --status CLI exited nonzero: $status_out"; return 1
    fi
    if [[ -z "$status_out" ]]; then
        echo "  --status CLI produced empty output"; return 1
    fi
    echo "  --status CLI non-empty: OK"

    # Teardown: stop client (server stays up for any subsequent phases)
    if [[ -n "$_BENCH_CLIENT_PID" ]]; then
        kill "$_BENCH_CLIENT_PID" 2>/dev/null || true
        wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
        _BENCH_CLIENT_PID=""
    fi

    return 0
}

# --- Phase C: user lifecycle with immediate-kick on remove_user ---

# `xqc_h3_conn_close` is asynchronous: it queues a CONNECTION_CLOSE frame and
# only triggers `cb_h3_conn_close` (which removes the entry from
# `s->sessions[]`) once the close handshake completes. Localhost veth makes
# this sub-second on a healthy box, but we keep a generous budget so the
# assertion is "kick happens within a few seconds" rather than a precise
# timing test.
KICK_OBSERVE_SEC=10

# Helper used by wait_for to poll get_status until n_clients drops to 0.
# Defined as a named function rather than inlined into `bash -c "..."` because
# bash does not export shell functions to subshells by default, so embedded
# `ctrl_local` calls would fail.
_phase_c_status_dropped_dave() {
    local r
    r=$(ctrl_local '{"cmd":"get_status"}') || return 1
    python3 - "$r" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
sys.exit(0 if d.get('n_clients', 1) == 0 else 1)
PY
}

test_phase_c_lifecycle() {
    local server_log="${LOG_DIR}/phase_c_server.log"
    local client_log="${LOG_DIR}/phase_c_client.log"

    # Tear down Phase B and start a fresh server with the same boot user set.
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        --user alice:secret_a \
        --user bob:secret_b \
        || return 1

    # Sanity check
    local resp
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_eq "$resp" "alice,bob"; then
        echo "  fresh server users mismatch: $resp"; return 1
    fi

    # add_user dave
    resp=$(ctrl_local '{"cmd":"add_user","name":"dave","key":"secret_d"}')
    if ! assert_json_field "$resp" ok true; then echo "  add_user dave: $resp"; return 1; fi
    echo "  add_user dave: OK"

    # Connect dave's client (uses runtime-added user; verifies immediate effect)
    start_client_with_auth_key secret_d "$client_log" "" || return 1
    if ! wait_for 10 ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP"; then
        echo "  dave tunnel never came up"; tail -20 "$client_log"; return 1
    fi

    # get_status shows dave
    resp=$(ctrl_local '{"cmd":"get_status"}')
    local user
    user=$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(d['clients'][0]['user'] if d.get('clients') else '')" "$resp")
    if [[ "$user" != "dave" ]]; then echo "  status user=$user expected dave: $resp"; return 1; fi
    echo "  runtime add_user → new client connects as dave: OK"

    # remove_user dave  (kick contract starts here)
    resp=$(ctrl_local '{"cmd":"remove_user","name":"dave"}')
    if ! assert_json_field "$resp" ok true; then echo "  remove_user dave: $resp"; return 1; fi

    # list_users no longer contains dave
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_excludes "$resp" "dave"; then
        echo "  list_users still contains dave: $resp"; return 1
    fi

    # Within KICK_OBSERVE_SEC: get_status drops dave.
    # Use the named helper `_phase_c_status_dropped_dave` (defined just above
    # this phase function) rather than inlining `bash -c "..."` with embedded
    # ctrl_local references; functions are not exported to subshells.
    if ! wait_for "$KICK_OBSERVE_SEC" _phase_c_status_dropped_dave; then
        echo "  get_status did not drop dave within ${KICK_OBSERVE_SEC}s"
        echo "  --- last 30 lines of $server_log ---"
        tail -30 "$server_log" 2>/dev/null
        echo "  --- last response from get_status ---"
        ctrl_local '{"cmd":"get_status"}' 2>/dev/null
        return 1
    fi
    echo "  remove_user kicks active session within ${KICK_OBSERVE_SEC}s: OK"

    # Inner ping now fails
    if ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP" >/dev/null 2>&1; then
        echo "  inner ping still succeeds after kick"; return 1
    fi
    echo "  inner ping fails after kick: OK"

    # Reconnect attempt with secret_d is rejected.
    # Asserting only "ping fails" is too weak (client could die for unrelated
    # reasons). Asserting only client-side log is also weak (we'd be testing the
    # client's error reporting, not the server's auth-revoke). Assert the
    # server-side authoritative signal:
    #   (a) inner ping fails (tunnel never came up)
    #   (b) get_status still shows zero clients (nobody slipped through auth)
    #   (c) server log records "authentication failed" (svr_connect_ip_on_request() in mqvpn_server.c) —
    #       this is the load-bearing assertion that the server rejected the
    #       request specifically because the credential was revoked.
    local reconnect_log="${LOG_DIR}/phase_c_reconnect.log"
    start_client_with_auth_key secret_d "$reconnect_log" "" || return 1
    sleep 4

    # (a) Inner ping must fail
    if ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP" >/dev/null 2>&1; then
        echo "  reconnect with revoked secret_d unexpectedly succeeded (ping)"; return 1
    fi

    # (b) Server-side: still 0 clients
    resp=$(ctrl_local '{"cmd":"get_status"}')
    local status_n
    status_n=$(python3 -c "import json,sys; print(json.loads(sys.argv[1]).get('n_clients',1))" "$resp")
    if (( status_n != 0 )); then
        echo "  reconnect: server reports n_clients=$status_n, expected 0: $resp"; return 1
    fi

    # (c) Server log must contain "authentication failed" emitted from
    # svr_connect_ip_on_request() in mqvpn_server.c ("authentication failed: invalid or missing PSK").
    # `$server_log` was set at the top of this phase function.
    if ! grep -q 'authentication failed' "$server_log" 2>/dev/null; then
        echo "  reconnect: server log lacks 'authentication failed' message"
        echo "  --- last 30 lines of $server_log ---"
        tail -30 "$server_log"
        return 1
    fi
    echo "  reconnect with revoked key rejected (server-side auth fail confirmed): OK"

    # Stop the rejected client so cleanup is clean
    if [[ -n "$_BENCH_CLIENT_PID" ]]; then
        kill "$_BENCH_CLIENT_PID" 2>/dev/null || true
        wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
        _BENCH_CLIENT_PID=""
    fi

    return 0
}

# --- Phase D: security & robustness ---

test_phase_d_security() {
    local server_log="${LOG_DIR}/phase_d_server.log"

    # Fresh server, default bind (127.0.0.1)
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        || return 1

    # D1 — default bind: NS_SERVER 127.0.0.1 succeeds, NS_CLIENT veth IP refused
    local resp
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  D1 NS_SERVER 127.0.0.1 should succeed: $resp"; return 1
    fi
    # NS_SERVER's veth IP on Path A is the well-known IP_A_SERVER_ADDR (10.100.0.1).
    # NB: the device on the server side is VETH_A1, not VETH_A0 — VETH_A0 is moved
    # to NS_CLIENT in bench_env_setup.sh's bench_setup_netns_n. Use the IP directly to avoid lookups.
    local server_veth_ip="$IP_A_SERVER_ADDR"
    if ! expect_refused "$NS_CLIENT" "$server_veth_ip" "$CTRL_PORT"; then
        echo "  D1 NS_CLIENT $server_veth_ip:$CTRL_PORT should be refused"; return 1
    fi
    echo "  D1 default bind: OK"

    # D2 — --control-addr 0.0.0.0
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        --control-addr 0.0.0.0 \
        || return 1
    # IP_A_SERVER_ADDR is stable across netns recreates (it's a constant in bench_env_setup.sh).
    server_veth_ip="$IP_A_SERVER_ADDR"
    resp=$(ctrl_send "$NS_CLIENT" "$server_veth_ip" "$CTRL_PORT" '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  D2 --control-addr 0.0.0.0 from NS_CLIENT should succeed: $resp"; return 1
    fi
    echo "  D2 --control-addr 0.0.0.0: OK"

    # Restart with default bind for D3-D6
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        || return 1

    # D3 — missing cmd
    resp=$(ctrl_local '{}')
    if [[ "$resp" != *"missing cmd"* ]]; then
        echo "  D3 missing cmd: $resp"; return 1
    fi
    echo "  D3 missing cmd: OK"

    # D4 — unknown cmd
    resp=$(ctrl_local '{"cmd":"shutdown"}')
    if [[ "$resp" != *"unknown cmd"* ]]; then
        echo "  D4 unknown cmd: $resp"; return 1
    fi
    echo "  D4 unknown cmd: OK"

    # D5a — partial JSON closed by EOF (the truncated document does not parse; returns "missing cmd")
    resp=$(ctrl_local '{"cmd":"add_user"')
    if [[ "$resp" != *"missing cmd"* ]]; then
        echo "  D5a truncated EOF: $resp"; return 1
    fi
    # Server still responsive
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then echo "  D5a follow-up failed: $resp"; return 1; fi
    echo "  D5a partial JSON via EOF returns 'missing cmd' error: OK"

    # D5b — partial JSON held open (no EOF, idle timeout closes silently with no response)
    local d5b_out
    d5b_out=$(timeout 8 bash -c "
        (printf '{\"cmd\":\"add_user\"'; sleep 7) | ip netns exec '$NS_SERVER' nc 127.0.0.1 '$CTRL_PORT' 2>/dev/null
    " || true)
    if [[ -n "$d5b_out" ]]; then
        echo "  D5b expected silent close (empty output) but got: $d5b_out"; return 1
    fi
    # Server still responsive
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then echo "  D5b follow-up failed: $resp"; return 1; fi
    echo "  D5b partial JSON held open closes silently: OK"

    # D6 — oversized request (8 KB)
    local big_payload
    big_payload=$(python3 -c "import sys; sys.stdout.write('{\"cmd\":\"add_user\",\"name\":\"a\",\"key\":\"' + 'x'*8192 + '\"}')")
    resp=$(printf '%s' "$big_payload" | ip netns exec "$NS_SERVER" nc -q1 127.0.0.1 "$CTRL_PORT" 2>/dev/null | head -c 16384 || true)
    # Either some JSON-shaped response or empty close — both acceptable, just no crash
    sleep 1
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then echo "  D6 follow-up failed (server may have crashed): $resp"; return 1; fi
    echo "  D6 oversized request handled, server still responsive: OK"

    # D7 — max users on a fresh empty-table server
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        || return 1
    local d7_succ=0
    local d7_fail=0
    for i in $(seq 1 70); do
        resp=$(ctrl_local "{\"cmd\":\"add_user\",\"name\":\"u$i\",\"key\":\"k$i\"}")
        if assert_json_field "$resp" ok true; then
            d7_succ=$((d7_succ + 1))
        elif [[ "$resp" == *"add_user failed"* ]]; then
            d7_fail=$((d7_fail + 1))
        fi
    done
    if (( d7_succ != 64 )); then
        echo "  D7 expected 64 successes, got $d7_succ"; return 1
    fi
    if (( d7_fail < 6 )); then
        echo "  D7 expected ≥6 'add_user failed' errors, got $d7_fail"; return 1
    fi
    echo "  D7 max users: 64 succ + $d7_fail fail: OK"

    # D8 — concurrent connections (max-conns enforcement)
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        || return 1

    # Open 8 connections that hold for ~4s (long enough for the retry loop below
    # to register all 8 on the server before timing out).
    local d8_holders=()
    for i in $(seq 1 8); do
        ip netns exec "$NS_SERVER" bash -c "(sleep 4) | nc 127.0.0.1 $CTRL_PORT >/dev/null 2>&1" &
        d8_holders+=("$!")
    done

    # The original "sleep 0.3 then send 9th" pattern races on busy hosts because
    # we have no way to poll n_conns from the control API. Instead, retry the
    # 9th connection up to 20 times (200 ms each = 4 s budget) until we observe
    # either the expected "too many connections" error OR the budget runs out.
    # This converges in ≤1 retry on a normal box but tolerates a slow netns boot.
    local resp9=""
    local attempts=0
    while (( attempts < 20 )); do
        resp9=$(ctrl_local '{"cmd":"x"}' || true)
        if [[ "$resp9" == *"too many connections"* ]]; then
            break
        fi
        sleep 0.2
        attempts=$((attempts + 1))
    done
    # Wait ONLY for the holder PIDs — bare `wait` would also wait on the
    # mqvpn server (which is also a backgrounded job in this shell) and hang
    # the test forever. Guard each `wait` with `|| true` because some `nc`
    # implementations return nonzero when the server closes on empty input.
    local h
    for h in "${d8_holders[@]}"; do
        wait "$h" 2>/dev/null || true
    done

    if [[ "$resp9" != *"too many connections"* ]]; then
        echo "  D8 9th connection never got 'too many connections' (last resp: $resp9)"; return 1
    fi
    echo "  D8 max-conns enforcement (after $attempts retries): OK"

    # Server recovered: list_users succeeds
    sleep 1
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  D8 server did not recover: $resp"; return 1
    fi
    echo "  D8 server recovered after holders released: OK"

    return 0
}

# --- Phase E: restart does not persist runtime users ---

test_phase_e_restart() {
    local server_log="${LOG_DIR}/phase_e_server.log"
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        || return 1

    # Add two runtime users
    local resp
    resp=$(ctrl_local '{"cmd":"add_user","name":"erin","key":"secret_e"}')
    assert_json_field "$resp" ok true || { echo "  add erin: $resp"; return 1; }
    resp=$(ctrl_local '{"cmd":"add_user","name":"frank","key":"secret_f"}')
    assert_json_field "$resp" ok true || { echo "  add frank: $resp"; return 1; }
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_eq "$resp" "erin,frank"; then
        echo "  pre-restart users != [erin,frank]: $resp"; return 1
    fi
    echo "  pre-restart users: OK"

    # SIGTERM the running server, wait for exit.
    kill -TERM "$_BENCH_SERVER_PID" 2>/dev/null || true
    wait "$_BENCH_SERVER_PID" 2>/dev/null || true

    # Restart with the IDENTICAL flags. Append (>>) instead of truncate (>)
    # so the pre-restart log is preserved — useful for post-mortem if the
    # restart itself fails (we want to see what the original server logged).
    ip netns exec "$NS_SERVER" "$MQVPN" --mode server \
        --listen "0.0.0.0:${VPN_LISTEN_PORT}" \
        --subnet 10.0.0.0/24 \
        --cert "$_BENCH_WORK_DIR/server.crt" \
        --key "$_BENCH_WORK_DIR/server.key" \
        --log-level "$BENCH_LOG_LEVEL" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        >>"$server_log" 2>&1 &
    _BENCH_SERVER_PID=$!
    sleep 2

    if ! kill -0 "$_BENCH_SERVER_PID" 2>/dev/null; then
        echo "  restart failed; tail of log:"; tail -20 "$server_log"; return 1
    fi

    # New list_users must be empty
    resp=$(ctrl_local '{"cmd":"list_users"}')
    if ! assert_json_users_eq "$resp" ""; then
        echo "  post-restart users != []: $resp"; return 1
    fi
    echo "  post-restart users empty (runtime users not persisted): OK"

    return 0
}

# --- Phase F: scheduler matrix smoke ---

# Helper: _phase_f_one <scheduler>
# Tear down, fresh netns, start server and client with the given scheduler,
# drive ping, and assert clients[0].paths non-empty, pkt_sent > 0, bytes_tx > 0.
_phase_f_one() {
    local sched="$1"
    local server_log="${LOG_DIR}/phase_f_server_${sched}.log"
    local client_log="${LOG_DIR}/phase_f_client_${sched}.log"

    # Tear down prior state and set up fresh netns
    bench_cleanup
    bench_setup_netns

    # Start server with the given scheduler and alice
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" \
        --control-port "$CTRL_PORT" \
        --scheduler "$sched" \
        --user alice:secret_a \
        || { echo "  server failed for scheduler=$sched"; return 1; }

    # Start client with the same scheduler
    start_client_with_auth_key secret_a "$client_log" "--scheduler $sched" || return 1

    # Wait up to 10s for tunnel to come up via ping
    if ! wait_for 10 ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP"; then
        echo "  scheduler=$sched: tunnel never came up"
        tail -20 "$client_log" >&2
        return 1
    fi
    echo "  scheduler=$sched: tunnel up"

    # Drive ping -c 5 to generate traffic
    ip netns exec "$NS_CLIENT" ping -c 5 "$TUNNEL_SERVER_IP" >/dev/null 2>&1 || true
    sleep 1

    # Assert clients[0].paths non-empty, pkt_sent > 0, bytes_tx > 0
    local resp
    resp=$(ctrl_local '{"cmd":"get_status"}')
    if ! assert_json_field "$resp" ok true; then
        echo "  scheduler=$sched: get_status failed: $resp"; return 1
    fi

    local check_paths
    check_paths=$(python3 - "$resp" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
clients = d.get("clients", [])
if not clients:
    print("no clients"); sys.exit(1)
c = clients[0]
paths = c.get("paths") or []
if not paths:
    print("paths empty"); sys.exit(1)
# pkt_sent is per-path (ctrl_cmd_get_status() in control_socket.c); sum across paths.
total_pkt_sent = sum(p.get("pkt_sent", 0) for p in paths)
if total_pkt_sent <= 0:
    print(f"total pkt_sent across paths = {total_pkt_sent}"); sys.exit(1)
# state_label was added in v0.5.0 — every path must carry one.
ALLOWED_STATES = {"init", "validating", "active", "closing", "closed", "unknown"}
for p in paths:
    sl = p.get("state_label")
    if sl not in ALLOWED_STATES:
        print(f"bad state_label={sl!r}"); sys.exit(1)
print("ok")
PY
)
    if [[ "$check_paths" != "ok" ]]; then
        echo "  scheduler=$sched: paths/pkt_sent check failed ($check_paths): $resp"; return 1
    fi

    # Check bytes_tx via get_stats
    local resp_stats
    resp_stats=$(ctrl_local '{"cmd":"get_stats"}')
    if ! assert_json_field "$resp_stats" ok true; then
        echo "  scheduler=$sched: get_stats failed: $resp_stats"; return 1
    fi

    local bytes_tx
    bytes_tx=$(python3 - "$resp_stats" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print(d.get("bytes_tx", 0))
PY
)
    if (( bytes_tx <= 0 )); then
        echo "  scheduler=$sched: bytes_tx=$bytes_tx (expected > 0): $resp_stats"; return 1
    fi

    echo "  scheduler=$sched: OK (paths OK, pkt_sent OK, bytes_tx=$bytes_tx)"
    return 0
}

test_phase_f_scheduler_smoke() {
    local sched
    for sched in minrtt wlb backup_fec; do
        if [[ "$sched" == "backup_fec" && "$MQVPN_HAS_FEC" -eq 0 ]]; then
            echo "  scheduler=backup_fec: skipped (binary built without FEC; see preflight NOTE)"
            continue
        fi
        if ! _phase_f_one "$sched"; then
            return 1
        fi
    done
    return 0
}

# ── Phase G: INI-driven control-API enablement (control-plane only) ───────
#
# Locks two contracts introduced by file_cfg → main.c integration:
#   1. INI [Control] Listen alone enables the API (no CLI --control-port)
#   2. Per-field merge: INI port + CLI --control-addr → CLI addr, INI port
#
# This is control-plane only — no client connection, no data plane traffic.
# Runs LAST so it doesn't disrupt the alice/bob server chain that Phases A→F
# rely on (Phase B explicitly reuses Phase A's server).
test_phase_g_ini_config() {
    local server_log_a="${LOG_DIR}/phase_g_ini_a_server.log"
    local server_log_b="${LOG_DIR}/phase_g_ini_b_server.log"
    local ini_port_a=19090
    local ini_port_b=19091

    # Phase F's last iteration leaves a server+client+netns alive. Mirror the
    # _phase_f_one pattern: tear down everything before binding 4433 again.
    echo "  G: tear down prior phase residue and re-create netns"
    bench_cleanup
    bench_setup_netns

    # Seed artifacts ONCE. bench_start_vpn_server populates _BENCH_PSK, server.crt,
    # server.key under a FRESH _BENCH_WORK_DIR (it does mktemp -d at the top), and
    # starts a server we'll tear down before re-launching with --config. Subsequent
    # relaunches in this phase use relaunch_server_in_ns, which does NOT re-seed
    # (re-seeding would invalidate the INI we wrote with the prior PSK and would
    # also produce a different _BENCH_WORK_DIR).
    echo "  G: seeding cert/key/PSK"
    if ! bench_start_vpn_server >"${server_log_a}.bringup" 2>&1; then
        echo "  bench_start_vpn_server failed for phase G; tail of bringup:" >&2
        tail -20 "${server_log_a}.bringup" >&2
        return 1
    fi

    # _BENCH_WORK_DIR is now valid — compute INI paths AFTER the seed call.
    local ini_a="$_BENCH_WORK_DIR/phase_g_ini_a.conf"
    local ini_b="$_BENCH_WORK_DIR/phase_g_ini_b.conf"

    # ── G.1: INI-only enablement (no --control-port on CLI)
    echo "  G.1: [Control] Listen in INI alone enables the API"

    cat > "$ini_a" <<EOF
[Interface]
Listen = 0.0.0.0:${VPN_LISTEN_PORT}
Subnet = 10.0.0.0/24
TunName = mqvpn-e2e-g-ini
LogLevel = ${BENCH_LOG_LEVEL}

[TLS]
Cert = ${_BENCH_WORK_DIR}/server.crt
Key  = ${_BENCH_WORK_DIR}/server.key

[Auth]
Key = ${_BENCH_PSK}

[Control]
Listen = 127.0.0.1:${ini_port_a}
EOF

    if ! relaunch_server_in_ns "$server_log_a" --config "$ini_a"; then
        return 1
    fi

    local resp_a
    resp_a=$(ctrl_send "$NS_SERVER" 127.0.0.1 "$ini_port_a" '{"cmd":"get_status"}')
    if [[ -z "$resp_a" ]]; then
        echo "  G.1: empty response from INI-driven control API" >&2
        return 1
    fi
    if ! assert_json_field "$resp_a" ok true; then
        echo "  G.1: INI-enabled API did not respond ok=true: $resp_a" >&2
        return 1
    fi
    echo "  G.1: OK"

    # ── G.2: per-field merge — INI port + CLI --control-addr override
    echo "  G.2: per-field merge — INI port preserved when CLI overrides addr"

    sed "s|${ini_port_a}|${ini_port_b}|g" "$ini_a" > "$ini_b"

    if ! relaunch_server_in_ns "$server_log_b" \
            --config "$ini_b" --control-addr 127.0.0.1; then
        return 1
    fi

    local resp_b
    resp_b=$(ctrl_send "$NS_SERVER" 127.0.0.1 "$ini_port_b" '{"cmd":"get_status"}')
    if [[ -z "$resp_b" ]]; then
        echo "  G.2: empty response — per-field merge regression?" >&2
        return 1
    fi
    if ! assert_json_field "$resp_b" ok true; then
        echo "  G.2: per-field merge did not respond ok=true: $resp_b" >&2
        return 1
    fi
    echo "  G.2: OK"

    # Cleanup is handled by bench_cleanup at script exit.
    return 0
}

# ── Phase H: new v0.5.0 control-API commands (build_info / fec_stats / all) ──
#
# Self-contained: own netns + server. The earlier feat-branch revision relied
# on inheriting an alice-connected server from Phase F, but CI skips F (and B)
# via MQVPN_E2E_SKIP_PHASES, leaving Phase H to inherit Phase E's
# kill+restart server. Under sanitizer (ASan/UBSan) builds the kill+restart
# can leave the control listener not-yet-bound when this phase enters,
# producing empty/late responses (observed: get_build_info returning empty
# `version`).
#
# Runs BEFORE Phase G (g_ini_config), which is the only remaining phase
# that tears down its own setup at exit.
test_phase_h_new_commands() {
    local server_log="${LOG_DIR}/phase_h_server.log"

    bench_cleanup
    bench_setup_netns

    # Mirror phase_g_ini_config's pattern (which passes CI) instead of
    # start_server_with_flags: seed cert/key/PSK via bench_start_vpn_server,
    # then relaunch with our explicit flags via relaunch_server_in_ns.
    # alice is a *registered* auth-table user but is NOT connected (no
    # client). get_fec_stats user="alice" therefore takes the "user not
    # found" branch (acceptable per the 3-outcome contract).
    if ! bench_start_vpn_server >"${server_log}.bringup" 2>&1; then
        echo "  Phase H: bench_start_vpn_server failed; tail of bringup:" >&2
        tail -20 "${server_log}.bringup" >&2
        return 1
    fi

    if ! relaunch_server_in_ns "$server_log" \
            --mode server \
            --listen "0.0.0.0:${VPN_LISTEN_PORT}" \
            --subnet 10.0.0.0/24 \
            --cert "${_BENCH_WORK_DIR}/server.crt" \
            --key "${_BENCH_WORK_DIR}/server.key" \
            --auth-key "$_BENCH_PSK" \
            --control-port "$CTRL_PORT" \
            --user alice:secret_a; then
        return 1
    fi

    # Wait for the control listener to actually accept connections. The
    # `kill -0` + `sleep 1` inside relaunch_server_in_ns only proves the
    # process exists; under sanitizer it can take significantly longer for
    # libevent to bind and start servicing. Poll for up to 5s.
    #
    # Use a direct substring match instead of jget — the previous version
    # called `python3 -c '...' | jget ok` per iteration and at least under
    # CI sanitizer the subshell composition produced `==` comparisons that
    # never matched even when the probe clearly contained "ok":true. The
    # control server's response key order is fixed by control_socket.c, so
    # a literal substring match is sufficient and avoids the subshell.
    local i probe ready=0
    for i in $(seq 1 25); do
        probe=$(ctrl_send "$NS_SERVER" 127.0.0.1 "$CTRL_PORT" '{"cmd":"get_status"}' 2>/dev/null)
        if [[ "$probe" == *'"ok":true'* ]]; then
            ready=1
            break
        fi
        sleep 0.2
    done
    if (( ready != 1 )); then
        echo "  Phase H: control API not ready after 5s" >&2
        echo "  Phase H: last probe response: [$probe]" >&2
        echo "  Phase H: server PID alive? $(kill -0 "$_BENCH_SERVER_PID" 2>/dev/null && echo yes || echo no)" >&2
        echo "  Phase H: ss listeners inside $NS_SERVER:" >&2
        ip netns exec "$NS_SERVER" ss -tlnp 2>&1 | head -10 >&2 || true
        echo "  Phase H: tail of server log:" >&2
        tail -30 "$server_log" >&2
        return 1
    fi

    echo "--- Phase H.1: get_build_info ---"
    local RESP
    RESP=$(ctrl_local '{"cmd":"get_build_info"}')
    assert_json_field "$RESP" ok true        || { echo "FAIL H.1: ok ($RESP)"; return 1; }
    local VER SCHED FECE
    VER=$(echo "$RESP" | jget version)
    SCHED=$(echo "$RESP" | jget scheduler)
    FECE=$(echo "$RESP" | jget fec_enabled)
    [[ -n "$VER" ]]                          || { echo "FAIL H.1: empty version ($RESP)"; return 1; }
    case "$SCHED" in minrtt|wlb|backup_fec|unknown) ;; *)
        echo "FAIL H.1: unexpected scheduler=$SCHED"; return 1 ;;
    esac
    case "$FECE" in 0|1) ;; *) echo "FAIL H.1: fec_enabled=$FECE"; return 1 ;; esac

    echo "--- Phase H.2: get_stats extended fields ---"
    RESP=$(ctrl_local '{"cmd":"get_stats"}')
    assert_json_field "$RESP" ok true        || { echo "FAIL H.2: ok ($RESP)"; return 1; }
    for k in n_clients bytes_tx bytes_rx dgram_sent dgram_recv dgram_lost dgram_acked \
             udp_tx_sends udp_tx_datagrams udp_rx_receives udp_rx_datagrams udp_rx_drops \
             uptime_sec; do
        local v
        v=$(echo "$RESP" | jget "$k")
        [[ -n "$v" ]] || { echo "FAIL H.2: missing $k in $RESP"; return 1; }
    done
    # No client is connected in this self-contained phase, so n_clients == 0
    # and dgram_* may be 0. Only enforce uptime_sec >= 0 (set even on empty
    # server). The "fields present but always 0" regression class is covered
    # by Phase B (active session) when not skipped.
    local UP
    UP=$(echo "$RESP" | jget uptime_sec)
    [[ "$UP" -ge 0 ]] || { echo "FAIL H.2: uptime_sec<0 ($RESP)"; return 1; }

    echo "--- Phase H.3: get_fec_stats — accept all three valid outcomes ---"
    # Acceptable outcomes for the registered-but-not-connected user "alice":
    #   1. ok=true with all fields  (would require active session)
    #   2. error="user not found"   (current state — no client connected)
    #   3. error="fec not built"    (FEC missing from build)
    RESP=$(ctrl_local '{"cmd":"get_fec_stats","user":"alice"}')
    local OK ERR
    OK=$(echo "$RESP" | jget ok)
    ERR=$(echo "$RESP" | jget error)
    if [[ "$OK" == "true" ]]; then
        local k v
        for k in user enable_fec mp_state mp_state_label fec_send_cnt fec_recover_cnt \
                 lost_dgram_cnt total_app_bytes standby_app_bytes; do
            v=$(echo "$RESP" | jget "$k")
            [[ -n "$v" ]] || { echo "FAIL H.3: missing $k in $RESP"; return 1; }
        done
        [[ "$(echo "$RESP" | jget user)" == "alice" ]] \
            || { echo "FAIL H.3: user mismatch in $RESP"; return 1; }
        # mp_state_label must be one of the documented values.
        local MPL
        MPL=$(echo "$RESP" | jget mp_state_label)
        case "$MPL" in
            single_path|active_with_standby|standby_only|active_only|unknown) ;;
            *) echo "FAIL H.3: bad mp_state_label=$MPL"; return 1 ;;
        esac
    elif [[ "$ERR" == "user not found" || "$ERR" == "fec not built" ]]; then
        echo "INFO H.3: $ERR (ok-path not exercised this run)"
    else
        echo "FAIL H.3: unexpected response $RESP"; return 1
    fi

    echo "--- Phase H.4: get_all_fec_stats — bulk variant ---"
    # Either ok=true with clients[] array (likely empty in this phase), or
    # error="fec not built".
    RESP=$(ctrl_local '{"cmd":"get_all_fec_stats"}')
    OK=$(echo "$RESP" | jget ok)
    ERR=$(echo "$RESP" | jget error)
    if [[ "$OK" == "true" ]]; then
        local NC
        NC=$(echo "$RESP" | jget n_clients)
        [[ -n "$NC" ]] || { echo "FAIL H.4: missing n_clients in $RESP"; return 1; }
        local CHECK
        CHECK=$(python3 - "$RESP" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
clients = d.get("clients") or []
ALLOWED = {"single_path","active_with_standby","standby_only","active_only","unknown"}
for c in clients:
    if c.get("mp_state_label") not in ALLOWED:
        print(f"bad mp_state_label={c.get('mp_state_label')}"); sys.exit(1)
    # mp_state is the raw xquic value; only 0/1/2 are produced today.
    ms = c.get("mp_state")
    if ms not in (0, 1, 2):
        print(f"unexpected mp_state={ms}"); sys.exit(1)
    for k in ("user","enable_fec","mp_state","fec_send_cnt","fec_recover_cnt",
              "lost_dgram_cnt","total_app_bytes","standby_app_bytes"):
        if k not in c:
            print(f"missing {k} in {c}"); sys.exit(1)
print("ok")
PY
)
        [[ "$CHECK" == "ok" ]] || { echo "FAIL H.4: $CHECK ($RESP)"; return 1; }
    elif [[ "$ERR" == "fec not built" ]]; then
        echo "INFO H.4: fec not built (ok-path not exercised this run)"
    else
        echo "FAIL H.4: unexpected response $RESP"; return 1
    fi

    echo "--- Phase H.5: error paths ---"
    # Always-known-invalid user → "user not found" or "fec not built"
    RESP=$(ctrl_local '{"cmd":"get_fec_stats","user":"definitely-not-a-user-zzz"}')
    ERR=$(echo "$RESP" | jget error)
    case "$ERR" in
        "user not found"|"fec not built") ;;
        *) echo "FAIL H.5 nobody: got $RESP"; return 1 ;;
    esac

    # Missing user arg → always "user required"
    RESP=$(ctrl_local '{"cmd":"get_fec_stats"}')
    [[ "$(echo "$RESP" | jget error)" == "user required" ]] \
        || { echo "FAIL H.5 missing-arg: got $RESP"; return 1; }

    return 0
}

# --- Phase I: per-user (client-requested) scheduler ---

# _phase_i_stop_client: stop the client started by start_client_with_auth_key.
_phase_i_stop_client() {
    if [[ -n "$_BENCH_CLIENT_PID" ]]; then
        kill "$_BENCH_CLIENT_PID" 2>/dev/null || true
        wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
        _BENCH_CLIENT_PID=""
    fi
    return 0
}

# _phase_i_order <log> <start_line> <negotiation-ERE>
# Ordering rule: within the log window after <start_line>, the first
# negotiation line and (independently) the first secondary-path activation
# (`path[N] activate:`; only secondary paths log it) must both exist, negotiation first. Prints both
# line numbers on failure. awk reads to EOF (no early-exit reader).
_phase_i_order() {
    local log="$1" start="$2" neg_re="$3" neg act
    neg=$(tail -n "+$((start + 1))" "$log" | NEG_RE="$neg_re" awk \
        'f == 0 && $0 ~ ENVIRON["NEG_RE"] { f = NR } END { print f + 0 }')
    act=$(tail -n "+$((start + 1))" "$log" | awk \
        'f == 0 && $0 ~ /path\[[0-9]+\] activate:/ { f = NR } END { print f + 0 }')
    if (( neg == 0 || act == 0 || neg >= act )); then
        echo "  ordering violated in $log (window starts after line $start): " \
             "negotiation '$neg_re' at window line $neg (0=absent)," \
             "first secondary activate at window line $act (0=absent)"
        return 1
    fi
    echo "  ordering OK: negotiation at window line $neg < first secondary activate at $act"
    return 0
}

# _phase_i_status_ok <user> <scheduler> <n_paths>  → 0 when get_status shows it
_phase_i_status_ok() {
    local resp
    resp=$(ctrl_local '{"cmd":"get_status"}') || return 1
    python3 - "$resp" "$1" "$2" "$3" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
for c in d.get("clients", []):
    if c.get("user") == sys.argv[2]:
        ok = (sys.argv[3] == "any" or c.get("scheduler") == sys.argv[3]) and (
            sys.argv[4] == "any" or c.get("n_paths") == int(sys.argv[4]))
        sys.exit(0 if ok else 1)
sys.exit(1)
PY
}

# _phase_i_expect <user> <scheduler> <n_paths|any>: wait up to 10s, print JSON on failure
_phase_i_expect() {
    if wait_for 10 _phase_i_status_ok "$1" "$2" "$3"; then
        echo "  get_status: $1 scheduler=$2 n_paths=$3 OK"
        return 0
    fi
    echo "  get_status: $1 expected scheduler=$2 n_paths=$3; got: $(ctrl_local '{"cmd":"get_status"}')"
    return 1
}

# _phase_i_client_up <key> <log> <flags>: start client, wait for tunnel ping
_phase_i_client_up() {
    start_client_with_auth_key "$1" "$2" "$3" || return 1
    if ! wait_for 15 ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP"; then
        echo "  tunnel never came up (flags: $3); tail of $2:"
        tail -20 "$2" >&2
        return 1
    fi
    return 0
}

# _phase_i_log_has <log> <ERE> <what>: assert match, print tail of log if absent
_phase_i_log_has() {
    if grep -qE "$2" "$1"; then
        echo "  $3: OK"
        return 0
    fi
    echo "  $3: pattern '$2' not in $1; matching-ish lines: $(grep -E 'scheduler' "$1" | tail -5)"
    return 1
}

test_phase_i_client_scheduler() {
    local server_log="${LOG_DIR}/phase_i_server.log"
    local alice_log="${LOG_DIR}/phase_i_alice.log"
    local bob_log="${LOG_DIR}/phase_i_bob.log"
    local n0 n1 cnt out

    # Step 1: fresh netns, server wlb + client choice allowed.
    # INFO lines need --log-level info; BENCH_LOG_LEVEL defaults to info.
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" --control-port "$CTRL_PORT" \
        --scheduler wlb --allow-client-scheduler \
        --user alice:secret_a --user bob:secret_b \
        || { echo "  server failed to start"; return 1; }
    local -a srv_base=(--mode server --listen "0.0.0.0:${VPN_LISTEN_PORT}"
        --subnet 10.0.0.0/24 --cert "$_BENCH_WORK_DIR/server.crt"
        --key "$_BENCH_WORK_DIR/server.key" --log-level "$BENCH_LOG_LEVEL"
        --auth-key "$_BENCH_PSK" --control-port "$CTRL_PORT"
        --user alice:secret_a --user bob:secret_b)

    # Step 2: alice opts in, asks for minrtt.
    echo "  I.2 alice requests minrtt"
    _phase_i_client_up secret_a "$alice_log" "--scheduler minrtt --request-server-scheduler" || return 1
    _phase_i_expect alice minrtt 2 || return 1
    _phase_i_log_has "$server_log" 'client requested scheduler minrtt: applied \(user=alice\)' "I.2 server log" || return 1
    _phase_i_order "$alice_log" 0 'server scheduler: minrtt \(requested minrtt\)' || return 1

    # Step 3: server restart while alice stays up; she must renegotiate.
    echo "  I.3 reconnect while opted in"
    n0=$(wc -l < "$alice_log")
    relaunch_server_in_ns "${LOG_DIR}/phase_i_server_3.log" "${srv_base[@]}" \
        --scheduler wlb --allow-client-scheduler || return 1
    # The killed server sent no CONNECTION_CLOSE: push one packet so the new
    # server's stateless reset reaches alice at once (as run_reconnect_test.sh polls ping).
    ip netns exec "$NS_CLIENT" ping -c 1 -W 1 "$TUNNEL_SERVER_IP" >/dev/null 2>&1 || true
    if ! wait_for_log_after "$alice_log" 'server scheduler: minrtt \(requested minrtt\)' "$n0" 30; then
        echo "  I.3 no renegotiation line after alice log line $n0; tail:"
        tail -20 "$alice_log" >&2
        return 1
    fi
    if ! wait_for_log_after "$alice_log" 'path\[[0-9]+\] activate:' "$n0" 5; then
        echo "  I.3 no 'activate:' line after alice log line $n0; tail:"
        tail -20 "$alice_log" >&2
        return 1
    fi
    _phase_i_order "$alice_log" "$n0" 'server scheduler: minrtt \(requested minrtt\)' || return 1
    _phase_i_expect alice minrtt 2 || return 1
    _phase_i_stop_client

    # Step 4: bob does not opt in; his --scheduler is local only.
    echo "  I.4 bob without request"
    n1=$(wc -l < "${LOG_DIR}/phase_i_server_3.log")
    _phase_i_client_up secret_b "$bob_log" "--scheduler minrtt" || return 1
    _phase_i_expect bob wlb any || return 1
    cnt=$(tail -n "+$((n1 + 1))" "${LOG_DIR}/phase_i_server_3.log" | command grep -cE 'client requested scheduler' || true)
    if [[ "$cnt" != "0" ]]; then
        echo "  I.4 server logged $cnt 'client requested scheduler' lines after bob started:"
        tail -n "+$((n1 + 1))" "${LOG_DIR}/phase_i_server_3.log" | command grep -E 'client requested scheduler'
        return 1
    fi
    echo "  I.4 no 'client requested scheduler' line for bob: OK"
    _phase_i_stop_client

    # Step 5: server without --allow-client-scheduler refuses.
    echo "  I.5 server disallows client choice"
    relaunch_server_in_ns "${LOG_DIR}/phase_i_server_5.log" "${srv_base[@]}" --scheduler wlb || return 1
    _phase_i_client_up secret_a "$alice_log" "--scheduler minrtt --request-server-scheduler" || return 1
    _phase_i_expect alice wlb any || return 1
    _phase_i_log_has "${LOG_DIR}/phase_i_server_5.log" \
        'client requested scheduler minrtt: not applied \(disabled\), using wlb \(user=alice\)' "I.5 server log" || return 1
    _phase_i_log_has "$alice_log" 'server scheduler: wlb \(requested minrtt\)' "I.5 client log" || return 1
    _phase_i_stop_client

    # Step 6: server minrtt, alice asks for wlb; traffic must flow.
    echo "  I.6 minrtt -> wlb direction"
    relaunch_server_in_ns "${LOG_DIR}/phase_i_server_6.log" "${srv_base[@]}" \
        --scheduler minrtt --allow-client-scheduler || return 1
    _phase_i_client_up secret_a "$alice_log" "--scheduler wlb --request-server-scheduler" || return 1
    _phase_i_expect alice wlb 2 || return 1
    out=$(ip netns exec "$NS_CLIENT" ping -c 20 -i 0.2 -W 2 "$TUNNEL_SERVER_IP" 2>&1 || true)
    if ! grep -qE ' 0% packet loss' <<< "$out"; then
        echo "  I.6 ping loss: $(tail -3 <<< "$out")"
        return 1
    fi
    echo "  I.6 ping 20 packets, 0% loss: OK"
    _phase_i_stop_client

    # Step 7: old server (no scheduler echo), only if a binary is named.
    if [[ -z "${MQVPN_E2E_OLD_SERVER:-}" ]]; then
        echo "  SKIP phase_i old-server step"
        return 0
    fi
    echo "  I.7 old server: $MQVPN_E2E_OLD_SERVER"
    MQVPN="$MQVPN_E2E_OLD_SERVER" relaunch_server_in_ns "${LOG_DIR}/phase_i_server_7.log" \
        "${srv_base[@]}" --scheduler wlb || return 1
    _phase_i_client_up secret_a "$alice_log" "--scheduler minrtt --request-server-scheduler" || return 1
    if ! wait_for_log_after "$alice_log" 'path\[[0-9]+\] activate:' 0 5; then
        echo "  I.7 no 'activate:' line in alice log; tail:"
        tail -20 "$alice_log" >&2
        return 1
    fi
    _phase_i_order "$alice_log" 0 'server did not report its scheduler \(requested minrtt\)' || return 1
    _phase_i_expect alice any 2 || return 1
    _phase_i_stop_client
    return 0
}

# --- Phase J: fixed user IP ---

# _phase_j_status <user>  → prints "<n_entries> <vpn_ip>" for <user> in get_status
_phase_j_status() {
    local resp
    resp=$(ctrl_local '{"cmd":"get_status"}') || return 1
    python3 - "$resp" "$1" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
except Exception:
    print("0 <unparsable get_status>")
    sys.exit(0)
m = [c for c in d.get("clients", []) if c.get("user") == sys.argv[2]]
print(len(m), m[0].get("vpn_ip", "") if m else "")
PY
}

# _phase_j_user_ip_is <user> <ip>  → 0 when exactly one entry of <user> has vpn_ip <ip>
_phase_j_user_ip_is() {
    [[ "$(_phase_j_status "$1")" == "1 $2" ]]
}

# _phase_j_expect_ip <user> <ip>: wait up to 10s, print the real value on failure
_phase_j_expect_ip() {
    if wait_for 10 _phase_j_user_ip_is "$1" "$2"; then
        echo "  get_status: $1 vpn_ip=$2 (one entry) OK"
        return 0
    fi
    echo "  get_status: $1 expected '1 $2'; got '$(_phase_j_status "$1")'; full: $(ctrl_local '{"cmd":"get_status"}')"
    return 1
}

# _phase_j_log_has <log> <ERE> <what>: assert match; print the log tail if absent
_phase_j_log_has() {
    if wait_for_log "$1" "$2" 10; then
        echo "  $3: OK"
        return 0
    fi
    echo "  $3: pattern '$2' not in $1; tail:"
    tail -15 "$1"
    return 1
}

# _phase_j_add_user <expected ok true|false> <json>: send add_user, check "ok"
_phase_j_add_user() {
    local want="$1" resp
    resp=$(ctrl_local "$2") || return 1
    if [[ "$(jget ok <<< "$resp")" != "$want" ]]; then
        echo "  add_user $2: expected ok=$want; got: $resp"
        return 1
    fi
    echo "  add_user $2 -> ok=$want OK"
    return 0
}

test_phase_j_fixed_ip() {
    local server_log="${LOG_DIR}/phase_j_server.log"
    local alice_log="${LOG_DIR}/phase_j_alice.log"
    local alice2_log="${LOG_DIR}/phase_j_alice2.log"
    local bob_log="${LOG_DIR}/phase_j_bob.log"
    local carol_log="${LOG_DIR}/phase_j_carol.log"
    local out got rc n

    # Step 1: fresh netns, alice reserved, bob dynamic.
    bench_cleanup
    bench_setup_netns
    start_server_with_flags "$server_log" \
        --auth-key "$_BENCH_PSK" --control-port "$CTRL_PORT" \
        --user alice:secret_a:10.0.0.50 --user bob:secret_b \
        || { echo "  server failed to start"; return 1; }
    # Mirrors the argument list in start_server_with_flags.
    local -a srv_base=(--mode server --listen "0.0.0.0:${VPN_LISTEN_PORT}"
        --subnet 10.0.0.0/24 --cert "$_BENCH_WORK_DIR/server.crt"
        --key "$_BENCH_WORK_DIR/server.key" --log-level "$BENCH_LOG_LEVEL"
        --auth-key "$_BENCH_PSK" --control-port "$CTRL_PORT"
        --user alice:secret_a:10.0.0.50 --user bob:secret_b)

    # Step 2: alice gets her address; the server reaches it.
    echo "  J.2 alice gets 10.0.0.50"
    _phase_i_client_up secret_a "$alice_log" "" || return 1
    _phase_j_log_has "$alice_log" 'ADDRESS_ASSIGN: IPv4 10\.0\.0\.50/' "J.2 client log" || return 1
    _phase_j_log_has "$server_log" 'assigned fixed IP 10\.0\.0\.50 to user alice' "J.2 server log" || return 1
    _phase_j_expect_ip alice 10.0.0.50 || return 1
    if ! out=$(ip netns exec "$NS_SERVER" ping -c 3 -W 2 10.0.0.50 2>&1); then
        echo "  J.2 server -> 10.0.0.50 ping failed: $out"
        return 1
    fi
    echo "  J.2 server pings 10.0.0.50: OK"

    # Step 3: takeover. kill -9 sends no close; the reconnect must evict the old session.
    echo "  J.3 takeover after kill -9"
    kill -9 "$_BENCH_CLIENT_PID" 2>/dev/null || true
    wait "$_BENCH_CLIENT_PID" 2>/dev/null || true
    _BENCH_CLIENT_PID=""
    _phase_i_client_up secret_a "$alice2_log" "" || return 1
    _phase_j_log_has "$alice2_log" 'ADDRESS_ASSIGN: IPv4 10\.0\.0\.50/' "J.3 client log" || return 1
    _phase_j_log_has "$server_log" 'user alice reconnected: closing the previous session holding 10\.0\.0\.50' "J.3 server log" || return 1
    _phase_j_expect_ip alice 10.0.0.50 || return 1
    if ! out=$(ip netns exec "$NS_SERVER" ping -c 3 -W 2 10.0.0.50 2>&1); then
        echo "  J.3 server -> 10.0.0.50 ping failed after takeover: $out"
        return 1
    fi
    echo "  J.3 server pings 10.0.0.50 after takeover: OK"

    # Step 4: bob (dynamic) never gets alice's address.
    echo "  J.4 bob is not 10.0.0.50"
    _phase_i_client_up secret_b "$bob_log" "" || return 1
    got=""
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        got=$(_phase_j_status bob)
        [[ "$got" == "1 "?* ]] && break
        sleep 1
    done
    if [[ "$got" != "1 "?* || "$got" == "1 10.0.0.50" ]]; then
        echo "  J.4 bob status '$got' (want one entry with a vpn_ip other than 10.0.0.50)"
        return 1
    fi
    echo "  J.4 bob: '$got' OK"
    _phase_i_stop_client

    # Step 5: control API reservations.
    echo "  J.5 control API add_user ip"
    _phase_j_add_user false '{"cmd":"add_user","name":"carol","key":"secret_c","ip":"10.0.1.5"}' || return 1
    _phase_j_add_user false '{"cmd":"add_user","name":"carol","key":"secret_c","ip":"10.0.0.50"}' || return 1
    _phase_j_add_user true '{"cmd":"add_user","name":"carol","key":"secret_c","ip":"10.0.0.60"}' || return 1
    _phase_i_client_up secret_c "$carol_log" "" || return 1
    _phase_j_log_has "$carol_log" 'ADDRESS_ASSIGN: IPv4 10\.0\.0\.60/' "J.5 carol client log" || return 1
    _phase_j_expect_ip carol 10.0.0.60 || return 1
    _phase_j_add_user true '{"cmd":"add_user","name":"carol","key":"secret_c"}' || return 1
    sleep 3
    # No waiting: the client auto-reconnects, so a polled check would hide a cut session.
    if ! _phase_j_user_ip_is carol 10.0.0.60; then
        echo "  J.5 carol after key-only add_user: got '$(_phase_j_status carol)', want '1 10.0.0.60'"
        return 1
    fi
    n=$(awk '/ADDRESS_ASSIGN: IPv4/{c++} END{print c+0}' "$carol_log")
    if [[ "$n" != "1" ]]; then
        echo "  J.5 carol saw $n ADDRESS_ASSIGN lines (session was cut?); tail:"
        tail -15 "$carol_log"
        return 1
    fi
    echo "  J.5 key-only add_user kept the session (1 ADDRESS_ASSIGN): OK"
    _phase_i_stop_client

    # Step 6: a reservation outside the pool refuses to start the server.
    echo "  J.6 startup refusal"
    rc=0
    if relaunch_server_in_ns "${LOG_DIR}/phase_j_server_6.log" "${srv_base[@]}" \
        --user dave:secret_d:10.0.1.5 2>/dev/null; then
        # Still alive after 1 s: give it the rest of the 5 s budget to exit.
        if ! wait_for 4 bash -c "! kill -0 $_BENCH_SERVER_PID"; then
            echo "  J.6 server still running 5 s after a bad fixed IP; log:"
            tail -15 "${LOG_DIR}/phase_j_server_6.log"
            return 1
        fi
    fi
    wait "$_BENCH_SERVER_PID" 2>/dev/null || rc=$?
    if (( rc == 0 || rc == 127 )); then
        echo "  J.6 server exit status $rc (0 = clean exit, 127 = not our child), want a real failure"
        return 1
    fi
    _phase_j_log_has "${LOG_DIR}/phase_j_server_6.log" 'fixed IP 10\.0\.1\.5 is not a free client address' "J.6 server log" || return 1
    echo "  J.6 server refused to start (exit $rc): OK"
    return 0
}

# --- Main runner ---

# (empty for this chunk; phases will be wired in their own chunks)

# --- Summary ---

echo ""
echo "================================================================"
echo " Server control API E2E"
echo " Binary: $MQVPN"
echo "================================================================"

# Skip a phase if its letter appears in MQVPN_E2E_SKIP_PHASES.
# phase_g_ini_config must run LAST (re-creates netns, tears down prior state).
# phase_h_new_commands must run BEFORE g (it reuses the running server that
# g would otherwise tear down).
maybe_run() {
    local label="$1" phase_id="$2"
    shift 2
    if [[ "$SKIP_PHASES" == *" $phase_id "* ]]; then
        echo "SKIP phase_${phase_id} ($label) — MQVPN_E2E_SKIP_PHASES"
        return 0
    fi
    run_test "$label" "$@"
}

maybe_run "phase_a basic command coverage"         A test_phase_a_basic
maybe_run "phase_b active session"                 B test_phase_b_active_session
maybe_run "phase_c user lifecycle (immediate-revoke)" C test_phase_c_lifecycle
maybe_run "phase_d security & robustness"          D test_phase_d_security
maybe_run "phase_e restart resilience"             E test_phase_e_restart
maybe_run "phase_f scheduler matrix smoke"         F test_phase_f_scheduler_smoke
maybe_run "phase_h new commands (build_info + extended get_stats + fec_stats + all_fec_stats)" H test_phase_h_new_commands
maybe_run "phase_i per-user scheduler"            I test_phase_i_client_scheduler
maybe_run "phase_j fixed user IP"                 J test_phase_j_fixed_ip
maybe_run "phase_g INI-driven control-API config"  G test_phase_g_ini_config   # must be LAST

echo ""
echo "================================================================"
echo " Results: PASS=$PASS  FAIL=$FAIL"
echo "================================================================"

if (( FAIL > 0 )); then
    exit 1
fi
exit 0
