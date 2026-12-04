#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# test_e2e_reorder.sh — Netns end-to-end test for the reorder-buffer feature
# (Phase 1/2) against the real xquic engine.
#
# What this verifies:
#   Phase A (negotiation): with [Reorder] Enabled=true on BOTH ends, the tunnel
#     establishes and the mqvpn-reorder capability is negotiated. We key on the
#     real INFO log markers emitted by the implementation:
#       - server: "client advertised mqvpn-reorder"
#               (svr_parse_request_headers() in src/mqvpn_server.c, LOG_I, §19.3)
#       - client: "peer advertised mqvpn-reorder; TX stamping enabled"
#               (cli_connect_ip_scan_headers() in src/mqvpn_client.c, LOG_I, §19.3)
#     The reorder shim wire header is 7 bytes (MQVPN_REORDER_HDR_LEN,
#     src/reorder.h) and the client subtracts it ONCE from the inner TUN MTU
#     (cli_tun_mtu() in src/mqvpn_client.c, §9). There is NO dedicated "MTU -7" log
#     marker — the subtraction is silent. We instead verify it behaviorally:
#     the platform layer logs the final TUN MTU at
#       "TUN <dev> configured: ... (mtu=<N>)"
#       (cb_tunnel_config_ready() in src/platform/linux/platform_linux.c, LOG_INF)
#     so we parse that mtu= from the reorder-ON run and the reorder-OFF run and
#     assert ON == OFF - 7.
#
#   Phase B (data path): an inner UDP workload (iperf3 -u) runs across the
#     tunnel on the ReorderRule Port, over two paths with an RTT spread applied
#     by netem so striping produces reordering. We assert the transfer completes
#     and data is delivered. (If iperf3 is unavailable the data check degrades
#     to a tunnel ping, like tests/test_e2e_backup_fec.sh.)
#
#   Phase C (regression / wire-compat): a second full run with
#     [Reorder] Enabled=false confirms the tunnel still works unchanged and that
#     NO reorder negotiation occurs (markers absent), proving the feature is a
#     no-op when disabled.
#
#   Phase D (mixed): client Enabled=true, server Enabled=false. The server does not
#     echo mqvpn-reorder, so the client never stamps; its TUN MTU must then be
#     the reorder-OFF MTU, not 7 bytes less.
#
# How reorder is enabled: the harness (bench_start_vpn_*) only takes CLI flags,
# and there is no CLI flag for the [Reorder] section — it is INI/JSON only
# (src/config.c SEC_REORDER). mqvpn's --config loads the file as a base and CLI
# flags override per-field (merge_settings() in src/main.c), so we generate a tiny
# INI containing ONLY [Reorder]/[ReorderRule] and pass it via --config alongside
# the harness's existing --listen/--server/--path/--auth-key flags.
#
# Requires: root, netns support, netcat-openbsd, jq, iperf3 (iperf3 optional).
# Usage:    sudo ./test_e2e_reorder.sh [mqvpn-binary]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../benchmarks/bench_env_setup.sh
source "${SCRIPT_DIR}/../benchmarks/bench_env_setup.sh"

MQVPN="${1:-${MQVPN}}"
N_PATHS=2
CTRL_PORT=9094
INNER_UDP_PORT=5301   # ReorderRule Port + iperf3 -u server port (inner workload)

CLIENT_LOG="$(mktemp)"
SERVER_LOG="$(mktemp)"
CLIENT_LOG_OFF="$(mktemp)"
SERVER_LOG_OFF="$(mktemp)"
CLIENT_LOG_MIX="$(mktemp)"
SERVER_LOG_MIX="$(mktemp)"
INI_ON="$(mktemp --suffix=.ini)"
INI_OFF="$(mktemp --suffix=.ini)"
IPERF_SRV_JSON="$(mktemp --suffix=.json)"

trap 'bench_cleanup; rm -f "$CLIENT_LOG" "$SERVER_LOG" "$CLIENT_LOG_OFF" \
    "$SERVER_LOG_OFF" "$CLIENT_LOG_MIX" "$SERVER_LOG_MIX" "$INI_ON" "$INI_OFF" \
    "$IPERF_SRV_JSON"' EXIT

fail=0

echo "[reorder] N=$N_PATHS binary=$MQVPN inner-udp-port=$INNER_UDP_PORT"
bench_check_test_deps nc jq

# ── Generate the reorder INI (config mechanism: --config base + CLI override) ──
# Keys/values cross-checked against src/config.c:
#   [Reorder] Enabled  true/false -> cfg_keys[] (CFG_BOOL)
#   [Reorder] MaxWaitMs <ms>     -> cfg_keys[] (SEC_REORDER row)
#   [ReorderRule] Proto udp      -> parse_reorder_proto
#   [ReorderRule] Port  <P>      -> handle_kv SEC_REORDER_RULE arm
#   [ReorderRule] Profile quic_bulk -> parse_reorder_profile
#
# MaxWaitMs = 60 is chosen ABOVE the 40ms path-B spread (netem below) on purpose:
# the late packet from the slow path then arrives WITHIN the reorder wait window,
# so packets buffered behind it are released by its arrival (~40ms), inside the
# configured wait. This lets Phase B prove the engine genuinely re-orders
# packets, not merely that it activates. (The default 30ms wait < 40ms spread is
# the §24 H5 "wait < RTT spread" regime; Phase B's too-late check rejects it.)
MAX_WAIT_MS=60
PATH_B_DELAY_MS=40
cat >"$INI_ON" <<EOF
[Reorder]
Enabled = true
MaxWaitMs = ${MAX_WAIT_MS}

[ReorderRule]
Proto = udp
Port = ${INNER_UDP_PORT}
Profile = quic_bulk
EOF

cat >"$INI_OFF" <<EOF
[Reorder]
Enabled = false
EOF

# ── Topology: 2 paths, RTT spread on path 1 so striping reorders inner pkts ──
bench_setup_netns_n "$N_PATHS"
bench_add_server_host_routes "$N_PATHS"
# Path A (slot 0): low latency. Path B (slot 1): +40ms one-way delay. The RTT
# asymmetry across the two striped paths is what produces out-of-order arrival
# at the receiver, which is exactly what the reorder buffer must absorb.
bench_apply_netem "delay 1ms" "delay ${PATH_B_DELAY_MS}ms"

# Helper: run one full server+client lifecycle with a given INI + log files.
# $1 = INI path, $2 = server log, $3 = client log, $4 = server INI (default $1)
reorder_run() {
    local ini="$1" slog="$2" clog="$3" sini="${4:-$1}"
    bench_start_vpn_server "--control-port ${CTRL_PORT} --config ${sini}" "$slog"

    local paths_arg=""
    local i
    for (( i=0; i<N_PATHS; i++ )); do
        paths_arg="${paths_arg} --path $(bench_path_veth_client "$i")"
    done
    bench_start_vpn_client "${paths_arg} --config ${ini}" "$clog"

    bench_wait_tunnel 25
}

# Extract the negotiated TUN MTU the client applied, from the platform marker
# "TUN <dev> configured: ... (mtu=<N>)" (cb_tunnel_config_ready() in platform_linux.c). Echoes the int
# or empty string if not found.
extract_client_mtu() {
    local clog="$1"
    grep -oE 'TUN .* configured:.*\(mtu=[0-9]+\)' "$clog" 2>/dev/null \
        | grep -oE 'mtu=[0-9]+' | tail -1 | cut -d= -f2
}

# Run an inner UDP workload on the ReorderRule port across the tunnel. iperf3
# server binds inside NS_SERVER on the tunnel IP; client drives it from
# NS_CLIENT. Returns 0 if the transfer completed (or fell back to ping OK).
# Sets WORKLOAD_KIND to "iperf3" (high-rate UDP, reliably exercises the reorder
# engine) or "ping" (low-rate fallback that may NOT generate enough in-flight
# packets to arm a reorder period) so the caller can decide whether the
# "engine fired" (gap_count>0) check is a hard assertion or informational.
# Under iperf3 it also sets WORKLOAD_OOO / WORKLOAD_PKTS from the iperf3 SERVER's
# report — what the inner receiver saw, i.e. the ordering the shim exists to fix.
# (The client's copy of out_of_order is the sender side and always 0.)
WORKLOAD_KIND=""
WORKLOAD_OOO=""
WORKLOAD_PKTS=""
run_inner_udp_workload() {
    WORKLOAD_OOO=""
    WORKLOAD_PKTS=""
    if command -v iperf3 >/dev/null 2>&1; then
        : >"$IPERF_SRV_JSON"
        ip netns exec "$NS_SERVER" iperf3 -s -p "$INNER_UDP_PORT" -1 -D -J \
            --logfile "$IPERF_SRV_JSON" \
            --pidfile /tmp/iperf3-reorder.pid >/dev/null 2>&1 || true
        sleep 1
        # -u UDP, modest rate, short run; --cport pins client src port too so the
        # 4-tuple's dst port matches the ReorderRule. dst port = INNER_UDP_PORT.
        if ip netns exec "$NS_CLIENT" iperf3 -c "$TUNNEL_SERVER_IP" \
                -p "$INNER_UDP_PORT" -u -b 20M -l 1200 -t 6 >/dev/null 2>&1; then
            # -1 makes the server exit on its own once it has written the report;
            # give it a moment before the kill below, or the JSON is truncated.
            srv_pid="$(cat /tmp/iperf3-reorder.pid 2>/dev/null || true)"
            for _ in 1 2 3 4 5 6 7 8 9 10; do
                if [ -z "$srv_pid" ] || ! kill -0 "$srv_pid" 2>/dev/null; then
                    break
                fi
                sleep 0.3
            done
            kill "$srv_pid" 2>/dev/null || true
            rm -f /tmp/iperf3-reorder.pid
            WORKLOAD_OOO=$(jq '.end.streams[0].udp.out_of_order // empty' \
                "$IPERF_SRV_JSON" 2>/dev/null || true)
            WORKLOAD_PKTS=$(jq '.end.streams[0].udp.packets // empty' \
                "$IPERF_SRV_JSON" 2>/dev/null || true)
            WORKLOAD_KIND="iperf3"
            return 0
        fi
        kill "$(cat /tmp/iperf3-reorder.pid 2>/dev/null)" 2>/dev/null || true
        rm -f /tmp/iperf3-reorder.pid
        echo "  (iperf3 transfer failed; falling back to tunnel ping)" >&2
    else
        echo "  (iperf3 not installed; falling back to tunnel ping)" >&2
    fi
    # Fallback: prove inner data still flows across the RTT-spread paths.
    WORKLOAD_KIND="ping"
    ip netns exec "$NS_CLIENT" ping -c 10 -i 0.2 -W 2 "$TUNNEL_SERVER_IP" \
        >/dev/null 2>&1
}

# ─── Phase A + B: reorder ENABLED ──────────────────────────────────────────
echo ""
echo "=== Phase A: negotiation (reorder ON) ==="
reorder_run "$INI_ON" "$SERVER_LOG" "$CLIENT_LOG"

if ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUNNEL_SERVER_IP" >/dev/null 2>&1; then
    echo "PASS: tunnel established (reorder ON)"
else
    echo "FAIL: tunnel did not establish with reorder ON"
    fail=1
fi

# Negotiation markers (both ends must log them). EXACT source strings:
#   svr_parse_request_headers() in src/mqvpn_server.c   -> "client advertised mqvpn-reorder"
#   cli_connect_ip_scan_headers() in src/mqvpn_client.c -> "peer advertised mqvpn-reorder; TX stamping enabled"
if grep -q "client advertised mqvpn-reorder" "$SERVER_LOG"; then
    echo "PASS: server logged reorder advertisement from client"
else
    echo "FAIL: server did NOT log 'client advertised mqvpn-reorder'"
    fail=1
fi

if grep -q "peer advertised mqvpn-reorder; TX stamping enabled" "$CLIENT_LOG"; then
    echo "PASS: client logged reorder echo from server (TX stamping enabled)"
else
    echo "FAIL: client did NOT log 'peer advertised mqvpn-reorder; TX stamping enabled'"
    fail=1
fi

if grep -q "server did not accept mqvpn-reorder" "$CLIENT_LOG"; then
    echo "FAIL: client logged 'server did not accept mqvpn-reorder' although it was negotiated"
    fail=1
else
    echo "PASS: no 'not accepted' line when reorder is negotiated"
fi

mtu_on="$(extract_client_mtu "$CLIENT_LOG")"
if [ -n "$mtu_on" ]; then
    echo "INFO: client TUN MTU with reorder ON = $mtu_on"
else
    echo "WARN: could not parse client TUN MTU from log (marker drift?)"
fi

echo ""
echo "=== Phase B: inner UDP data path (reorder ON, RTT-spread paths) ==="
if run_inner_udp_workload; then
    echo "PASS: inner UDP workload completed across reordering paths"
else
    echo "FAIL: inner UDP workload did not complete"
    fail=1
fi
ooo_on="$WORKLOAD_OOO"
pkts_on="$WORKLOAD_PKTS"

# Confirm traffic actually traversed the tunnel via the control API.
status_on="$(bench_query_control "$CTRL_PORT" get_status)"
tx_on=$(echo "$status_on" | jq '.clients[0].bytes_tx // 0' 2>/dev/null || echo 0)
if [ "${tx_on:-0}" -gt 0 ]; then
    echo "PASS: server observed client bytes_tx=$tx_on (data flowed through tunnel)"
else
    echo "FAIL: control API shows no client tx bytes (bytes_tx=$tx_on)"
    fail=1
fi

# ── Prove the reorder ENGINE actually fired in-tunnel (not just that the
#    capability was negotiated). The inner UDP flow is striped across the
#    1ms vs 40ms paths, so packets MUST arrive out of order at the server's
#    RX engine; every reorder period it arms increments gap_count. A non-zero
#    gap_count is therefore the load-bearing evidence that the engine observed
#    and acted on real in-tunnel reordering.
#
#    JSON shape (control_socket.c get_reorder_stats):
#      {"ok":true,"reorder":{"gap_count":N,"gap_filled_count":N,
#       "gap_timeout_count":N,...,"ack_demote_count":N,"delivered_count":N}}
#    The server aggregates RX stats across all live conns (mqvpn_server.c
#    mqvpn_server_get_reorder_stats), so .reorder.* is the whole-server sum.
reorder_stats="$(bench_query_control "$CTRL_PORT" get_reorder_stats)"
gap_count=$(echo "$reorder_stats"      | jq '.reorder.gap_count // 0'        2>/dev/null || echo 0)
gap_filled=$(echo "$reorder_stats"     | jq '.reorder.gap_filled_count // 0'  2>/dev/null || echo 0)
gap_timeout=$(echo "$reorder_stats"    | jq '.reorder.gap_timeout_count // 0' 2>/dev/null || echo 0)
delivered=$(echo "$reorder_stats"      | jq '.reorder.delivered_count // 0'   2>/dev/null || echo 0)
ack_demote=$(echo "$reorder_stats"     | jq '.reorder.ack_demote_count // 0'  2>/dev/null || echo 0)
too_late=$(echo "$reorder_stats"       | jq '.reorder.too_late_drop_count // 0' 2>/dev/null || echo 0)
lat_max_ms=$(echo "$reorder_stats"     | jq '.reorder.added_latency_max_ms // 0' 2>/dev/null || echo 0)
gap_overflow=$(echo "$reorder_stats"  | jq '.reorder.gap_overflow_count // 0'      2>/dev/null || echo 0)
window_slide=$(echo "$reorder_stats"  | jq '.reorder.window_slide_count // -1'     2>/dev/null || echo -1)

echo "INFO: reorder stats — gap_filled=$gap_filled gap_timeout=$gap_timeout delivered=$delivered ack_demote=$ack_demote too_late=$too_late gap_overflow=$gap_overflow window_slide=$window_slide added_latency_max_ms=$lat_max_ms"
# ack_demote not asserted: the iperf3 -u workload is one-directional (client->
# server data, all large packets), so there is no small-packet ACK/return
# direction for the classifier to demote. ACK-direction demotion needs a
# bidirectional asymmetric inner flow (real inner QUIC = §24 eval-harness
# scope); its correctness is covered by the unit test test_rx_ack_demote_small_flow.

# The "engine fired" (gap_count>0) check is a HARD assertion only under the
# high-rate iperf3 workload, which reliably produces concurrent in-flight
# packets across the 1ms vs 40ms paths. The ping fallback (-c 10 -i 0.2) is
# too low-rate/serialized to guarantee a reorder period, so there it is
# informational only (don't fail a host that merely lacks iperf3).
if [ "$WORKLOAD_KIND" = "iperf3" ]; then
    if [ "${gap_count:-0}" -gt 0 ]; then
        echo "PASS: reorder engine fired in-tunnel (gap_count=$gap_count)"
    else
        echo "FAIL: reorder engine never armed (gap_count=$gap_count) — was the inner"
        echo "      flow actually striped across the RTT-spread paths? raw=$reorder_stats"
        fail=1
    fi
    # Stronger evidence: the engine did not just activate, it actually RE-ORDERED.
    # added_latency_max_ms is the longest any delivered packet sat in the buffer.
    # Held for path B and released by its arrival, a packet sits about the path
    # spread (~39ms measured), so "spread/2 <= max" says packets really were
    # held for the slow path. The upper bound is the algorithm's: the gap timer
    # follows PDCP t-Reordering (a reordering mark is taken when the timer
    # starts; a gap that opens during a wait is deferred to the next one), so a
    # datagram is held nominally at most 2 x MaxWaitMs, plus a few ms of tick
    # slack. That bound holds whether or not a timeout fired — a packet can be
    # deferred once by a cohort that then FILLS just before its deadline, so
    # gap_timeout == 0 does not imply max < MaxWaitMs. "wait < spread" is NOT
    # caught here (MaxWaitMs=30 measures ~40ms and passes); the too_late check
    # below is that detector now.
    #
    # gap_filled_count is deliberately NOT asserted: a period ends as "filled"
    # when its cohort (the gaps present when the timer started) is complete, so
    # under continuous striping gap_count tracks run-time / spread and the
    # filled/timeout split measures the scheduler's burstiness, not correctness.
    lat_lo_ms=$((PATH_B_DELAY_MS / 2))
    lat_hi_ms=$((MAX_WAIT_MS * 2 + 5))
    if awk -v v="$lat_max_ms" -v lo="$lat_lo_ms" -v hi="$lat_hi_ms" \
            'BEGIN { exit !(v >= lo && v <= hi) }'; then
        echo "PASS: buffered packets were held for the slow path" \
             "(added_latency_max_ms=$lat_max_ms in [$lat_lo_ms, $lat_hi_ms]; 2xMaxWaitMs + 5ms slack, gap_timeout=$gap_timeout)"
    else
        echo "FAIL: added_latency_max_ms=$lat_max_ms not in [$lat_lo_ms, $lat_hi_ms] (gap_timeout=$gap_timeout) —" \
             "below: nothing waited for path B; above: a hold exceeded 2xMaxWaitMs."
        echo "      raw=$reorder_stats"
        fail=1
    fi
    # Holding packets must not turn arrivals into loss. A gap present when the
    # timer starts is never skipped before MaxWaitMs, so on this topology
    # (spread ~39ms < MaxWaitMs=60) too_late is expected to be ~0 — the old
    # anchored timer measured ~0.8% here. 0.1% covers start/stop transients.
    # This is also the "wait < spread" detector: with MaxWaitMs=30 a large share
    # of path-B packets arrive after their wait expired and fail here.
    if [ "$((too_late * 1000))" -le "$delivered" ]; then
        echo "PASS: too-late drops within 0.1% of delivered (too_late=$too_late delivered=$delivered)"
    else
        echo "FAIL: too-late drops exceed 0.1% of delivered (too_late=$too_late delivered=$delivered)"
        echo "      raw=$reorder_stats"
        fail=1
    fi
    # A held gap pins `expected`: an arrival beyond the cap window slides the
    # window past the gap (window_slide_count), and an arrival beyond the
    # per-flow byte limit forces an overflow flush (gap_overflow_count). At
    # 20M (~1.7k pps) neither bound is reachable.
    if [ "${window_slide:--1}" -eq 0 ] && [ "${gap_overflow:--1}" -eq 0 ]; then
        echo "PASS: no wait ended early by a buffer bound (window_slide=0 gap_overflow=0)"
    else
        echo "FAIL: window_slide=$window_slide gap_overflow=$gap_overflow at 20M —" \
             "a hold exceeded the cap window or the byte limit"
        echo "      raw=$reorder_stats"
        fail=1
    fi
else
    echo "SKIP: engine-fired/re-ordered checks need iperf3; ping fallback is too low-rate"
    echo "      to guarantee reordering. gap_count=$gap_count added_latency_max_ms=$lat_max_ms (info)."
fi

# Non-fatal breakdown for the human reading the run. How periods split between
# gap_filled and gap_timeout depends on how continuously the scheduler uses
# path B (see the note above), so neither is asserted.
echo "INFO: reorder breakdown — gap_filled=$gap_filled gap_timeout=$gap_timeout delivered=$delivered"

# ACK demotion is intentionally NOT asserted here. iperf3 -u is a one-directional
# client→server data flow: there is no small-packet ACK/return direction for the
# ACK-direction classifier to observe, so ack_demote_count is expected to stay 0
# in this harness. Demotion requires a bidirectional asymmetric inner flow (a
# real inner QUIC/TCP session), which is the §24 eval-harness scope; its
# correctness is covered by the unit test test_rx_ack_demote_small_flow
# (tests/test_reorder_rx.c). Surface it as INFO only.
echo "INFO: ack_demote_count=$ack_demote (expected 0 under one-directional iperf3 -u; see comment)"

# ─── Phase B2: a loss burst longer than the window must not stall the flow ──
# Both paths go dark for 1.5 s under a 6250 pps flow (10M of 200-byte packets:
# 9000+ sequence numbers lost in a row, cap 1024). The receiver must take the
# first arrival after the outage; before the window slide it dropped every
# arrival until idle eviction (IngressIdleSec, 30 s).
if [ "$WORKLOAD_KIND" = "iperf3" ]; then
    echo ""
    echo "=== Phase B2: both paths dark for 1.5 s (reorder ON) ==="
    b2_dark() { # $1 = extra netem args ("loss 100%" or "")
        ip netns exec "$NS_CLIENT" tc qdisc change dev "$VETH_A0" root netem delay 1ms $1
        ip netns exec "$NS_SERVER" tc qdisc change dev "$VETH_A1" root netem delay 1ms $1
        ip netns exec "$NS_CLIENT" tc qdisc change dev "$VETH_B0" root netem delay "${PATH_B_DELAY_MS}ms" $1
        ip netns exec "$NS_SERVER" tc qdisc change dev "$VETH_B1" root netem delay "${PATH_B_DELAY_MS}ms" $1
    }
    slide_before=$(bench_query_control "$CTRL_PORT" get_reorder_stats | jq '.reorder.window_slide_count // -1')
    : >"$IPERF_SRV_JSON"
    ip netns exec "$NS_SERVER" iperf3 -s -p "$INNER_UDP_PORT" -1 -D -J -i 1 \
        --logfile "$IPERF_SRV_JSON" --pidfile /tmp/iperf3-reorder.pid >/dev/null 2>&1 || true
    sleep 1
    ( sleep 3; b2_dark "loss 100%"; sleep 1.5; b2_dark "" ) &
    b2_ev=$!
    ip netns exec "$NS_CLIENT" iperf3 -c "$TUNNEL_SERVER_IP" -p "$INNER_UDP_PORT" \
        -u -b 10M -l 200 -t 12 >/dev/null 2>&1 || true
    wait "$b2_ev" 2>/dev/null || true
    srv_pid="$(cat /tmp/iperf3-reorder.pid 2>/dev/null || true)"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if [ -z "$srv_pid" ] || ! kill -0 "$srv_pid" 2>/dev/null; then break; fi
        sleep 0.3
    done
    kill "$srv_pid" 2>/dev/null || true
    rm -f /tmp/iperf3-reorder.pid
    # Bytes the inner receiver got in seconds 7..11 (the outage ends at ~4.5 s).
    b2_tail=$(jq '[.intervals[] | select(.sum.start >= 7 and .sum.start < 11) | .sum.bytes] | add // 0' \
        "$IPERF_SRV_JSON" 2>/dev/null || echo 0)
    slide_after=$(bench_query_control "$CTRL_PORT" get_reorder_stats | jq '.reorder.window_slide_count // -1')
    # 10M for 4 s is 5,000,000 bytes; half of it leaves room for a slow host.
    # The slides must also show in the stats the control API returns.
    if [ "${b2_tail:-0}" -ge 2500000 ] && [ "${slide_after:--1}" -gt "${slide_before:--1}" ]; then
        echo "PASS: flow resumed after the outage (bytes in s7..11 = $b2_tail, window_slide $slide_before -> $slide_after)"
    else
        echo "FAIL: flow did not resume after the outage (bytes in s7..11 = $b2_tail, window_slide $slide_before -> $slide_after)"
        fail=1
    fi
fi


# Tear down the ON run before the OFF regression run (fresh server+client).
bench_stop_vpn

# ─── Phase C: regression — reorder DISABLED (wire-compat) ──────────────────
echo ""
echo "=== Phase C: regression (reorder OFF) ==="
reorder_run "$INI_OFF" "$SERVER_LOG_OFF" "$CLIENT_LOG_OFF"

if ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUNNEL_SERVER_IP" >/dev/null 2>&1; then
    echo "PASS: tunnel established unchanged with reorder OFF"
else
    echo "FAIL: tunnel did not establish with reorder OFF"
    fail=1
fi

# With reorder OFF, the capability must NOT be negotiated (no header advertised).
if grep -q "mqvpn-reorder" "$SERVER_LOG_OFF" "$CLIENT_LOG_OFF"; then
    echo "FAIL: reorder negotiation occurred despite Enabled=false"
    fail=1
else
    echo "PASS: no reorder negotiation with Enabled=false (no-op confirmed)"
fi

# Inner data still flows with reorder OFF.
if run_inner_udp_workload; then
    echo "PASS: inner UDP workload completed with reorder OFF"
else
    echo "FAIL: inner UDP workload failed with reorder OFF"
    fail=1
fi
ooo_off="$WORKLOAD_OOO"
pkts_off="$WORKLOAD_PKTS"

# The end-to-end point of the feature: what ordering does the INNER receiver
# see? Same topology and workload in both runs, so the OFF run is the control —
# it must show reordering (otherwise the paths did not reorder and the ON
# result proves nothing), and the ON run must have removed it.
echo "INFO: inner receiver out-of-order — ON=${ooo_on:-?}/${pkts_on:-?} OFF=${ooo_off:-?}/${pkts_off:-?}"
if [ -n "$ooo_on" ] && [ -n "$ooo_off" ]; then
    if [ "$ooo_off" -gt 0 ]; then
        echo "PASS: paths reorder the inner flow without the shim (OFF out_of_order=$ooo_off)"
    else
        echo "FAIL: no reordering with reorder OFF (out_of_order=$ooo_off) — the control"
        echo "      run shows nothing for the shim to fix; was the flow striped?"
        fail=1
    fi
    if [ "$ooo_on" -eq 0 ]; then
        echo "PASS: inner receiver saw an in-order stream with reorder ON (out_of_order=0)"
    else
        echo "FAIL: inner receiver saw out_of_order=$ooo_on with reorder ON (OFF=$ooo_off)"
        fail=1
    fi
elif [ "$WORKLOAD_KIND" = "iperf3" ]; then
    echo "FAIL: iperf3 ran but its server report was unreadable (ON='$ooo_on' OFF='$ooo_off')"
    fail=1
else
    echo "SKIP: in-order check needs iperf3; ping fallback reports no ordering."
fi

# Behavioral MTU check: reorder ON inner MTU should be exactly 7 (the wire
# header, MQVPN_REORDER_HDR_LEN) less than the reorder-OFF inner MTU. Only
# checked when both values parsed and the OFF MTU stayed above the IPv6 floor
# (the -7 is clamped to IPV6_MIN_MTU=1280 for v6, cli_tun_mtu() in mqvpn_client.c; this
# topology is v4-only so no clamp is expected).
mtu_off="$(extract_client_mtu "$CLIENT_LOG_OFF")"
if [ -n "$mtu_on" ] && [ -n "$mtu_off" ]; then
    if [ "$mtu_on" -eq "$((mtu_off - 7))" ]; then
        echo "PASS: reorder MTU overhead applied (ON=$mtu_on == OFF=$mtu_off - 7)"
    else
        echo "FAIL: reorder MTU overhead wrong (ON=$mtu_on, OFF=$mtu_off, expected ON=OFF-7)"
        fail=1
    fi
else
    echo "WARN: skipping MTU -7 check (ON='$mtu_on' OFF='$mtu_off' — one not parsed)"
fi

# ─── Phase D: client reorder ON, server OFF (not negotiated) ──────────────
bench_stop_vpn
echo ""
echo "=== Phase D: client reorder ON, server reorder OFF ==="
reorder_run "$INI_ON" "$SERVER_LOG_MIX" "$CLIENT_LOG_MIX" "$INI_OFF"

if ip netns exec "$NS_CLIENT" ping -c 3 -W 2 "$TUNNEL_SERVER_IP" >/dev/null 2>&1; then
    echo "PASS: tunnel established (client ON, server OFF)"
else
    echo "FAIL: tunnel did not establish with client ON, server OFF"
    fail=1
fi

if grep -q "peer advertised mqvpn-reorder" "$CLIENT_LOG_MIX"; then
    echo "FAIL: client saw a reorder echo from a server with reorder OFF"
    fail=1
else
    echo "PASS: not negotiated (server has reorder OFF)"
fi

if grep -q "server did not accept mqvpn-reorder" "$CLIENT_LOG_MIX"; then
    echo "PASS: client logged that reorder is off for this connection"
else
    echo "FAIL: client did NOT log 'server did not accept mqvpn-reorder'"
    fail=1
fi

# Nothing is stamped without the server's echo, so no header to make room for.
mtu_mix="$(extract_client_mtu "$CLIENT_LOG_MIX")"
if [ -n "$mtu_mix" ] && [ -n "$mtu_off" ]; then
    if [ "$mtu_mix" -eq "$mtu_off" ]; then
        echo "PASS: no reorder MTU overhead without negotiation (MIX=$mtu_mix == OFF=$mtu_off)"
    else
        echo "FAIL: client lost $((mtu_off - mtu_mix)) bytes of MTU without negotiating reorder" \
             "(MIX=$mtu_mix, OFF=$mtu_off)"
        fail=1
    fi
else
    echo "WARN: skipping the Phase D MTU check (MIX='$mtu_mix' OFF='$mtu_off' — one not parsed)"
fi

# ─── Verdict ───────────────────────────────────────────────────────────────
echo ""
if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    echo "--- Server log ON (last 25) ---";  tail -25 "$SERVER_LOG"
    echo "--- Client log ON (last 25) ---";  tail -25 "$CLIENT_LOG"
    echo "--- Server log OFF (last 15) ---"; tail -15 "$SERVER_LOG_OFF"
    echo "--- Client log OFF (last 15) ---"; tail -15 "$CLIENT_LOG_OFF"
    echo "--- Client log MIX (last 15) ---"; tail -15 "$CLIENT_LOG_MIX"
    exit 1
fi
echo "RESULT: PASS"
exit 0
