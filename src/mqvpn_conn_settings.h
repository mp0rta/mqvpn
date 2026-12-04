// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_conn_settings.h — single source of truth for mqvpn's xquic
 * connection settings construction. To add a knob, extend the input
 * struct, the helper body, and tests/test_conn_settings.c in lock-step.
 */

#ifndef MQVPN_CONN_SETTINGS_H
#define MQVPN_CONN_SETTINGS_H

#include "mqvpn_internal.h"
#include <stdbool.h>
#include <stdint.h>
#include <xquic/xquic.h>

/* Packets a connection may hold framed but unsent before a stream write
 * gets -XQC_EAGAIN (xqc_conn_settings_t.max_stream_unsent_packets);
 * mqvpn_conn_settings.c explains the number. */
#define MQVPN_STREAM_UNSENT_PACKETS 1024

/* Per-request HTTP/3 receive buffer limit (max_body_buf_per_stream), both
 * sides. Well above one transport read (4 KiB) and one server relay chunk
 * (16 KiB); the stream window, not this value, absorbs bandwidth times
 * delay. */
#define MQVPN_STREAM_BODY_BUF_BYTES (64 * 1024)

/* Initial receive window of a rate-limited stream (client with a receive
 * rate only). At most a quarter of xquic's smallest connection window
 * (63000 bytes, an xquic-internal constant), so a stream's initial credit
 * never exceeds a quarter of the connection window. */
#define MQVPN_STREAM_INIT_RECV_WINDOW (15 * 1024)

/* DATAGRAM packets a connection may hold unsent before a datagram send
 * gets -XQC_EAGAIN (xqc_conn_settings_t.max_dgram_unsent_packets, xquic
 * #117). Under a 100 Mbit/s UDP flood over a 50+20 Mbit/s pair, 256 kept
 * the tunnel ping at 42-47 ms median (p95 under 160 ms, from ~2.5 s) at
 * full goodput; a fast pair lost ~8% of its throughput against 512 (#447). */
#ifndef MQVPN_DGRAM_UNSENT_PACKETS
#  define MQVPN_DGRAM_UNSENT_PACKETS 256
#endif

/* Caller-driven inputs. The bools are parameterised (not a single
 * `is_server` flag) so each call site documents its intent. */
typedef struct {
    bool is_server;
    bool enable_multipath; /* server callers pass true */
    mqvpn_scheduler_t scheduler;
    mqvpn_cc_t cc;             /* congestion control algorithm */
    uint64_t init_max_path_id; /* 0 = leave xquic default */
    int path_mtu;              /* 0 = MQVPN_MAX_PKT_OUT_SIZE, see mqvpn_pkt_out_size() */
    bool pmtud;                /* discover the path MTU, path_mtu sizes the cap */
    /* local reorder on: the PMTUD start size leaves room for its header
     * (MQVPN_REORDER_HDR_LEN), so IPv6 still gets 1280 */
    bool reorder;
    /* local dedup on (client: redundant copies carry a sequence number): the
     * PMTUD start size leaves room for its header (MQVPN_DEDUP_HDR_LEN) */
    bool dedup;
    uint64_t recv_rate_bytes_per_sec; /* 0 = no cap. Client-only: the
        builder hard-zeroes it for servers (a server-side conn-level cap
        would throttle client uplink). */
    mqvpn_reinjection_t reinjection;  /* MQVPN_REINJ_OFF = feature disabled */
    /* reinj_srtt_factor_pct / reinj_hard_deadline_ms /
     * reinj_deadline_lower_bound_ms: deadline mode only; 0 = engine default
     * (110 / 500 / 20 respectively). The config layer validates these to
     * [100,1000] / [1,60000] / [1,60000] and never passes 0 through, so 0
     * can only arrive via a direct API caller bypassing config parsing —
     * and any other out-of-range NONZERO value is likewise that caller's
     * responsibility to have validated; the builder only handles the
     * 0-means-default fallback and clamps reinj_deadline_lower_bound_ms
     * down to reinj_hard_deadline_ms when it would otherwise exceed it. */
    int reinj_srtt_factor_pct;
    int reinj_hard_deadline_ms;
    int reinj_deadline_lower_bound_ms;
    /* defer_send_flush: hold the engine flush until the caller drives the
     * engine, so a run of sends forms one sendmmsg/GSO batch instead of one
     * syscall per packet. Covers both lanes — the DATAGRAM lane (raw IP) and
     * the hybrid TCP lane's QUIC STREAM writes, which measured a 1.00 batching
     * factor before this, i.e. UdpGso bought hybrid mode nothing at all.
     *
     * MUST track the batched-send (write_mmsg_ex) registration exactly: with
     * no batch callback registered xquic sends one packet per syscall
     * regardless, so deferring would move the flush for no benefit at all.
     * Every call site therefore passes the SAME stored flag it gated that
     * registration on — never a re-derived condition, which is what would let
     * them drift apart. */
    bool defer_send_flush;

    /* disable_bbr2_fast_convergence / disable_bbr2_rttvar_compensation:
     * clear the corresponding xquic BBRv2 optimisation flag, which is
     * otherwise set whenever the congestion controller is BBR2. Phrased as
     * opt-outs so that a zeroed input keeps the flags mqvpn has always set.
     * No effect on any other congestion controller. */
    bool disable_bbr2_fast_convergence;
    bool disable_bbr2_rttvar_compensation;
} mqvpn_conn_settings_input_t;

/* Populates *out with mqvpn-canonical xquic conn settings. Always begins
 * with memset(0), so the caller is not required to zero `out` first. */
MQVPN_INTERNAL void mqvpn_build_conn_settings(const mqvpn_conn_settings_input_t *in,
                                              xqc_conn_settings_t *out);

/* Receive rate for one connect-tcp stream: a quarter of the connection rate,
 * so one stalled flow holds at most a quarter of the connection window
 * (three stalled flows are tolerated; memory is preferred over per-flow speed
 * on such clients). 0 for 0: a rate of 0 means "no rate". */
MQVPN_INTERNAL uint64_t mqvpn_tcp_stream_recv_rate(uint64_t conn_recv_rate);

/* xquic engine log level for an mqvpn level, for client and server. */
MQVPN_INTERNAL xqc_log_level_t mqvpn_xqc_log_level(mqvpn_log_level_t level);

#if defined(__linux__)
/* One definition of the batched-send registration for both endpoints (it is
 * the engine-create half of the decision defer_send_flush mirrors above, so
 * it lives in this header with it). When mqvpn_tx_batch_enabled(udp_gso)
 * holds, registers `cb` as tcbs->write_mmsg_ex, sets xconfig->sendmmsg_on
 * and returns 1; otherwise touches nothing and returns 0. The callback stays
 * a caller parameter because each TU registers its own static
 * cb_write_mmsg_ex. Callers record the result (tx_batch) and feed that same
 * stored flag to conn_settings.defer_send_flush. The kernel probe and the
 * `udp-gso: ` marker are the POSIX bind's job. */
MQVPN_INTERNAL int mqvpn_tx_batch_register(int udp_gso, xqc_send_mmsg_ex_pt cb,
                                           xqc_transport_callbacks_t *tcbs,
                                           xqc_config_t *xconfig);
#endif

#endif /* MQVPN_CONN_SETTINGS_H */
