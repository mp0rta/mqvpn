// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_server.c — Server lifecycle, xquic engine, MASQUE CONNECT-IP (server)
 *
 * Part of libmqvpn. No platform I/O — all I/O via callbacks.
 */

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h"
#include "mqvpn_server_internal.h"

#include <stddef.h> /* offsetof for the struct_size-guarded field copies */
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <process.h>
#else
#  include <unistd.h>
#  include <sys/time.h>
#  include <sys/resource.h>
#  include <arpa/inet.h>
#  include <pthread.h>
#endif
#ifndef _WIN32
#  include <errno.h>
#endif
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#include <assert.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "addr_pool.h"
#include "auth.h"
#include "dedup_rx.h"
#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "flow_sched.h"
#include "dgram_fq.h"
#include "icmp.h"
#include "reorder.h"
#include "reorder_gate.h"
#include "reorder_rx.h"
#include "reorder_tx.h"
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
#  include "hybrid/tcp_egress.h"
#endif

/* ─── Constants ─── */

#define MAX_CAPSULE_BUF 65536

/* ─── Forward declarations ─── */

typedef struct svr_conn_s svr_conn_t;
typedef struct svr_stream_s svr_stream_t;

/* ─── Internal types ─── */

struct svr_conn_s {
    mqvpn_server_t *server;
    xqc_h3_conn_t *h3_conn;
    xqc_cid_t cid;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addrlen;

    /* MASQUE session */
    uint64_t masque_stream_id;
    struct in_addr assigned_ip;
    struct in6_addr assigned_ip6;
    int has_v6;
    int tunnel_established;
    size_t dgram_mss;
    uint64_t dgram_lost_cnt;
    uint64_t dgram_acked_cnt;
    uint64_t dgram_dropped_cnt; /* refused by xquic, or dropped by dgram_fq */
    /* Datagrams xquic could not take yet, one FIFO per flow (dgram_fq.h);
     * created on the first refusal, freed with the session. */
    mqvpn_dgram_fq_t *dgram_fq;
    uint64_t dgram_fq_dropped_logged;
    uint64_t dgram_fq_dropped_counted; /* queue drops in dgram_dropped_cnt */
    uint64_t src_mismatch_cnt;         /* inner src not the assigned address (v4 + v6) */
    /* Bumped by svr_session_release. A datagram send can run the connection
     * logic and end the session, so a sender checks it before it touches
     * what it took from the session (the reorder peek) before the send. */
    uint32_t session_gen;

    /* Auth identity (set on CONNECT-IP auth success) */
    char username[64];
    uint64_t connected_at_us;

    /* Transport scope, issued in cb_accept, released exactly once in
     * svr_conn_free. Lets the transport keep per-destination sticky state
     * (GSO fallback) with a lifetime equal to this QUIC connection. */
    mqvpn_server_tx_scope_t tx_scope;

    /* Flow-aware reorder shim (§5). Created on accept when cfg.reorder.mode
     * != OFF, freed on conn teardown. peer_reorder_supported is set when the
     * client advertised mqvpn-reorder in its CONNECT-IP request (§19.3). */
    mqvpn_reorder_tx_t *reorder_tx;
    mqvpn_reorder_rx_t *reorder_rx;
    int peer_reorder_supported;

    /* Duplicate-copy filter for Context ID 4: exists exactly while the tunnel
     * negotiated mqvpn-dedup (freed with the session). The counters are the
     * session's and are zeroed with it. */
    mqvpn_dedup_rx_t *dedup_rx;
    uint64_t dedup_dropped_cnt;
    uint64_t dedup_too_old_cnt;

    /* Scheduler this connection runs (per connection: NOT reset by
     * svr_session_release, so a re-established tunnel keeps it) and whether a
     * client request already swapped it (at most one swap per connection). */
    mqvpn_scheduler_t eff_sched;
    int sched_swapped;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    int tcp_flow_count; /* per-session cap enforcement lands with the
                         * server-side limits work — no 5-tuple table needed
                         * server-side per Design Decision D2. */
#endif
};

/* Forward decl: reorder RX deliver trampoline (defined near the datagram
 * callbacks) — referenced earlier in cb_h3_conn_create when engines are made. */
static void svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx);

/* Forward decl: per-conn context teardown (defined with the H3 close path) —
 * cb_refuse frees pre-H3 contexts through it, ahead of its definition. */
static void svr_conn_free(svr_conn_t *conn);

static void svr_fq_count_drops(svr_conn_t *conn);

/* Role of an inbound H3 request stream, decided at header parse.
 * Unrecognized requests keep ROLE_UNKNOWN, which now gets an explicit 501
 * (see cb_request_read) instead of the historical capsule fall-through. */
typedef enum {
    SVR_STREAM_ROLE_UNKNOWN = 0,
    SVR_STREAM_ROLE_CONNECT_IP,
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    SVR_STREAM_ROLE_CONNECT_TCP,
#endif
} svr_stream_role_t;

struct svr_stream_s {
    svr_conn_t *conn;
    xqc_h3_request_t *h3_request;
    svr_stream_role_t role;
    int header_sent;
    uint8_t *capsule_buf;
    size_t capsule_len;
    size_t capsule_cap;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Per D2, xqc_h3_request_t's user_data slot stays svr_stream_t*
     * everywhere; per-flow egress state hangs off THIS field instead of
     * ever calling xqc_h3_request_set_user_data() a second time. */
    void *tcp_egress_flow; /* svr_tcp_egress_flow_t*, opaque here — only
                            * tcp_egress.c casts it. */
#endif
};

/* ─── Server handle (opaque mqvpn_server_t) ─── */

struct mqvpn_server_s {
    /* Config (deep copy) */
    mqvpn_config_t config;
    mqvpn_server_callbacks_t cbs;
    void *user_ctx;

    /* Set once the server has held a credential (at creation or by
     * add_user) and never cleared: removing the last one then refuses every
     * client instead of opening the server. */
    int auth_required;

    /* xquic engine */
    xqc_engine_t *engine;
    /* holds a share of the process's xquic clock (mqvpn_xqc_clock_acquire) */
    int xqc_clock_held;

    /* Shared transport (installed once via set_transport). tops.send != NULL
     * iff installed; transport_ctx is an opaque payload (NULL legal). The
     * outer-UDP TX totals live in the transport too: svr_tx_totals() reads
     * them back through tops.get_stats for mqvpn_server_get_stats and the
     * "udp-tx: " teardown line. Unlike the client there is nothing to
     * retire — one shared transport lives as long as the server. */
    mqvpn_server_transport_ops_t tops;
    void *transport_ctx;
    mqvpn_server_tx_scope_t next_tx_scope; /* last issued scope; 0 = none yet */
    int tx_zero_return_logged; /* once-per-server guard for the 0-return log */
    /* 1 = the batched send callback (cb_write_mmsg_ex) was registered. Also
     * drives conn_settings.defer_send_flush, so the two can never disagree — see
     * mqvpn_conn_settings.h. Independent of the transport's own GSO capability:
     * a bind without GSO still batches its writes. */
    int tx_batch;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;

    /* Address pool */
    mqvpn_addr_pool_t pool;

    /* Session table: indexed by IP offset (1-254) within subnet */
    svr_conn_t *sessions[MQVPN_ADDR_POOL_MAX + 1];
    int n_sessions;
    int max_clients;

    /* Backpressure: TUN packets dropped because xquic returned -XQC_EAGAIN
     * for their client (all clients) */
    uint64_t tun_drop_cnt;

    /* Timer: next wake (from xquic set_event_timer) */
    uint64_t next_wake_us;

    /* Actual TUN device MTU (set at startup) */
    int tun_mtu;

    /* ICMP rate limits: Packet Too Big has its own bucket, so expiring or
     * misaddressed packets (err_bucket) cannot starve path MTU discovery */
    mqvpn_ptb_bucket_t ptb_bucket;
    mqvpn_ptb_bucket_t err_bucket;

    /* Stats */
    uint64_t bytes_tx;
    uint64_t bytes_rx;

    /* Server-wide datagram counters (aggregated across all sessions). */
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    /* Set ONCE in mqvpn_server_create after calloc; never re-written.
     * mqvpn_server_uptime_seconds() uses (now_us() - boot_us) / 1e6. */
    uint64_t boot_us;

    /* Egress fd budget, computed ONCE in mqvpn_server_new and intentionally
     * frozen: the platform sizes its fd->event registry from this value at
     * startup, so admission (tcp_egress.c's 503 cap check) must use the
     * same snapshot — recomputing per call would let a runtime setrlimit
     * grow admission past the fixed registry (flows admitted but never
     * polled). min(rlimit_nofile - reserve, config.hybrid.tcp_max_global_flows
     * [TcpMaxGlobalFlows / "tcp_max_global_flows"]) — see
     * svr_compute_egress_fd_budget. */
    int egress_fd_budget;

    /* Log filtering */
    mqvpn_log_level_t log_level;

    int started;

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Connect-stage bookkeeping for src/hybrid/tcp_egress.c: STORAGE only.
     * Contents are mutated exclusively by tcp_egress.c through the bundled
     * ctx accessor in mqvpn_server_internal.h (svr_get_tcp_egress_ctx) —
     * this file never reads or writes them directly.
     * tcp_egress_flow_list_head is the head of tcp_egress.c's intrusive
     * doubly-linked (D3) list; the struct is forward-declared in
     * mqvpn_server_internal.h and defined only in tcp_egress.c, so the
     * pointer is typed but the layout stays opaque here. */
    int tcp_egress_global_fd_count;
    /* Cumulative counters (never decrement), same STORAGE-only contract as
     * tcp_egress_global_fd_count above — mutated only by tcp_egress.c via
     * svr_get_tcp_egress_ctx. flows_total_opened counts every admitted
     * egress flow; flows_rejected_cap counts every SYN refused by a cap
     * (503) — the global fd-budget cap and the per-session tcp_max_flows
     * cap, NOT ACL 403s or 5xx syscall failures. Surfaced as get_stats'
     * tcp_flows_total / tcp_flows_rejected. */
    uint64_t tcp_egress_flows_total_opened;
    uint64_t tcp_egress_flows_rejected_cap;
    struct svr_tcp_egress_flow_s *tcp_egress_flow_list_head;
#endif

    /* Debug: tick thread assertion */
#ifndef NDEBUG
#  ifdef _WIN32
    DWORD owner_thread;
#  else
    pthread_t owner_thread;
#  endif
    int owner_thread_set;
#endif
};

/* ─── Helpers ─── */

static const char *
mqvpn_scheduler_label(int s)
{
    return mqvpn_sched_to_name((mqvpn_scheduler_t)s);
}

/* Wall clock, for the times the API reports as dates (connected_at_us). */
static uint64_t
wall_us(void)
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return t / 10 - 11644473600000000ULL;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
#endif
}

/* Clock of the server's timers and of its xquic engine: the library's
 * (mqvpn_clock.c), not the wall clock, which NTP or an admin can step. */
static uint64_t
now_us(void)
{
    return mqvpn_clock_us();
}

/* One-shot at mqvpn_server_new (rlimit-derived headroom under the
 * config-supplied cap, config.hybrid.tcp_max_global_flows — TcpMaxGlobalFlows
 * in INI/JSON, MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT if unset); the result is
 * stored in s->egress_fd_budget and intentionally never recomputed — see
 * that field's comment for the admission/registry non-divergence rationale.
 * `configured_max` is a plain uint32_t (not the whole config struct) so this
 * stays a pure, easily-unit-testable function of its input. */
static int
svr_compute_egress_fd_budget(uint32_t configured_max)
{
    int budget = (configured_max > (uint32_t)INT_MAX) ? INT_MAX : (int)configured_max;
#ifndef _WIN32
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
        rl.rlim_cur <= (rlim_t)LLONG_MAX) {
        /* Widen before subtracting/comparing: rlim_cur is unsigned and may
         * exceed int range; the guards above keep the cast well-defined. */
        long long headroom = (long long)rl.rlim_cur - 64;
        if (headroom < 0) headroom = 0;
        if (headroom < budget) budget = (int)headroom;
    }
#endif
    if (budget < 0) budget = 0;
    return budget;
}

#ifndef _MSC_VER
static void server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

#include "mqvpn_conn_settings.h"
#include "mqvpn_engine_keys.h"

static void
server_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    s->cbs.log(level, buf, s->user_ctx);
}

#define LOG_D(s, ...) server_log(s, MQVPN_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(s, ...) server_log(s, MQVPN_LOG_INFO, __VA_ARGS__)
#define LOG_W(s, ...) server_log(s, MQVPN_LOG_WARN, __VA_ARGS__)
#define LOG_E(s, ...) server_log(s, MQVPN_LOG_ERROR, __VA_ARGS__)

#ifndef NDEBUG
#  ifdef _WIN32
#    define ASSERT_TICK_THREAD(s)                                   \
        do {                                                        \
            if (!(s)->owner_thread_set) {                           \
                (s)->owner_thread = GetCurrentThreadId();           \
                (s)->owner_thread_set = 1;                          \
            } else {                                                \
                assert((s)->owner_thread == GetCurrentThreadId() && \
                       "mqvpn_server: called from wrong thread");   \
            }                                                       \
        } while (0)
#  else
#    define ASSERT_TICK_THREAD(s)                                          \
        do {                                                               \
            if (!(s)->owner_thread_set) {                                  \
                (s)->owner_thread = pthread_self();                        \
                (s)->owner_thread_set = 1;                                 \
            } else {                                                       \
                assert(pthread_equal((s)->owner_thread, pthread_self()) && \
                       "mqvpn_server: called from wrong thread");          \
            }                                                              \
        } while (0)
#  endif
#else
#  define ASSERT_TICK_THREAD(s) ((void)0)
#endif

static void
svr_log_conn_stats(mqvpn_server_t *s, const char *tag, const xqc_cid_t *cid)
{
    if (!s->engine || !cid) return;
    xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, cid);
    LOG_I(s,
          "%s: send=%u recv=%u lost=%u lost_dgram=%u srtt=%.2fms "
          "min_rtt=%.2fms inflight=%" PRIu64 " app_bytes=%" PRIu64
          " standby_bytes=%" PRIu64 " mp_state=%d "
          "fec_enable=%u fec_send=%u fec_recover=%u",
          tag, st.send_count, st.recv_count, st.lost_count, st.lost_dgram_count,
          (double)st.srtt / 1000.0, (double)st.min_rtt / 1000.0, st.inflight_bytes,
          st.total_app_bytes, st.standby_path_app_bytes, st.mp_state, st.enable_fec,
          st.send_fec_cnt, st.fec_recover_pkt_cnt);
    free(st.paths_info);
}

/* ─── ICMP errors ───
 * Send an ICMP(v6) Time Exceeded or Destination Unreachable about pkt from the
 * pool's server address, rate-limited by s->err_bucket (Packet Too Big goes
 * through mqvpn_rgate_send_ptb and s->ptb_bucket). icmp.c refuses the packets
 * no error may be sent about, except one to the pool subnet's broadcast
 * address, which only the server can recognise (RFC 1812 4.3.2.7). Callers
 * pass ip_ver 6 only with an IPv6 pool. Returns 1 if sent, so the caller can
 * log it. */
static int
svr_send_icmp(mqvpn_server_t *s, mqvpn_tun_output_fn cb, void *ctx, uint8_t ip_ver,
              uint8_t type, uint8_t code, const uint8_t *pkt, size_t len)
{
    if (ip_ver == 4) {
        struct in_addr srv, dst;
        memcpy(&dst.s_addr, pkt + 16, 4);
        if (mqvpn_addr_pool_is_broadcast(&s->pool, &dst)) return 0;
        mqvpn_addr_pool_server_addr(&s->pool, &srv);
        return mqvpn_icmp_send_v4(cb, ctx, &s->err_bucket, mqvpn_clock_mono_ms(),
                                  (const uint8_t *)&srv.s_addr, type, code, 0, pkt,
                                  len) == MQVPN_ICMP_SENT;
    }
    struct in6_addr srv6;
    mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
    return mqvpn_icmp_send_v6(cb, ctx, &s->err_bucket, mqvpn_clock_mono_ms(),
                              srv6.s6_addr, type, code, 0, pkt, len) == MQVPN_ICMP_SENT;
}

/* ─── Thin wrapper: send ICMP packet via MASQUE datagram to client ─── */

static void
send_icmp_via_datagram(const uint8_t *pkt, size_t len, void *ctx)
{
    svr_conn_t *conn = (svr_conn_t *)ctx;
    uint8_t frame[1400];
    size_t fw = 0;
    xqc_int_t xret = xqc_h3_ext_masque_frame_udp(
        frame, sizeof(frame), &fw, conn->masque_stream_id, MQVPN_CTX_IP, pkt, len);
    if (xret == XQC_OK) {
        uint64_t dgram_id;
        xqc_int_t sret = xqc_h3_ext_datagram_send(conn->h3_conn, frame, fw, &dgram_id,
                                                  XQC_DATA_QOS_LOW);
        if (sret == XQC_OK) conn->server->dgram_sent++;
    }
}

/* ================================================================
 *  xquic engine callbacks
 * ================================================================ */

static void
cb_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    s->next_wake_us = wake_after;
}

static void
cb_xqc_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    if (!s->cbs.log) return;

    /* Reverse map: xquic→mqvpn for display severity. xquic enum is
     * REPORT=0, FATAL=1, ERROR=2, WARN=3, STATS=4, INFO=5, DEBUG=6.
     * This is intentionally NOT the inverse of the forward map below
     * (the engine-threshold setting near the bottom of this file) — the
     * forward map shifts INFO→WARN to suppress xquic's per-packet noise
     * at the engine level; this reverse map keeps incoming severity
     * honest so a real xquic warning is shown as a warning, not
     * relabelled as INFO. Don't symmetrize the two. */
    mqvpn_log_level_t ml;
    switch (lvl) {
    case XQC_LOG_REPORT:
    case XQC_LOG_FATAL:
    case XQC_LOG_ERROR: ml = MQVPN_LOG_ERROR; break;
    case XQC_LOG_WARN: ml = MQVPN_LOG_WARN; break;
    case XQC_LOG_STATS:
    case XQC_LOG_INFO: ml = MQVPN_LOG_INFO; break;
    case XQC_LOG_DEBUG:
    default: ml = MQVPN_LOG_DEBUG; break;
    }

    if (ml < s->log_level) return;

    char msg[512];
    snprintf(msg, sizeof(msg), "[xquic] %.*s", (int)size, (const char *)buf);
    s->cbs.log(ml, msg, s->user_ctx);
}

/* ─── Transport send helpers ─── */

/* Offer n datagrams to the shared transport under `scope`. Folds the
 * 0-return contract violation into MQVPN_TX_FAILED (logged once per server)
 * and accounts bytes_tx for the accepted prefix.*
 * The result MUST be mapped explicitly at every callsite, never handed
 * back to xquic as-is: MQVPN_TX_WOULD_BLOCK(-1) / MQVPN_TX_FAILED(-2) are
 * numerically equal to XQC_SOCKET_ERROR(-1) / XQC_SOCKET_EAGAIN(-2) with
 * the meanings SWAPPED, so a bare `return k;` would turn a transient block
 * into a connection teardown. */
static int
svr_transport_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope,
                   const mqvpn_datagram_t *bufs, unsigned n, const struct sockaddr *peer,
                   socklen_t peerlen)
{
    int k = s->tops.send(s->transport_ctx, scope, bufs, n, peer, peerlen);
    if (k == 0) {
        if (!s->tx_zero_return_logged) {
            s->tx_zero_return_logged = 1;
            LOG_W(s,
                  "transport: send returned 0 (contract violation), treating as FAILED");
        }
        return MQVPN_TX_FAILED;
    }
    if (k < 0)
        return (k == MQVPN_TX_WOULD_BLOCK) ? MQVPN_TX_WOULD_BLOCK : MQVPN_TX_FAILED;
    if ((unsigned)k > n) k = (int)n; /* defensive: never trust more than offered */
    for (int i = 0; i < k; i++)
        s->bytes_tx += bufs[i].len;
    return k;
}

/* Single-datagram send. Scope 0 is legal here (pre-accept / stateless
 * reset); a server started without a transport maps every send to a hard
 * error rather than crashing. */
static ssize_t
svr_do_send(mqvpn_server_t *s, mqvpn_server_tx_scope_t scope, const unsigned char *buf,
            size_t size, const struct sockaddr *peer, socklen_t peerlen)
{
    if (!s->tops.send) return XQC_SOCKET_ERROR; /* no transport installed */
    mqvpn_datagram_t d = {buf, size};
    int k = svr_transport_send(s, scope, &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "transport send failed");
    return XQC_SOCKET_ERROR;
}

/* ─── xquic transport callbacks ─── */

static ssize_t
cb_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                socklen_t peerlen, void *conn_user_data)
{
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    return svr_do_send(conn->server, conn->tx_scope, buf, size, peer, peerlen);
}

static ssize_t
cb_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                   const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    return cb_write_socket(buf, size, peer, peerlen, conn_user_data);
}

#if defined(__linux__)
/* Batched send for post-accept server conns: one shared transport, sends
 * tagged with the connection's scope so per-destination sticky GSO state
 * lives in the transport with the connection's lifetime. One transport
 * serves every client, so — unlike the client's cb_write_mmsg_ex, which
 * resolves a path_entry_t per path_id — there is nothing to look up here
 * and path_id is unused, for the same reason cb_write_socket_ex ignores it
 * above. */
static ssize_t
cb_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov, unsigned int vlen,
                 const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    (void)path_id;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    mqvpn_server_t *s = conn->server;
    if (!s->tops.send) return XQC_SOCKET_ERROR;
    if (vlen == 0) return 0;
    if (vlen > XQC_MAX_SEND_MSG_ONCE) vlen = XQC_MAX_SEND_MSG_ONCE;

    mqvpn_datagram_t bufs[XQC_MAX_SEND_MSG_ONCE];
    for (unsigned int i = 0; i < vlen; i++) {
        bufs[i].data = (const uint8_t *)msg_iov[i].iov_base;
        bufs[i].len = msg_iov[i].iov_len;
    }
    int k = svr_transport_send(s, conn->tx_scope, bufs, vlen, peer, peerlen);
    if (k >= 1) return (ssize_t)k;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    LOG_E(s, "batch transport send failed");
    return XQC_SOCKET_ERROR;
}
#endif

static ssize_t
cb_write_before_accept(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                       socklen_t peerlen, void *user_data)
{
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

static int
cb_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;

    /* Allocate the per-connection context at the headmost server callback and
     * bind it as the transport user_data NOW. Immediately after this returns,
     * xquic sets SERVER_ACCEPT and every server->client send switches to
     * cb_write_socket, which reinterprets conn_user_data as an svr_conn_t*.
     * Binding it here closes the pre-handshake window in which conn_user_data
     * was still the engine handle (mqvpn_server_t *) — a type confusion an
     * unauthenticated no-ALPN / no-SNI probe could turn into a remote crash
     * (svr_conn_t.server aliases mqvpn_config_t.server_host at offset 0).
     * cb_h3_conn_create later fills in the H3-specific fields; the context is
     * freed by cb_h3_conn_close (H3 was reached) or cb_refuse (connection
     * closed before H3). */
    svr_conn_t *conn_ctx = calloc(1, sizeof(*conn_ctx));
    if (!conn_ctx) {
        LOG_E(s, "accept: connection context alloc failed");
        return -1; /* refuse: SERVER_ACCEPT is not set, nothing to free */
    }
    conn_ctx->server = s;
    conn_ctx->eff_sched = mqvpn_sched_effective(s->config.scheduler);
    /* Issue the transport scope before xquic switches this connection's
     * sends to cb_write_socket (which happens as soon as we return 0).
     * Monotonic, never reused; wrap is treated as exhaustion. */
    if (s->next_tx_scope == UINT64_MAX) {
        LOG_E(s, "accept: transport scope counter exhausted");
        free(conn_ctx);
        return -1;
    }
    conn_ctx->tx_scope = ++s->next_tx_scope;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn_ctx->cid, (const void *)cid, sizeof(conn_ctx->cid));
    xqc_conn_set_transport_user_data(conn, conn_ctx);

    LOG_I(s, "connection accepted");
    return 0;
}

static void
cb_refuse(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *user_data)
{
    (void)engine;
    (void)conn;
    (void)cid;
    /* Fires from xqc_conn_destroy for a connection that set SERVER_ACCEPT but
     * never negotiated an ALPN — so cb_h3_conn_create / cb_h3_conn_close never
     * ran. user_data is the svr_conn_t* bound in cb_accept; free it here. This
     * is the pre-H3 counterpart of cb_h3_conn_close, and the two are mutually
     * exclusive in xqc_conn_destroy (UPPER_CONN_EXIST selects the ALPN close
     * path, else SERVER_ACCEPT selects refuse), so there is no double free.
     * Such a connection never entered the session table or addr pool, so no
     * other bookkeeping is required. */
    svr_conn_t *conn_ctx = (svr_conn_t *)user_data;
    if (conn_ctx) svr_conn_free(conn_ctx);
}

static ssize_t
cb_stateless_reset(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                   socklen_t peerlen, const struct sockaddr *local, socklen_t locallen,
                   void *user_data)
{
    (void)local;
    (void)locallen;
    mqvpn_server_t *s = (mqvpn_server_t *)user_data;
    return svr_do_send(s, 0, buf, size, peer, peerlen); /* scope 0 = transient */
}

/* ─── Multipath callbacks ─── */

static int
cb_path_created(xqc_connection_t *conn, const xqc_cid_t *cid, uint64_t path_id,
                void *conn_user_data)
{
    (void)conn;
    (void)cid;
    svr_conn_t *sc = (svr_conn_t *)conn_user_data;
    LOG_I(sc->server, "new path created: path_id=%" PRIu64, path_id);
    return 0;
}

static void
cb_path_removed(const xqc_cid_t *cid, uint64_t path_id, void *conn_user_data)
{
    (void)cid;
    svr_conn_t *sc = (svr_conn_t *)conn_user_data;
    LOG_I(sc->server, "path removed: path_id=%" PRIu64, path_id);
}

/* ================================================================
 *  H3 connection callbacks
 * ================================================================ */

/* §5: create the reorder shim engines when locally enabled and not already
 * present. TX stamping stays gated on peer_reorder_supported (set when the
 * client advertises in its CONNECT-IP request), so until then everything is
 * sent RAW. The hash seeds need not match the peer (§6.2); derive from
 * now_us(). Shared by cb_h3_conn_create (first tunnel) and
 * svr_connect_ip_on_request (re-establishment after svr_session_release freed
 * the previous generation's engines — each tunnel generation gets fresh
 * sequence/flow state). On alloc failure both engines are left NULL (RAW
 * fallback); a later re-establishment naturally retries the alloc. */
static void
svr_conn_reorder_engines_init(mqvpn_server_t *s, svr_conn_t *conn)
{
    if (s->config.reorder.mode == MQVPN_REORDER_OFF) return;
    if (conn->reorder_tx || conn->reorder_rx) return; /* already provisioned */

    uint64_t seed_base = now_us();
    conn->reorder_tx = mqvpn_reorder_tx_new(&s->config.reorder, seed_base);
    conn->reorder_rx = mqvpn_reorder_rx_new(&s->config.reorder, seed_base ^ 0x9e3779b9,
                                            svr_reorder_deliver, conn);
    if (!conn->reorder_tx || !conn->reorder_rx) {
        LOG_W(s, "reorder engine alloc failed; falling back to RAW");
        if (conn->reorder_tx) {
            mqvpn_reorder_tx_free(conn->reorder_tx);
            conn->reorder_tx = NULL;
        }
        if (conn->reorder_rx) {
            mqvpn_reorder_rx_free(conn->reorder_rx);
            conn->reorder_rx = NULL;
        }
    }
}

static int
cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    /* The per-connection context was allocated and bound as the transport
     * user_data back in cb_accept; xquic hands it back here (conn_create_notify
     * passes conn->user_data). Fill in the H3-specific fields — do NOT
     * allocate a second context. */
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return -1;
    mqvpn_server_t *s = conn->server;

    conn->h3_conn = h3_conn;
    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn->cid, (const void *)cid, sizeof(conn->cid));

    xqc_h3_conn_set_user_data(h3_conn, conn);
    xqc_h3_ext_datagram_set_user_data(h3_conn, conn);
    xqc_h3_conn_get_peer_addr(h3_conn, (struct sockaddr *)&conn->peer_addr,
                              sizeof(conn->peer_addr), &conn->peer_addrlen);

    svr_conn_reorder_engines_init(s, conn);

    LOG_I(s, "H3 connection created");
    return 0;
}

/* Full per-conn teardown: free the reorder shim engines (allocated in
 * cb_h3_conn_create) and the svr_conn_t itself. Shared by cb_h3_conn_close and
 * the mqvpn_server_destroy defensive sweep so the two sites cannot drift and
 * leak the reorder engines. Does NOT touch the session table / addr pool /
 * disconnect callback — that bookkeeping is close-callback-specific and runs
 * before this is called. */
static void
svr_conn_free(svr_conn_t *conn)
{
    if (!conn) return;
    mqvpn_dgram_fq_free(conn->dgram_fq);
    conn->dgram_fq = NULL;
    if (conn->reorder_tx) {
        mqvpn_reorder_tx_free(conn->reorder_tx);
        conn->reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    /* Release the transport scope exactly once. Clear before calling out
     * (re-entrancy guard, same rule as the client); scope 0 is transient and
     * is never released. */
    mqvpn_server_tx_scope_t scope = conn->tx_scope;
    conn->tx_scope = 0;
    if (scope != 0 && conn->server && conn->server->tops.release_scope)
        conn->server->tops.release_scope(conn->server->transport_ctx, scope);
    free(conn);
}

/* Debug-only consistency check for the session table. The double CONNECT-IP
 * corruption (a second establishment overwriting conn->assigned_ip and adding
 * a second sessions[] slot for the same conn) only surfaced as a heap UAF at
 * teardown, far from the cause. These invariants abort at the exact tick the
 * table goes inconsistent instead. No-op under NDEBUG (build.sh forces
 * Release/NDEBUG; this runs in the Debug/sanitizer builds and CI). Cheap: at
 * most MQVPN_ADDR_POOL_MAX (254) slots. */
#ifndef NDEBUG
static void
svr_check_session_invariants(const mqvpn_server_t *s)
{
    uint32_t base_h = ntohl(s->pool.base.s_addr);
    int counted = 0;
    for (int off = 1; off <= MQVPN_ADDR_POOL_MAX; off++) {
        const svr_conn_t *c = s->sessions[off];
        if (!c) continue;
        counted++;
        /* A registered slot must hold a live address... */
        assert(c->assigned_ip.s_addr != 0 &&
               "session slot points at a conn with no assigned address");
        /* ...and that address must map back to THIS slot. A second
         * establishment on the same conn overwrites assigned_ip, leaving the
         * first slot pointing at a conn whose address now decodes to a
         * different offset — this is the assert that fires on the double
         * CONNECT-IP corruption. */
        uint32_t mapped = ntohl(c->assigned_ip.s_addr) - base_h;
        assert(mapped == (uint32_t)off &&
               "session slot offset does not match its conn's assigned address");
    }
    assert(counted == s->n_sessions &&
           "n_sessions disagrees with the non-NULL sessions[] count");
    assert(s->n_sessions >= 0 && s->n_sessions <= s->max_clients &&
           "n_sessions outside [0, max_clients]");
}
#else
#  define svr_check_session_invariants(s) ((void)(s))
#endif

/* Deregister `conn`'s session and release its pool address(es), then zero the
 * conn-scoped tunnel fields so the conn can host a fresh CONNECT-IP
 * establishment. The dedup window is always freed; the address and session
 * part is a no-op when the conn never completed an ADDRESS_ASSIGN
 * (assigned_ip zero — including after fail_release_ip). Shared by
 * cb_h3_conn_close (conn teardown) and svr_connect_ip_on_request
 * (re-establishment after the previous tunnel stream closed) so the two
 * release paths cannot drift. */
static void
svr_session_release(mqvpn_server_t *s, svr_conn_t *conn)
{
    /* released whether or not an address was assigned */
    mqvpn_dedup_rx_free(conn->dedup_rx);
    conn->dedup_rx = NULL;
    conn->dedup_dropped_cnt = 0;
    conn->dedup_too_old_cnt = 0;

    if (!conn->assigned_ip.s_addr) return;

    uint32_t offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (offset > 0 && offset <= MQVPN_ADDR_POOL_MAX && s->sessions[offset] == conn) {
        s->sessions[offset] = NULL;
        s->n_sessions--;
        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
        LOG_I(s, "session removed: %s (active=%d)", ip_str, s->n_sessions);

        if (s->cbs.on_client_disconnected)
            s->cbs.on_client_disconnected(offset, MQVPN_ERR_CLOSED, s->user_ctx);
    }
    mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->masque_stream_id = 0;
    conn->tunnel_established = 0;
    conn->peer_reorder_supported = 0;
    conn->session_gen++;
    /* packets queued for this tunnel must not reach a later one; this can run
     * inside a send of the queue's own drain (see mqvpn_dgram_fq_free) */
    svr_fq_count_drops(conn);
    mqvpn_dgram_fq_free(conn->dgram_fq);
    conn->dgram_fq = NULL;
    conn->dgram_fq_dropped_logged = 0;
    conn->dgram_fq_dropped_counted = 0;

    /* Tunnel-generation fence for the reorder shim: free the engines with the
     * session so packets buffered under the old tunnel (possibly a re-assigned
     * inner address) can never flush into a later generation.
     * svr_connect_ip_on_request re-provisions fresh engines on
     * re-establishment; on the conn-close path svr_conn_free's own frees
     * become no-ops. */
    if (conn->reorder_tx) {
        mqvpn_reorder_tx_free(conn->reorder_tx);
        conn->reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }

    svr_check_session_invariants(s);
}

/* Reserved tunnel address of `username` (network order), 0 when it has none. */
static uint32_t
svr_user_fixed_ip(const mqvpn_server_t *s, const char *username)
{
    if (!username || username[0] == '\0') return 0;
    for (int i = 0; i < s->config.n_users; i++) {
        if (strcmp(s->config.user_names[i], username) == 0) return s->config.user_ip4[i];
    }
    return 0;
}

/* Drop a live session now and close its connection. The release is synchronous,
 * so the slot and the address are free before the caller continues; the
 * connection's later cb_h3_conn_close finds assigned_ip == 0 and does nothing. */
static void
svr_evict_session(mqvpn_server_t *s, svr_conn_t *conn)
{
    svr_session_release(s, conn);
    xqc_h3_conn_close(s->engine, &conn->cid);
}

/* svr_auth_check matches a login to the first user holding the key, so a later
 * user with the same key is never selected. Warn when that hides a reservation. */
static void
svr_warn_shared_keys(mqvpn_server_t *s)
{
    for (int i = 0; i < s->config.n_users; i++) {
        if (s->config.user_keys[i][0] == '\0') continue;
        for (int j = i + 1; j < s->config.n_users; j++) {
            if (strcmp(s->config.user_keys[i], s->config.user_keys[j]) != 0) continue;
            if (!s->config.user_ip4[i] && !s->config.user_ip4[j]) continue;
            LOG_W(s,
                  "users %s and %s share a key: logins are matched to %s, so %s's "
                  "settings are never used",
                  s->config.user_names[i], s->config.user_names[j],
                  s->config.user_names[i], s->config.user_names[j]);
        }
    }
}

static int
cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *conn_user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    if (!conn) return 0;

    mqvpn_server_t *s = conn->server;
    svr_log_conn_stats(s, "server conn stats", cid ? cid : &conn->cid);
    LOG_I(s,
          "server dgram summary: acked=%" PRIu64 " lost=%" PRIu64 " dropped=%" PRIu64
          " src_mismatch=%" PRIu64,
          conn->dgram_acked_cnt, conn->dgram_lost_cnt, conn->dgram_dropped_cnt,
          conn->src_mismatch_cnt);

    svr_session_release(s, conn);

    LOG_I(s, "H3 connection closed");
    svr_conn_free(conn);
    return 0;
}

static void
cb_h3_handshake_finished(xqc_h3_conn_t *h3_conn, void *conn_user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)conn_user_data;
    LOG_I(conn->server, "H3 handshake finished");
}

/* ================================================================
 *  MASQUE session handling
 * ================================================================ */

/* Canned error responses. Callers on the H3 read-notify path deliberately
 * ignore the return value: escalating a failed canned-response send by
 * returning an error from the notify callback would kill the whole H3
 * connection (XQC_H3_CONN_ERR) — worse than dropping the reply. */
static int
svr_masque_send_403(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "403", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Unrecognized :protocol (or missing Extended CONNECT framing entirely):
 * explicit 501, replacing the historical silent capsule fall-through. */
static int
svr_masque_send_501(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "501", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

/* Second CONNECT-IP request on a connection that already holds a tunnel:
 * 409 Conflict. mqvpn binds one tunnel (one pool address, one sessions[] slot)
 * per H3 connection; the extra request is refused rather than tearing down the
 * connection, so the client's existing tunnel keeps working. RFC 9484 S4.1
 * leaves both the choice to reject and the status code to proxy policy. */
static int
svr_masque_send_409(xqc_h3_request_t *h3_request)
{
    xqc_http_header_t resp[] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "409", .iov_len = 3},
         .flags = 0},
    };
    xqc_http_headers_t hdrs = {.headers = resp, .count = 1, .capacity = 1};
    return xqc_h3_request_send_headers(h3_request, &hdrs, 1) < 0 ? -1 : 0;
}

static void svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                                    const svr_req_headers_t *hdrs);

static int
svr_masque_send_response(xqc_h3_request_t *h3_request, svr_stream_t *stream,
                         const svr_req_headers_t *req_hdrs)
{
    svr_conn_t *conn = stream->conn;
    mqvpn_server_t *s = conn->server;
    ssize_t ret;

    if (s->n_sessions >= s->max_clients) {
        LOG_W(s, "max clients reached (%d), rejecting", s->max_clients);
        svr_masque_send_403(h3_request);
        return -1;
    }

    /* Only a connection that gets the 200 may swap its scheduler; the echo
     * below carries the post-swap value. */
    svr_negotiate_scheduler(s, conn, req_hdrs);

    /* 1. Send 200 response headers */
    xqc_http_header_t resp_hdrs[5] = {
        {.name = {.iov_base = ":status", .iov_len = 7},
         .value = {.iov_base = "200", .iov_len = 3},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int resp_count = 2;
    /* §19.2/§19.3: echo mqvpn-reorder only when the server has it enabled, the rx
     * engine actually allocated, AND the client advertised. Echoing with a NULL
     * engine would tell the client to stamp packets we then drop (blackhole). */
    if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
        conn->peer_reorder_supported) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
    }
    /* The window was allocated only for a client that advertised mqvpn-dedup
     * while the server has it on, so the window is the whole condition. */
    if (conn->dedup_rx) {
        resp_hdrs[resp_count].name =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_NAME,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1};
        resp_hdrs[resp_count].value =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1};
        resp_hdrs[resp_count].flags = 0;
        resp_count++;
        LOG_I(s, "client advertised mqvpn-dedup");
    }
    /* Always echo the scheduler this connection runs, whether or not the
     * client asked: lets a client tell "server default" from "applied". */
    const char *eff_name = mqvpn_sched_to_name(conn->eff_sched);
    resp_hdrs[resp_count].name = (struct iovec){
        .iov_base = MQVPN_SCHED_HDR_NAME, .iov_len = sizeof(MQVPN_SCHED_HDR_NAME) - 1};
    resp_hdrs[resp_count].value =
        (struct iovec){.iov_base = (void *)eff_name, .iov_len = strlen(eff_name)};
    resp_hdrs[resp_count].flags = 0;
    resp_count++;
    xqc_http_headers_t hdrs = {
        .headers = resp_hdrs,
        .count = resp_count,
        .capacity = 5,
    };
    ret = xqc_h3_request_send_headers(h3_request, &hdrs, 0);
    if (ret < 0) {
        LOG_E(s, "send 200 headers: %zd", ret);
        return -1;
    }
    stream->header_sent = 1;
    conn->masque_stream_id = xqc_h3_stream_id(h3_request);

    /* 2. Allocate client IP (a reserved user gets its own address) */
    uint32_t fixed_ip = svr_user_fixed_ip(s, conn->username);
    if (fixed_ip) {
        struct in_addr fa = {.s_addr = fixed_ip};
        char fstr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &fa, fstr, sizeof(fstr));
        if (mqvpn_addr_pool_claim(&s->pool, &fa) < 0) {
            LOG_E(s, "fixed IP %s of user %s is in use", fstr, conn->username);
            return -1;
        }
        conn->assigned_ip = fa;
        LOG_I(s, "assigned fixed IP %s to user %s", fstr, conn->username);
    } else if (mqvpn_addr_pool_alloc(&s->pool, &conn->assigned_ip) < 0) {
        LOG_E(s, "IP pool exhausted");
        return -1;
    }

    /* 3. ADDRESS_ASSIGN capsule */
    uint8_t addr_payload[64];
    uint8_t ip_bytes[4];
    memcpy(ip_bytes, &conn->assigned_ip.s_addr, 4);
    addr_payload[0] = 0x00; /* request_id=0 */
    addr_payload[1] = 4;    /* IPv4 */
    memcpy(addr_payload + 2, ip_bytes, 4);
    addr_payload[6] = 32; /* /32 */
    size_t addr_written = 7;

    uint8_t capsule_buf[128];
    size_t cap_written = 0;
    xqc_int_t xret = xqc_h3_ext_capsule_encode(
        capsule_buf, sizeof(capsule_buf), &cap_written, XQC_H3_CAPSULE_ADDRESS_ASSIGN,
        addr_payload, addr_written);
    if (xret != XQC_OK) {
        LOG_E(s, "capsule encode ADDRESS_ASSIGN: %d", xret);
        goto fail_release_ip;
    }
    ret = xqc_h3_request_send_body(h3_request, capsule_buf, cap_written, 0);
    if (ret < 0) {
        LOG_E(s, "send ADDRESS_ASSIGN: %zd", ret);
        goto fail_release_ip;
    }

    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &conn->assigned_ip, ip_str, sizeof(ip_str));
    LOG_I(s, "ADDRESS_ASSIGN: client=%s/32", ip_str);

    /* 3b. IPv6 ADDRESS_ASSIGN
     *
     * Treat encode/send failure as fatal (matching IPv4 above): a send_body
     * failure here means the same H3 stream that just succeeded for v4 is
     * now broken, so "fall back to v4-only" isn't reachable — the next
     * ROUTE_ADV v4 send would also fail. has_v6 is assigned only AFTER the
     * capsule is successfully sent so fail_release_ip doesn't have to
     * reason about half-set v6 state. */
    if (s->pool.has_v6) {
        struct in6_addr v6;
        uint32_t ip_offset = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
        mqvpn_addr_pool_get6(&s->pool, ip_offset, &v6);

        uint8_t a6_payload[32];
        size_t a6_off = 0;
        a6_payload[a6_off++] = 0x00;
        a6_payload[a6_off++] = 6;
        memcpy(a6_payload + a6_off, &v6, 16);
        a6_off += 16;
        /* /128 = this client's own address. A shorter prefix would need zero host
         * bits and would permit the whole prefix as sources — more than
         * forward_inner_ip's exact match (RFC 9484 §4.7.1). The client widens its
         * interface width locally (mqvpn_tunnel_prefix6_effective). */
        a6_payload[a6_off++] = 128;

        uint8_t cap6_buf[64];
        size_t cap6_written = 0;
        xret =
            xqc_h3_ext_capsule_encode(cap6_buf, sizeof(cap6_buf), &cap6_written,
                                      XQC_H3_CAPSULE_ADDRESS_ASSIGN, a6_payload, a6_off);
        if (xret != XQC_OK) {
            LOG_E(s, "capsule encode ADDRESS_ASSIGN (IPv6): %d", xret);
            goto fail_release_ip;
        }
        ret = xqc_h3_request_send_body(h3_request, cap6_buf, cap6_written, 0);
        if (ret < 0) {
            LOG_E(s, "send ADDRESS_ASSIGN (IPv6): %zd", ret);
            goto fail_release_ip;
        }

        conn->assigned_ip6 = v6;
        conn->has_v6 = 1;

        char v6str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &conn->assigned_ip6, v6str, sizeof(v6str));
        LOG_I(s, "ADDRESS_ASSIGN: client=%s/128", v6str);
    }

    /* 4. ROUTE_ADVERTISEMENT (0.0.0.0 — 255.255.255.255) */
    uint8_t route_payload[32];
    size_t rp_off = 0;
    route_payload[rp_off++] = 4;
    memset(route_payload + rp_off, 0, 4);
    rp_off += 4;
    memset(route_payload + rp_off, 0xFF, 4);
    rp_off += 4;
    route_payload[rp_off++] = 0;

    uint8_t route_capsule[64];
    size_t rc_written = 0;
    xret = xqc_h3_ext_capsule_encode(route_capsule, sizeof(route_capsule), &rc_written,
                                     XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, route_payload,
                                     rp_off);
    if (xret != XQC_OK) {
        LOG_E(s, "capsule encode ROUTE_ADVERTISEMENT: %d", xret);
        goto fail_release_ip;
    }
    ret = xqc_h3_request_send_body(h3_request, route_capsule, rc_written, 0);
    if (ret < 0) {
        LOG_E(s, "send ROUTE_ADVERTISEMENT: %zd", ret);
        goto fail_release_ip;
    }

    /* 4b. IPv6 ROUTE_ADVERTISEMENT — only sent if v6 ADDRESS_ASSIGN succeeded,
     * so guard on conn->has_v6 (not s->pool.has_v6) for consistency. */
    if (conn->has_v6) {
        uint8_t r6_payload[48];
        size_t r6_off = 0;
        r6_payload[r6_off++] = 6;
        memset(r6_payload + r6_off, 0x00, 16);
        r6_off += 16;
        memset(r6_payload + r6_off, 0xFF, 16);
        r6_off += 16;
        r6_payload[r6_off++] = 0;

        uint8_t r6_capsule[80];
        size_t r6c_written = 0;
        xret = xqc_h3_ext_capsule_encode(r6_capsule, sizeof(r6_capsule), &r6c_written,
                                         XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT, r6_payload,
                                         r6_off);
        if (xret != XQC_OK) {
            LOG_E(s, "capsule encode ROUTE_ADVERTISEMENT (IPv6): %d", xret);
            goto fail_release_ip;
        }
        ret = xqc_h3_request_send_body(h3_request, r6_capsule, r6c_written, 0);
        if (ret < 0) {
            LOG_E(s, "send ROUTE_ADVERTISEMENT (IPv6): %zd", ret);
            goto fail_release_ip;
        }
    }

    conn->tunnel_established = 1;

    /* Register in session table */
    uint32_t ip_off = ntohl(conn->assigned_ip.s_addr) - ntohl(s->pool.base.s_addr);
    if (ip_off > 0 && ip_off <= MQVPN_ADDR_POOL_MAX) {
        s->sessions[ip_off] = conn;
        s->n_sessions++;
    }
    svr_check_session_invariants(s);
    LOG_I(s, "MASQUE tunnel established (stream_id=%" PRIu64 ", clients=%d)",
          conn->masque_stream_id, s->n_sessions);

    /* Notify platform of client connection */
    if (s->cbs.on_client_connected) {
        mqvpn_tunnel_info_t client_info = {0};
        client_info.struct_size = sizeof(client_info);
        memcpy(client_info.assigned_ip, &conn->assigned_ip.s_addr, 4);
        client_info.assigned_prefix = 32;
        memcpy(client_info.server_ip, &s->pool.base.s_addr, 4);
        client_info.server_prefix = (uint8_t)s->pool.prefix_len;
        int client_mtu = IPV6_MIN_MTU;
        if (conn->dgram_mss > 0) {
            size_t udp_mss = xqc_h3_ext_masque_udp_mss(
                conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
            if (udp_mss >= 68) client_mtu = (int)udp_mss;
        }
        if (s->tun_mtu > 0 && client_mtu > s->tun_mtu) {
            LOG_D(s, "capping client MTU %d to TUN MTU %d", client_mtu, s->tun_mtu);
            client_mtu = s->tun_mtu;
        }
        /* §9: when the reorder shim is in use, each stamped inner packet
         * carries the reorder header, so the usable inner MTU shrinks by its length.
         * Apply ONCE to the resolved inner MTU (after auto-MSS and TUN-MTU cap), and only
         * when this client negotiated the shim (the echo above). */
        if (mqvpn_reorder_should_advertise(s->config.reorder.mode, conn->reorder_rx) &&
            conn->peer_reorder_supported) {
            client_mtu -= (int)mqvpn_dgram_ext_overhead(1, 0);
            if (conn->has_v6 && client_mtu < IPV6_MIN_MTU) client_mtu = IPV6_MIN_MTU;
        }
        client_info.mtu = client_mtu;
        if (conn->has_v6) {
            memcpy(client_info.assigned_ip6, &conn->assigned_ip6, 16);
            client_info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
            client_info.has_v6 = 1;
        }
        s->cbs.on_client_connected(&client_info, ip_off, s->user_ctx);
    }
    return 0;

fail_release_ip:
    mqvpn_addr_pool_release(&s->pool, &conn->assigned_ip);
    memset(&conn->assigned_ip, 0, sizeof(conn->assigned_ip));
    /* Always 0/zero on the goto paths today; reset for safety against
     * future edits that move the assignments above. */
    conn->has_v6 = 0;
    memset(&conn->assigned_ip6, 0, sizeof(conn->assigned_ip6));
    conn->masque_stream_id = 0;
    return -1;
}

/* ================================================================
 *  H3 request callbacks
 * ================================================================ */

static int
cb_request_create(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)strm_user_data;
    svr_conn_t *conn = xqc_h3_get_conn_user_data_by_request(h3_request);

    /* calloc zero-inits role to SVR_STREAM_ROLE_UNKNOWN. */
    svr_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return -1;
    stream->conn = conn;
    stream->h3_request = h3_request;
    xqc_h3_request_set_user_data(h3_request, stream);
    return 0;
}

static int
cb_request_close(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream) {
        /* Only the CONNECT-IP tunnel stream owns tunnel_established — a
         * closing non-tunnel stream (per-flow connect-tcp, or a 501'd
         * unknown request) on the same H3 connection must not flip the
         * tunnel dead. Mirrors the client-side role gate in
         * mqvpn_client.c's cb_request_close.
         *
         * RFC 9484 §4.1 ties the tunnel's lifetime to its request stream, so
         * tear down the WHOLE session here (sessions[] entry, pool address,
         * on_client_disconnected, reorder engines) — not just
         * tunnel_established. Otherwise a client that closes its tunnel
         * stream but keeps the H3 connection open pins a pool address and a
         * max_clients slot until the connection dies. Safe on every path:
         * xquic destroys streams before conn_close_notify (xqc_conn.c
         * "destroy streams, must before conn_close_notify"), so the later
         * cb_h3_conn_close release is an idempotent no-op; a CONNECT_IP
         * stream that never established has assigned_ip==0 and the release
         * no-ops. The closing CONNECT_IP stream is always the current tunnel
         * owner: a duplicate request is 409'd with role UNKNOWN, and a
         * re-establishment is preceded by the previous release. */
        if (stream->conn && stream->role == SVR_STREAM_ROLE_CONNECT_IP)
            svr_session_release(stream->conn->server, stream->conn);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* A connect-tcp stream can close (client resets it, or the H3
         * connection itself is torn down) while its egress flow is still
         * CONNECTING or ACTIVE. Tear the flow down here too — closes the
         * fd, unregisters it from the platform reactor, unlinks it from
         * the D3 tick list, decrements both flow counters, and frees it.
         * If the flow already went through svr_tcp_egress_flow_destroy via
         * fail_connect/timeout (which NULLs this same field), this is a
         * no-op: exactly-once teardown either way, and destroy never
         * touches h3_request so calling it from a stream-close path (where
         * the request is already going away) is safe. */
        if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
            stream->tcp_egress_flow) {
            svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
        }
#endif
        free(stream->capsule_buf);
        free(stream);
    }
    return 0;
}

/* svr_req_headers_t is shared with src/hybrid/tcp_egress.c — defined in
 * mqvpn_server_internal.h (see that header for why only this struct + two
 * accessor functions moved, not the rest of this file's internals). */

/* Walks the header list into `out` only — no conn state is written here.
 * In particular the mqvpn-reorder advertisement is reported via
 * out->has_reorder_hdr and applied to conn->peer_reorder_supported only by
 * svr_connect_ip_on_request when the request actually establishes the
 * tunnel: any request on the connection reaches this parser (duplicate
 * CONNECT-IP, connect-tcp, unknown-501), and writing the conn-wide flag
 * here would let a rejected request flip reorder stamping on for a live
 * tunnel that never negotiated it. */
static void
svr_parse_request_headers(mqvpn_server_t *s, xqc_http_headers_t *headers,
                          svr_req_headers_t *out)
{
    memset(out, 0, sizeof(*out));

    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":method", 7) == 0 &&
            h->value.iov_len == 7 && memcmp(h->value.iov_base, "CONNECT", 7) == 0)
            out->is_connect = 1;
        if (h->name.iov_len == 9 && memcmp(h->name.iov_base, ":protocol", 9) == 0) {
            out->protocol = (const char *)h->value.iov_base;
            out->protocol_len = h->value.iov_len;
            if (h->value.iov_len == 10 &&
                memcmp(h->value.iov_base, "connect-ip", 10) == 0)
                out->is_connect_ip = 1;
        }
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":scheme", 7) == 0 &&
            h->value.iov_len == 5 && memcmp(h->value.iov_base, "https", 5) == 0)
            out->has_scheme_https = 1;
        if (h->name.iov_len == 5 && memcmp(h->name.iov_base, ":path", 5) == 0) {
            /* Raw capture for connect-tcp's own template parse
             * (svr_tcp_egress_parse_path); has_valid_path below stays
             * CONNECT-IP's specific fixed-prefix check. */
            out->path = (const char *)h->value.iov_base;
            out->path_len = h->value.iov_len;
            if (h->value.iov_len >= 24 &&
                memcmp(h->value.iov_base, "/.well-known/masque/ip/", 22) == 0)
                out->has_valid_path = 1;
        }
        if (h->name.iov_len == 16 &&
            memcmp(h->name.iov_base, "capsule-protocol", 16) == 0 &&
            h->value.iov_len == 2 && memcmp(h->value.iov_base, "?1", 2) == 0)
            out->has_capsule_proto = 1;
        if (h->name.iov_len == 13 && memcmp(h->name.iov_base, "authorization", 13) == 0 &&
            h->value.iov_len > 7 && memcmp(h->value.iov_base, "Bearer ", 7) == 0) {
            out->auth_token = (const char *)h->value.iov_base + 7;
            out->auth_token_len = h->value.iov_len - 7;
        }
        if (h->name.iov_len == sizeof(MQVPN_SCHED_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_SCHED_HDR_NAME, h->name.iov_len) == 0) {
            out->has_sched_hdr = 1;
            out->sched = (const char *)h->value.iov_base;
            out->sched_len = h->value.iov_len;
        }
        /* §19.3: client advertised mqvpn-reorder → it supports the shim. */
        if (mqvpn_reorder_header_match(h->name.iov_base, h->name.iov_len,
                                       h->value.iov_base, h->value.iov_len)) {
            out->has_reorder_hdr = 1;
            LOG_I(s, "client advertised mqvpn-reorder");
        } else if (mqvpn_reorder_header_name_match(h->name.iov_base, h->name.iov_len)) {
            out->has_other_reorder_value = 1;
        }
        if (mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len, h->value.iov_base,
                                     h->value.iov_len))
            out->has_dedup_hdr = 1;
    }
}

/* Whether request-level auth must be checked at all — shared by CONNECT-IP
 * and connect-tcp so the two protocols can never silently diverge on this.
 * Declared in mqvpn_server_internal.h. */
int
svr_auth_required(const mqvpn_server_t *s)
{
    return s->auth_required;
}

static int
svr_has_credential(const mqvpn_server_t *s)
{
    return (s->config.auth_key[0] != '\0') || (s->config.n_users > 0);
}

/* Credential check shared by every authenticated request type (CONNECT-IP,
 * connect-tcp). Constant-time over the global PSK and ALL configured users
 * regardless of early match. Returns 0 and writes the matched identity
 * ("(global)" or the user name) into out_username on success; -1 on
 * failure. Does NOT touch conn state and does NOT log — the caller records
 * username/connected_at_us, logs, and sends the 403. Precondition: caller
 * has already determined auth is required (svr_auth_required); with no
 * credentials configured this always returns -1. Declared (non-static) in
 * mqvpn_server_internal.h for src/hybrid/tcp_egress.c. */
int
svr_auth_check(const mqvpn_server_t *s, const char *auth_token, size_t auth_token_len,
               char *out_username, size_t username_cap)
{
    int authed = 0;

    if (username_cap > 0) out_username[0] = '\0';

    if (auth_token) {
        if (s->config.auth_key[0] != '\0' &&
            mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                                  strlen(s->config.auth_key)) == 0) {
            authed = 1;
        }

        /* Always iterate all users to keep timing constant */
        for (int i = 0; i < s->config.n_users; i++) {
            const char *expected_key = s->config.user_keys[i];
            if (expected_key[0] == '\0') continue;
            authed |= (mqvpn_auth_ct_compare(auth_token, auth_token_len, expected_key,
                                             strlen(expected_key)) == 0);
        }
    }

    if (!authed) return -1;

    /* Record which user matched (second pass, not timing-sensitive) */
    if (s->config.auth_key[0] != '\0' &&
        mqvpn_auth_ct_compare(auth_token, auth_token_len, s->config.auth_key,
                              strlen(s->config.auth_key)) == 0) {
        snprintf(out_username, username_cap, "(global)");
    } else {
        for (int i = 0; i < s->config.n_users; i++) {
            const char *ek = s->config.user_keys[i];
            if (ek[0] != '\0' &&
                mqvpn_auth_ct_compare(auth_token, auth_token_len, ek, strlen(ek)) == 0) {
                snprintf(out_username, username_cap, "%s", s->config.user_names[i]);
                break;
            }
        }
    }

    return 0;
}

/* Why xqc_conn_reapply_settings refused: -XQC_ESTATE means a second path (or
 * datagram redundancy, which mqvpn never enables) blocks the swap. */
static const char *
svr_sched_refusal_reason(int xqc_rc)
{
    return xqc_rc == -XQC_ESTATE ? "paths" : "engine";
}

MQVPN_INTERNAL int
mqvpn_server_test_pool_used(const mqvpn_server_t *s, uint32_t off)
{
    return off <= MQVPN_ADDR_POOL_MAX ? s->pool.used[off] : 0;
}

/* Test-only: the dropped count of the session holding pool offset off (the
 * figure in its closing "server dgram summary" line), -1 without one. */
MQVPN_INTERNAL int64_t
mqvpn_server_test_dgram_dropped(const mqvpn_server_t *s, uint32_t off)
{
    if (off > MQVPN_ADDR_POOL_MAX || !s->sessions[off]) return -1;
    return (int64_t)s->sessions[off]->dgram_dropped_cnt;
}

MQVPN_INTERNAL int64_t
mqvpn_server_test_reorder_next_seq(mqvpn_server_t *s, uint32_t off, const uint8_t *pkt,
                                   size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn || !conn->reorder_tx) return -1;
    mqvpn_reorder_tx_peek_t peek = {0};
    size_t udp_mss =
        xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
    if (mqvpn_reorder_tx_peek(conn->reorder_tx, pkt, len, now_us(), (uint32_t)udp_mss,
                              &peek) != MQVPN_REORDER_TX_STAMP)
        return -1;
    uint8_t flags;
    uint64_t seq;
    mqvpn_reorder_wire_decode(peek.hdr, sizeof(peek.hdr), &flags, &seq);
    return (int64_t)seq;
}

MQVPN_INTERNAL const char *
mqvpn_server_test_sched_refusal_reason(int xqc_rc)
{
    return svr_sched_refusal_reason(xqc_rc);
}

/* Apply a client-requested scheduler to this connection (if allowed) and log
 * the outcome. The raw client value is never logged. Refusal never rejects
 * the connection; eff_sched stays what it was. */
static void
svr_negotiate_scheduler(mqvpn_server_t *s, svr_conn_t *conn,
                        const svr_req_headers_t *hdrs)
{
    int requested =
        hdrs->has_sched_hdr ? mqvpn_sched_from_name_n(hdrs->sched, hdrs->sched_len) : -1;
    mqvpn_sched_neg_t neg = mqvpn_sched_negotiate(
        s->config.allow_client_scheduler, mqvpn_sched_effective(s->config.scheduler),
        hdrs->has_sched_hdr, requested, conn->sched_swapped);
    if (neg == MQVPN_SCHED_NEG_NONE) return;

    const char *reason = mqvpn_sched_neg_reason(neg);
    const char *req_name =
        requested < 0 ? "(invalid)" : mqvpn_sched_to_name((mqvpn_scheduler_t)requested);
    if (neg == MQVPN_SCHED_NEG_APPLY) {
        xqc_conn_settings_t cs = {0};
        mqvpn_apply_scheduler(&cs, (mqvpn_scheduler_t)requested);
        xqc_int_t rc = xqc_conn_reapply_settings(xqc_h3_conn_get_xqc_conn(conn->h3_conn),
                                                 &cs, XQC_CONN_REAPPLY_SCHEDULER);
        if (rc == XQC_OK) {
            conn->eff_sched = (mqvpn_scheduler_t)requested;
            conn->sched_swapped = 1;
            LOG_I(s, "client requested scheduler %s: applied (user=%s)", req_name,
                  conn->username);
            return;
        }
        reason = svr_sched_refusal_reason(rc);
    }
    LOG_I(s, "client requested scheduler %s: not applied (%s), using %s (user=%s)",
          req_name, reason, mqvpn_sched_to_name(conn->eff_sched), conn->username);
}

/* CONNECT-IP request: header-phase handling (validate, auth, 200 response).
 * Returns 0 on success, -1 to reset the stream. */
static int
svr_connect_ip_on_request(mqvpn_server_t *s, svr_stream_t *stream,
                          xqc_h3_request_t *h3_request, const svr_req_headers_t *hdrs)
{
    if (!hdrs->has_scheme_https || !hdrs->has_valid_path || !hdrs->has_capsule_proto) {
        LOG_W(s,
              "rejecting CONNECT-IP: missing headers "
              "(scheme=%d path=%d capsule=%d)",
              hdrs->has_scheme_https, hdrs->has_valid_path, hdrs->has_capsule_proto);
        return -1;
    }

    if (svr_auth_required(s)) {
        char username[sizeof(stream->conn->username)];

        if (svr_auth_check(s, hdrs->auth_token, hdrs->auth_token_len, username,
                           sizeof(username)) != 0) {
            LOG_W(s, "authentication failed: invalid or missing PSK");
            svr_masque_send_403(h3_request);
            return -1;
        }

        stream->conn->connected_at_us = wall_us();
        snprintf(stream->conn->username, sizeof(stream->conn->username), "%s", username);

        LOG_I(s, "client authenticated successfully (user=%s)", stream->conn->username);
    }

    /* Re-establishment: the previous tunnel STREAM closed (cb_request_close
     * cleared tunnel_established) but the conn-scoped session — sessions[]
     * entry, pool address — is still registered. Per RFC 9484 §4.1 the tunnel
     * died with its stream, so release the stale session before establishing
     * the new one. Done after auth so an unauthenticated request cannot
     * mutate state, and before svr_masque_send_response so the conn's own
     * stale slot doesn't count against the max_clients check. The
     * live-tunnel case never reaches here (409 in cb_request_read). */
    svr_session_release(s, stream->conn);

    /* A reserved user's previous session (another connection) still holds the
     * address: take it over before the max_clients check, so a full server
     * does not turn the reconnect away. */
    uint32_t fixed_ip = svr_user_fixed_ip(s, stream->conn->username);
    if (fixed_ip) {
        struct in_addr fa = {.s_addr = fixed_ip};
        uint32_t off = mqvpn_addr_pool_offset(&s->pool, &fa);
        svr_conn_t *old = off ? s->sessions[off] : NULL;
        if (old && old != stream->conn) {
            char fstr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &fa, fstr, sizeof(fstr));
            LOG_I(s, "user %s reconnected: closing the previous session holding %s",
                  stream->conn->username, fstr);
            svr_evict_session(s, old);
        }
    }

    /* Re-provision the reorder engines for this tunnel generation (no-op on
     * first establishment — cb_h3_conn_create's engines are still in place;
     * after a release they were freed, so a re-establishment starts with
     * fresh sequence/flow state). Must run before svr_masque_send_response:
     * the mqvpn-reorder echo checks conn->reorder_rx. */
    svr_conn_reorder_engines_init(s, stream->conn);

    /* §19.3: reorder negotiation is scoped to the request that establishes
     * the tunnel. Applied here (not in header parsing) so a rejected
     * duplicate or unrelated request can never flip stamping on for a live
     * tunnel that did not negotiate it. */
    stream->conn->peer_reorder_supported = hdrs->has_reorder_hdr;

    /* The window is per tunnel generation (svr_session_release freed any old
     * one). On OOM the tunnel still comes up, without dedup and without the
     * echo; the client then lets copies through. */
    if (s->config.redundant_dedup && hdrs->has_dedup_hdr) {
        stream->conn->dedup_rx = mqvpn_dedup_rx_new();
        if (!stream->conn->dedup_rx)
            LOG_W(s, "dedup window alloc failed; continuing without dedup");
    }

    LOG_I(s, "Extended CONNECT for connect-ip received");
    if (svr_masque_send_response(h3_request, stream, hdrs) < 0) return -1;
    /* After the response: a request turned away (403, no address) sets up no
     * tunnel and logs nothing about reorder. */
    if (!hdrs->has_reorder_hdr && hdrs->has_other_reorder_value) {
        LOG_I(s, "client sent an unsupported mqvpn-reorder value; reorder is off "
                 "for this connection");
    }
    return 0;
}

/* Egress ACL policy snapshot for src/hybrid/tcp_egress.c (connect-tcp
 * destination check). Declared in mqvpn_server_internal.h. The v4 tunnel
 * subnet (tunnels[0]) is derived from the SAME address pool CONNECT-IP
 * address assignment uses (s->pool) — addr_pool.c enforces prefix_len in
 * [16,30] at init time, so mqvpn_cidr_premask below never hits a
 * pathological prefix from arbitrary (config-supplied) egress_allow/
 * egress_deny entries. tunnels[1] (v6) mirrors tunnels[0] from s->pool.base6/
 * prefix6, but ONLY when s->pool.has_v6 (i.e. Subnet6 was configured) —
 * left at family == 0 (the unset sentinel) otherwise. This gate is
 * load-bearing, not cosmetic: mqvpn_cidr_match ignores prefix_len when
 * family == 0, but a same-shaped {family=6, prefix_len=0} would be
 * indistinguishable from a real "::/0" entry and would match EVERY v6
 * address, silently denying all v6 egress for any server that never
 * configured Subnet6. */
void
svr_get_egress_policy(const mqvpn_server_t *s, const mqvpn_cidr_entry_t **allow,
                      int *n_allow, const mqvpn_cidr_entry_t **deny, int *n_deny,
                      mqvpn_cidr_entry_t tunnels[2])
{
    *allow = s->config.hybrid.egress_allow;
    *n_allow = s->config.hybrid.n_egress_allow;
    *deny = s->config.hybrid.egress_deny;
    *n_deny = s->config.hybrid.n_egress_deny;

    memset(&tunnels[0], 0, sizeof(tunnels[0]));
    tunnels[0].family = 4;
    tunnels[0].prefix_len = (uint8_t)s->pool.prefix_len;
    uint32_t net_hip = ntohl(s->pool.base.s_addr);
    tunnels[0].net[0] = (uint8_t)(net_hip >> 24);
    tunnels[0].net[1] = (uint8_t)(net_hip >> 16);
    tunnels[0].net[2] = (uint8_t)(net_hip >> 8);
    tunnels[0].net[3] = (uint8_t)(net_hip);
    mqvpn_cidr_premask(tunnels[0].net, tunnels[0].prefix_len);

    memset(&tunnels[1], 0, sizeof(tunnels[1]));
    if (s->pool.has_v6) {
        tunnels[1].family = 6;
        tunnels[1].prefix_len = (uint8_t)s->pool.prefix6;
        memcpy(tunnels[1].net, s->pool.base6.s6_addr, 16);
        mqvpn_cidr_premask(tunnels[1].net, tunnels[1].prefix_len);
    }
    /* else: family stays 0 (memset above) — the unset sentinel, NOT a
     * {family=6, prefix_len=0} "match everything" shape. See the has_v6
     * gate rationale in this function's docstring. */
}

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
/* ---- connect()/relay boundary accessors for src/hybrid/tcp_egress.c ----
 * See the docstring block in mqvpn_server_internal.h for why each of these
 * exists as its own narrow function. */

void **
svr_stream_tcp_egress_flow_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    return st ? &st->tcp_egress_flow : NULL;
}

int *
svr_conn_tcp_flow_count_ptr(void *stream)
{
    svr_stream_t *st = (svr_stream_t *)stream;
    if (!st || !st->conn) return NULL;
    return &st->conn->tcp_flow_count;
}

void
svr_get_tcp_egress_ctx(mqvpn_server_t *s, svr_tcp_egress_srv_ctx_t *out)
{
    out->flow_list_head = &s->tcp_egress_flow_list_head;
    out->global_fd_count = &s->tcp_egress_global_fd_count;
    out->flows_total_opened = &s->tcp_egress_flows_total_opened;
    out->flows_rejected_cap = &s->tcp_egress_flows_rejected_cap;
    out->tcp_max_flows = s->config.hybrid.tcp_max_flows;
    out->tcp_connect_timeout_sec = s->config.hybrid.tcp_connect_timeout_sec;
    out->tcp_idle_timeout_sec = s->config.hybrid.tcp_idle_timeout_sec;
    out->global_fd_budget = s->egress_fd_budget; /* frozen at server_new */
}

int
svr_egress_fd_register(mqvpn_server_t *s, int fd, int want_read, int want_write,
                       void *fd_ctx)
{
    if (!s->cbs.egress_fd_register) return -1;
    s->cbs.egress_fd_register(fd, want_read, want_write, fd_ctx, s->user_ctx);
    return 0;
}

int
svr_egress_fd_register_is_set(mqvpn_server_t *s)
{
    return s->cbs.egress_fd_register != NULL;
}

void
svr_egress_fd_unregister(mqvpn_server_t *s, int fd)
{
    if (s->cbs.egress_fd_unregister) s->cbs.egress_fd_unregister(fd, s->user_ctx);
}

int
svr_egress_dst_is_local(mqvpn_server_t *s, uint8_t family, const uint8_t addr[16])
{
    if (!s->cbs.egress_dst_is_local) return 0;
    struct sockaddr_storage dst;
    memset(&dst, 0, sizeof(dst));
    socklen_t len;
    if (family == 6) {
        struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)&dst;
        d6->sin6_family = AF_INET6;
        memcpy(&d6->sin6_addr, addr, 16);
        len = sizeof(*d6);
    } else {
        struct sockaddr_in *d4 = (struct sockaddr_in *)&dst;
        d4->sin_family = AF_INET;
        memcpy(&d4->sin_addr, addr, 4);
        len = sizeof(*d4);
    }
    return s->cbs.egress_dst_is_local((struct sockaddr *)&dst, len, s->user_ctx);
}

uint64_t
svr_now_us(void)
{
    return now_us();
}

/* Formats once locally, then hands the finished string to server_log as a
 * literal "%s" argument — reuses server_log's null/level-gate and cbs.log
 * dispatch instead of duplicating them here (server_log can't take a
 * va_list, so a one-shot vsnprintf is the only way to bridge `...`). */
void
svr_log(mqvpn_server_t *s, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!s->cbs.log || level < s->log_level) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    server_log(s, level, "%s", buf);
}
#endif /* MQVPN_HYBRID_TCP_EGRESS_ENABLED */

/* Compiled unconditionally — NOT part of the egress helper block above:
 * mqvpn_server_destroy calls this on every platform (the deferred-flush
 * batching is a UDP-GSO concern, independent of the Linux-only TCP egress;
 * defining it under MQVPN_HYBRID_TCP_EGRESS_ENABLED broke the Darwin link). */
void
svr_flush_deferred_sends(mqvpn_server_t *s)
{
    /* Gated on tx_batch so pre-deferral behavior is untouched: without the
     * batch callback every send already flushed at accept time and there is
     * nothing to push out. Contract (re-entrancy no-op, may destroy flows)
     * documented at the declaration in mqvpn_server_internal.h. */
    if (s->tx_batch && s->engine) xqc_engine_main_logic(s->engine);
}

/* Public udp_tx_* view: the shared transport's cumulative snapshot. */
static void
svr_tx_totals(const mqvpn_server_t *s, uint64_t *sends, uint64_t *datagrams)
{
    /* A failing get_stats may have scribbled on the buffer: consume the
     * snapshot only on MQVPN_OK, otherwise report zeros. */
    mqvpn_transport_stats_t st = {0}, tmp = {0};
    if (s->tops.get_stats && s->tops.get_stats(s->transport_ctx, &tmp) == MQVPN_OK)
        st = tmp;
    *sends = st.tx_sends;
    *datagrams = st.tx_datagrams;
}

/* Field-guarded prefix copy of a caller's ops table: an optional function
 * pointer is taken only when the caller's struct_size covers it whole, so a
 * struct_size ending partway through a field can never yield a garbage
 * non-NULL pointer (a byte-wise memcpy of a prefix could). `send` presence
 * is validated by the caller. */
static void
svr_copy_transport_ops(mqvpn_server_transport_ops_t *dst,
                       const mqvpn_server_transport_ops_t *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->struct_size = sizeof(*dst);
    dst->send = src->send;
#define SVR_OPS_HAS(f) \
    (src->struct_size >= offsetof(mqvpn_server_transport_ops_t, f) + sizeof(src->f))
    if (SVR_OPS_HAS(release_scope)) dst->release_scope = src->release_scope;
    if (SVR_OPS_HAS(get_stats)) dst->get_stats = src->get_stats;
    if (SVR_OPS_HAS(release)) dst->release = src->release;
#undef SVR_OPS_HAS
}

/* CONNECT-IP stream body: capsule reassembly + ADDRESS_REQUEST handling. */
static int
svr_connect_ip_on_body(mqvpn_server_t *s, svr_stream_t *stream,
                       xqc_h3_request_t *h3_request)
{
    unsigned char fin = 0;
    unsigned char buf[4096];
    ssize_t n;
    do {
        n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin);
        if (n <= 0) break;

        size_t need = stream->capsule_len + (size_t)n;
        if (need > MAX_CAPSULE_BUF) {
            LOG_E(s, "server capsule buffer overflow");
            break;
        }
        if (need > stream->capsule_cap) {
            size_t new_cap = stream->capsule_cap ? stream->capsule_cap * 2 : 4096;
            while (new_cap < need) {
                if (new_cap > SIZE_MAX / 2) {
                    new_cap = need;
                    break;
                }
                new_cap *= 2;
            }
            uint8_t *nb = realloc(stream->capsule_buf, new_cap);
            if (!nb) break;
            stream->capsule_buf = nb;
            stream->capsule_cap = new_cap;
        }
        memcpy(stream->capsule_buf + stream->capsule_len, buf, (size_t)n);
        stream->capsule_len += (size_t)n;

        while (stream->capsule_len > 0) {
            uint64_t cap_type;
            const uint8_t *cap_payload;
            size_t cap_len, consumed;
            xqc_int_t xr =
                xqc_h3_ext_capsule_decode(stream->capsule_buf, stream->capsule_len,
                                          &cap_type, &cap_payload, &cap_len, &consumed);
            if (xr != XQC_OK) break;

            if (cap_type == XQC_H3_CAPSULE_ADDRESS_REQUEST && stream->conn &&
                stream->conn->tunnel_established) {
                uint64_t req_id;
                uint8_t ip_ver, ip_addr[16], prefix;
                size_t ip_len = 16, aa_consumed;
                xr = xqc_h3_ext_connectip_parse_address_assign(
                    cap_payload, cap_len, &req_id, &ip_ver, ip_addr, &ip_len, &prefix,
                    &aa_consumed);
                if (xr == XQC_OK && req_id != 0) {
                    LOG_I(s, "ADDRESS_REQUEST: req_id=%" PRIu64 " ipv%d", req_id, ip_ver);
                    uint8_t resp_payload[64];
                    size_t resp_written = 0;
                    uint8_t resp_ip[4];
                    memcpy(resp_ip, &stream->conn->assigned_ip.s_addr, 4);
                    xqc_h3_ext_connectip_build_address_request(
                        resp_payload, sizeof(resp_payload), &resp_written, req_id, 4,
                        resp_ip, 32);
                    uint8_t cap_buf[128];
                    size_t cap_w = 0;
                    xqc_h3_ext_capsule_encode(cap_buf, sizeof(cap_buf), &cap_w,
                                              XQC_H3_CAPSULE_ADDRESS_ASSIGN, resp_payload,
                                              resp_written);
                    xqc_h3_request_send_body(h3_request, cap_buf, cap_w, 0);
                }
            }

            if (consumed < stream->capsule_len)
                memmove(stream->capsule_buf, stream->capsule_buf + consumed,
                        stream->capsule_len - consumed);
            stream->capsule_len -= consumed;
        }
    } while (1);

    return 0;
}

/*
 * cb_request_read — xquic H3 request read callback for MASQUE streams.
 *
 * Parses request headers, tags the stream's role, and dispatches to the
 * role's handlers (header phase and body phase).
 */
static int
cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                void *strm_user_data)
{
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    mqvpn_server_t *s = stream->conn->server;
    unsigned char fin = 0;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (!headers) return -1;

        svr_req_headers_t hdrs;
        svr_parse_request_headers(s, headers, &hdrs);

        if (hdrs.is_connect && hdrs.is_connect_ip) {
            /* Reject a concurrent CONNECT-IP request while this connection's
             * tunnel is live. mqvpn binds one live tunnel (one pool address,
             * one sessions[] slot) per H3 connection; accepting a duplicate
             * would re-run mqvpn_addr_pool_alloc, overwrite conn->assigned_ip,
             * and register a second sessions[] entry for the same conn — the
             * first entry then dangles after cb_h3_conn_close releases only
             * the current address (heap UAF + addr-pool leak + n_sessions
             * drift). Do NOT tag SVR_STREAM_ROLE_CONNECT_IP for the rejected
             * stream — its close must not clear the live tunnel's
             * tunnel_established flag (see cb_request_close). Send 409 and
             * keep the connection (and the existing tunnel) alive.
             *
             * A CONNECT-IP request whose previous tunnel STREAM already
             * closed (tunnel_established=0, session still registered) is NOT
             * rejected here: RFC 9484 §4.1 ties tunnel lifetime to the
             * request stream, so that is a legitimate re-establishment —
             * svr_connect_ip_on_request releases the stale session after
             * auth and proceeds. */
            if (stream->conn && stream->conn->tunnel_established) {
                LOG_W(s, "rejecting duplicate CONNECT-IP: connection already has "
                         "a tunnel");
                svr_masque_send_409(h3_request);
                return 0;
            }
            /* Role is tagged even though the handler may still fail with -1
             * (stream reset); harmless — a reset stream's role is never
             * consulted again. */
            stream->role = SVR_STREAM_ROLE_CONNECT_IP;
            return svr_connect_ip_on_request(s, stream, h3_request, &hdrs);
        }
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        /* [Hybrid] Enabled is a client+server kill switch (docs/control-api.md),
         * default false, and IS parsed into config.hybrid.enabled (config.c
         * CFG_BOOL(SEC_HYBRID, "Enabled", ...)). Gating on the compile flag
         * alone means a hybrid-compiled server with Enabled=false still
         * serves egress — require the runtime flag too. A disabled feature
         * is treated exactly like an unrecognized protocol: fall through to
         * the 501 below rather than a dedicated status, since the server
         * offers no such capability right now. */
        if (hdrs.is_connect && hdrs.protocol_len == 9 &&
            memcmp(hdrs.protocol, "mqvpn-tcp", 9) == 0 && s->config.hybrid.enabled) {
            stream->role = SVR_STREAM_ROLE_CONNECT_TCP;
            return svr_tcp_egress_on_request(s, stream, h3_request, &hdrs);
        }
#endif
        /* Unrecognized request: explicit 501, replacing the historical
         * silent fall-through. Role stays UNKNOWN — no body is expected. */
        svr_masque_send_501(h3_request);
        return 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* READ_BODY is the common case; READ_EMPTY_FIN is the OTHER real wire
     * shape for a downlink close (third_party/xquic src/http3/xqc_h3_request.c
     * xqc_h3_request_on_recv_empty_fin): fired standalone, WITHOUT READ_BODY,
     * when a bodiless FIN STREAM frame arrives while the request's read_flag
     * is back to NULL (no header/body notify still pending application
     * consumption — see that function's own guard). Missing this notify
     * would mean a peer that FINs on an idle/fully-drained stream never gets
     * its downlink half-close observed, so shutdown(fd, SHUT_WR) is never
     * issued and a peer waiting for EOF hangs. Mirrors the client's handling
     * at mqvpn_client.c cb_request_read (CLI_STREAM_ROLE_CONNECT_TCP case).
     * svr_tcp_egress_on_body/svr_tcp_egress_drain_body correctly report this
     * as n==0 && *fin==1 either way, so one handler covers both notify
     * shapes; this is scoped to CONNECT_TCP only — CONNECT_IP and UNKNOWN
     * are unaffected and still route through the switch below. */
    if (stream->role == SVR_STREAM_ROLE_CONNECT_TCP &&
        (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))) {
        return svr_tcp_egress_on_body(s, stream, h3_request);
    }
#endif

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        switch (stream->role) {
        case SVR_STREAM_ROLE_CONNECT_IP:
            return svr_connect_ip_on_body(s, stream, h3_request);
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
        case SVR_STREAM_ROLE_CONNECT_TCP:
            /* Handled above in the CONNECT_TCP-scoped block
             * (READ_BODY | READ_EMPTY_FIN); unreachable here, listed only
             * to satisfy -Wswitch. */
            return 0;
#endif
        case SVR_STREAM_ROLE_UNKNOWN: {
            /* 501 already sent at header time. Drain and discard any body
             * so it doesn't sit in xquic's recv buffers until flow control
             * stalls. */
            unsigned char drain[4096];
            while (xqc_h3_request_recv_body(h3_request, drain, sizeof(drain), &fin) > 0) {
            }
            return 0;
        }
        }
        return 0;
    }

    return 0;
}

static int
cb_request_write(xqc_h3_request_t *h3_request, void *strm_user_data)
{
    (void)h3_request;
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn) {
        svr_tcp_egress_on_h3_writable(stream->conn->server, stream);
    }
#else
    (void)stream;
#endif
    return 0;
}

/* Peer sent RESET_STREAM — xquic is already tearing this
 * request down (verified against the vendored source, same citation trail
 * as mqvpn_client.c's cb_request_closing_notify: this notify fires ONLY on
 * RESET_STREAM frame reception, never on STOP_SENDING alone or on a clean
 * bidi-FIN completion). CONNECT-IP has no per-flow teardown concept of its
 * own (its close is handled via cb_request_close/h3_conn_close_notify), so
 * only the connect-tcp branch does anything here — reuses the EXISTING
 * svr_tcp_egress_flow_destroy funnel (the same one cb_request_close below
 * already calls for the connect-timeout/synchronous-failure paths): the
 * `stream->tcp_egress_flow` guard is what makes this idempotent against a
 * flow that already went through a different teardown (svr_tcp_egress_
 * flow_destroy NULLs it), so whichever of this callback or
 * cb_request_close reaches the flow first destroys it and the other is a
 * no-op. (void)err: the flow is dead either way, no err-code-specific
 * handling needed. */
static void
cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err,
                          void *strm_user_data)
{
    (void)h3_request;
    (void)err;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_stream_t *stream = (svr_stream_t *)strm_user_data;
    if (stream && stream->role == SVR_STREAM_ROLE_CONNECT_TCP && stream->conn &&
        stream->tcp_egress_flow) {
        svr_tcp_egress_flow_destroy(stream->conn->server, stream->tcp_egress_flow);
    }
#else
    (void)strm_user_data;
#endif
}

/* ================================================================
 *  Datagram callbacks
 * ================================================================ */

/*
 * forward_inner_ip — post-process one de-stamped inner IP packet received from a
 * client and hand it to TUN. Shared by the RAW dispatch in cb_dgram_read AND the
 * reorder RX deliver() callback so reordered packets get IDENTICAL handling.
 *
 * Unlike the client helper, the server ADDITIONALLY validates the inner source
 * address against the session's assigned IP (anti-spoof), and its rate-limited
 * ICMP Time-Exceeded goes back to the client via the datagram path (the
 * client's goes to its own TUN). The order is: src validation → TTL/ICMP (§5).
 * `pkt[0..len)` is the bare inner IP packet (no reorder header).
 */
static void
forward_inner_ip(svr_conn_t *conn, const uint8_t *pkt, size_t len)
{
    mqvpn_server_t *s = conn->server;
    if (len < 1) return;

    uint8_t ip_ver = pkt[0] >> 4;
    if (len > PACKET_BUF_SIZE) return;

    if (ip_ver == 4) {
        if (len < 20) return;
        if (memcmp(pkt + 12, &conn->assigned_ip.s_addr, 4) != 0) {
            /* Rate-limited: a modified client can send these at packet rate. */
            conn->src_mismatch_cnt++;
            if ((conn->src_mismatch_cnt % 1024) == 1) {
                LOG_W(s, "dropping packet: src IP mismatch (dropped=%" PRIu64 ")",
                      conn->src_mismatch_cnt);
            }
            return;
        }
        if (pkt[8] <= 1) {
            if (svr_send_icmp(s, send_icmp_via_datagram, conn, 4, 11, 0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded to client");
            return;
        }
    } else if (ip_ver == 6) {
        if (len < 40) return;
        if (!conn->has_v6 || memcmp(pkt + 8, &conn->assigned_ip6, 16) != 0) {
            conn->src_mismatch_cnt++;
            if ((conn->src_mismatch_cnt % 1024) == 1) {
                LOG_W(s, "dropping IPv6 packet: src IP mismatch (dropped=%" PRIu64 ")",
                      conn->src_mismatch_cnt);
            }
            return;
        }
        if (pkt[7] <= 1) {
            if (svr_send_icmp(s, send_icmp_via_datagram, conn, 6, 3, 0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded to client");
            return;
        }
    } else {
        return;
    }

    /* The TTL / hop limit is decremented in a copy: pkt is xquic's buffer. */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *fwd_pkt = len <= sizeof(stack_buf) ? stack_buf : malloc(len);
    if (!fwd_pkt) return;
    memcpy(fwd_pkt, pkt, len);
    mqvpn_ip_dec_ttl(fwd_pkt, ip_ver);

    s->bytes_rx += len;
    s->dgram_recv++;
    s->cbs.tun_output(fwd_pkt, len, s->user_ctx);
    if (fwd_pkt != stack_buf) free(fwd_pkt);
}

/* Reorder RX deliver() trampoline: routes in-order packets from the reorder
 * engine through the same forward_inner_ip post-processing. */
static void
svr_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx)
{
    forward_inner_ip((svr_conn_t *)ctx, pkt, len);
}

static void
cb_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t data_len, void *user_data,
              uint64_t ts)
{
    (void)h3_conn;
    (void)ts;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (!conn || !conn->tunnel_established) return;
    mqvpn_server_t *s = conn->server;

    uint64_t qsid = 0, ctx_id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    xqc_int_t xret = xqc_h3_ext_masque_unframe_udp((const uint8_t *)data, data_len, &qsid,
                                                   &ctx_id, &payload, &payload_len);
    if (xret != XQC_OK) return;

    /* RFC 9297 §2.1: HTTP Datagrams are associated with a request stream via
     * the quarter stream ID. Accept only datagrams belonging to the CURRENT
     * tunnel stream — this is also the tunnel-generation fence: a late
     * datagram from a previous tunnel on this connection (closed stream,
     * possibly a re-assigned inner address) must not be delivered into the
     * new tunnel. */
    if (qsid != conn->masque_stream_id / 4) {
        LOG_D(s, "dgram: qsid %" PRIu64 " is not the tunnel stream; dropping", qsid);
        return;
    }
    switch (ctx_id) {
    case MQVPN_CTX_IP: {
        uint8_t ver = payload_len ? (uint8_t)(payload[0] >> 4) : 0;
        if (ver != 4 && ver != 6) {
            LOG_D(s, "dgram: context 0 payload is not an IP packet; dropping");
            return;
        }
        forward_inner_ip(conn, payload, payload_len);
        return;
    }
    case MQVPN_CTX_REORDER:
        /* the engine exists whenever the server has Reorder on; only the
         * client's advertisement registers the context */
        if (!conn->reorder_rx || !conn->peer_reorder_supported) {
            LOG_D(s, "dgram: reorder context not registered; dropping");
            return;
        }
        mqvpn_reorder_rx_on_packet(conn->reorder_rx, payload, payload_len, now_us());
        return;
    case MQVPN_CTX_DEDUP: {
        if (!conn->dedup_rx) {
            LOG_D(s, "dgram: dedup context not registered; dropping");
            return;
        }
        if (payload_len <= MQVPN_DEDUP_HDR_LEN) return;
        switch (mqvpn_dedup_rx_check(conn->dedup_rx, mqvpn_dedup_get_seq(payload))) {
        case MQVPN_DEDUP_PASS:
            forward_inner_ip(conn, payload + MQVPN_DEDUP_HDR_LEN,
                             payload_len - MQVPN_DEDUP_HDR_LEN);
            break;
        case MQVPN_DEDUP_DUP: conn->dedup_dropped_cnt++; break;
        case MQVPN_DEDUP_TOO_OLD: conn->dedup_too_old_cnt++; break;
        }
        return;
    }
    default: LOG_D(s, "dgram: unknown context ID %" PRIu64 "; dropping", ctx_id); return;
    }
}

MQVPN_INTERNAL int
mqvpn_server_test_dgram_read(mqvpn_server_t *s, uint32_t off, uint64_t ctx_id,
                             const uint8_t *payload, size_t len)
{
    svr_conn_t *conn = off <= MQVPN_ADDR_POOL_MAX ? s->sessions[off] : NULL;
    if (!conn) return -1;
    uint8_t frame[2048];
    size_t fw = 0;
    if (xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &fw, conn->masque_stream_id,
                                    ctx_id, payload, len) != XQC_OK)
        return -1;
    cb_dgram_read(NULL, frame, fw, conn, 0);
    return 0;
}

static int
svr_fq_send(void *ctx, uint32_t flow_hash, size_t stamp_off, uint8_t *frame, size_t len)
{
    svr_conn_t *conn = ctx;
    uint64_t dgram_id;
    uint8_t *out = frame;
    mqvpn_rgate_verdict_t rv = MQVPN_RGATE_RAW;
    mqvpn_reorder_tx_peek_t peek = {0};
    uint32_t gen = conn->session_gen;
    if (stamp_off) {
        size_t udp_mss = 0;
        if (conn->dgram_mss > 0)
            udp_mss = xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id,
                                                MQVPN_CTX_IP);
        rv = mqvpn_rgate_restamp(conn->reorder_tx, conn->peer_reorder_supported,
                                 conn->server->config.reorder.mode, frame, len, stamp_off,
                                 now_us(), (uint32_t)udp_mss, &peek, &out, &len);
        if (rv != MQVPN_RGATE_STAMP && rv != MQVPN_RGATE_RAW) return -1;
    }
    xqc_conn_set_dgram_flow_hash(xqc_h3_conn_get_xqc_conn(conn->h3_conn), flow_hash);
    xqc_int_t xret = xqc_h3_ext_datagram_send(conn->h3_conn, out, len, &dgram_id,
                                              mqvpn_dgram_qos_level(conn->eff_sched));
    if (xret == -XQC_EAGAIN) {
        if (out != frame) mqvpn_rgate_unmove(frame, stamp_off);
        return MQVPN_DGRAM_FQ_AGAIN;
    }
    if (xret < 0) {
        LOG_D(conn->server, "queued datagram send failed: xret=%d", xret);
        return -1;
    }
    if (rv == MQVPN_RGATE_STAMP && conn->session_gen == gen)
        mqvpn_reorder_tx_commit(conn->reorder_tx, &peek, now_us());
    conn->server->dgram_sent++;
    return 0;
}

/* Adds the packets the queue dropped since the last call (queue full, or a
 * queued send that failed) to the session's dropped count. */
static void
svr_fq_count_drops(svr_conn_t *conn)
{
    if (!conn->dgram_fq) return;
    uint64_t dropped = mqvpn_dgram_fq_dropped(conn->dgram_fq);
    uint64_t n = dropped - conn->dgram_fq_dropped_counted;
    conn->dgram_dropped_cnt += n;
    conn->server->tun_drop_cnt += n;
    conn->dgram_fq_dropped_counted = dropped;
}

static void
svr_fq_drain(svr_conn_t *conn)
{
    if (!conn->dgram_fq || mqvpn_dgram_fq_empty(conn->dgram_fq)) return;
    mqvpn_dgram_fq_drain(conn->dgram_fq, svr_fq_send, conn);
    svr_fq_count_drops(conn);
}

static void
cb_dgram_write(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (conn) svr_fq_drain(conn);
}

static void
cb_dgram_acked(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    (void)id;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (conn) {
        conn->dgram_acked_cnt++;
        conn->server->dgram_acked++;
    }
}

static int
cb_dgram_lost(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    svr_conn_t *conn = (svr_conn_t *)ud;
    if (!conn) return 0;
    mqvpn_server_t *s = conn->server;
    conn->dgram_lost_cnt++;
    conn->server->dgram_lost++;
    if ((conn->dgram_lost_cnt % 256) == 0) {
        LOG_W(s,
              "datagram loss: lost=%" PRIu64 " acked=%" PRIu64 " (last_dgram_id=%" PRIu64
              ")",
              conn->dgram_lost_cnt, conn->dgram_acked_cnt, id);
        svr_log_conn_stats(s, "server loss checkpoint", &conn->cid);
    }
    return 0;
}

static void
cb_dgram_mss_updated(xqc_h3_conn_t *h3_conn, size_t mss, void *user_data)
{
    (void)h3_conn;
    svr_conn_t *conn = (svr_conn_t *)user_data;
    if (conn) conn->dgram_mss = mss;
    if (conn) LOG_I(conn->server, "datagram MSS updated: %zu", mss);
}

/* ================================================================
 *  Public API — Lifecycle
 * ================================================================ */

mqvpn_server_t *
mqvpn_server_new(const mqvpn_config_t *cfg, const mqvpn_server_callbacks_t *cbs,
                 void *user_ctx)
{
    if (!cfg || !cbs) return NULL;
    if (cbs->abi_version != MQVPN_CALLBACKS_ABI_VERSION) return NULL;
    if (!cbs->tun_output || !cbs->tunnel_config_ready) return NULL;

    mqvpn_server_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;

    memcpy(&s->config, cfg, sizeof(*cfg));
    s->auth_required = svr_has_credential(s);
    /* Clamp to the caller's struct_size: a platform built against an older
     * (shorter) callbacks struct must not be over-read — appended fields
     * stay NULL (s is calloc'd), which is the "callback unset" state. */
    size_t cbs_size = (cbs->struct_size && cbs->struct_size < sizeof(*cbs))
                          ? cbs->struct_size
                          : sizeof(*cbs);
    memcpy(&s->cbs, cbs, cbs_size);
    s->user_ctx = user_ctx; // lgtm[cpp/stack-address-escape]
    s->log_level = cfg->log_level;
    s->max_clients = cfg->max_clients;
    mqvpn_ptb_bucket_init(&s->ptb_bucket);
    mqvpn_ptb_bucket_init(&s->err_bucket);
    s->boot_us = now_us();
    /* Sanitize the [Hybrid] block at its consumer (validate-at-consumer
     * pattern — same as mqvpn_reorder_config_validate run by
     * mqvpn_reorder_rx_new): the INI/JSON loaders store raw scalars (CFG_U32
     * accepts 0) and only the PUBLIC setters range-check, so a file config
     * with e.g. TcpMaxGlobalFlows = 0 would otherwise freeze the egress fd
     * budget at 0 below and silently 503 every connect-tcp request.
     * PER-FIELD reset (mqvpn_hybrid_config_sanitize), never a whole-block
     * default reset: that would silently drop the operator's EgressDeny/
     * EgressAllow policy over an unrelated scalar typo — fail-open. Warned
     * per field, matching the loaders' own per-key warn-and-ignore
     * convention; never a hard server-start failure. */
    {
        const char *bad_fields[8];
        int n_bad = mqvpn_hybrid_config_sanitize(&s->config.hybrid, bad_fields, 8);
        for (int i = 0; i < n_bad && i < 8; i++)
            LOG_W(s, "invalid [Hybrid] %s; using default", bad_fields[i]);
    }
    /* s->config was already populated by the memcpy above (and its hybrid
     * scalars possibly sanitized just above) — the budget computation MUST
     * read the applied config, not `cfg` directly, so a future refactor that
     * changes what memcpy copies can't silently desync the two. */
    s->egress_fd_budget =
        svr_compute_egress_fd_budget(s->config.hybrid.tcp_max_global_flows);

    /* Initialize address pool */
    if (cfg->subnet[0] == '\0') {
        LOG_E(s, "subnet not configured");
        goto cleanup;
    }
    if (mqvpn_addr_pool_init(&s->pool, cfg->subnet) < 0) {
        LOG_E(s, "failed to init address pool: %s", cfg->subnet);
        goto cleanup;
    }
    if (cfg->subnet6[0] != '\0') {
        if (mqvpn_addr_pool_init6(&s->pool, cfg->subnet6) < 0) {
            LOG_E(s, "failed to init IPv6 pool: %s", cfg->subnet6);
            goto cleanup;
        }
    }

    for (int i = 0; i < s->config.n_users; i++) {
        if (!s->config.user_ip4[i]) continue;
        struct in_addr ua = {.s_addr = s->config.user_ip4[i]};
        if (mqvpn_addr_pool_reserve(&s->pool, &ua) < 0) {
            char ustr[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ua, ustr, sizeof(ustr));
            LOG_E(s, "user %s: fixed IP %s is not a free client address of %s",
                  s->config.user_names[i], ustr, cfg->subnet);
            goto cleanup;
        }
    }
    svr_warn_shared_keys(s);

    /* Startup advisory, not a refusal: a pool wider than /24 is legal
     * (addr_pool.c allows prefix_len in [16,30]) and plenty of deployments
     * never use intra-VPN client-to-client TCP. But the client widens its
     * assigned /32 to /24 for the tunnel-subnet RAW gate, and the server's
     * egress ACL denies the full pool subnet, so two clients outside a
     * shared /24 within a wider pool get their hybrid TCP-lane traffic
     * silently, permanently RST'd. Warn once at startup so operators with a
     * wide pool + hybrid enabled know to either narrow the pool to /24 (or
     * smaller) or add an explicit EgressAllow for the pool subnet. */
    if (s->config.hybrid.enabled && s->pool.prefix_len < 24) {
        LOG_W(s,
              "hybrid TCP-lane: pool subnet is wider than /24 (prefix_len=%u) — "
              "client-to-client TCP between clients outside a shared /24 will be "
              "denied by the egress ACL; use a /24-or-narrower pool or add an "
              "EgressAllow entry",
              (unsigned)s->pool.prefix_len);
    }

    /* ── xquic engine setup ── */
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.private_key_file = cfg->tls_key[0] ? (char *)cfg->tls_key : NULL;
    engine_ssl.cert_file = cfg->tls_cert[0] ? (char *)cfg->tls_cert : NULL;
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cb_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cb_xqc_log_write,
                .xqc_log_write_stat = cb_xqc_log_write,
            },
        /* the clock of the receive times handed to
         * xqc_engine_packet_process(): now_us() */
        .monotonic_ts = mqvpn_xqc_clock_now,
    };

    xqc_transport_callbacks_t tcbs = {
        .server_accept = cb_accept,
        .server_refuse = cb_refuse,
        .write_socket = cb_write_socket,
        .write_socket_ex = cb_write_socket_ex,
        .stateless_reset = cb_stateless_reset,
        .conn_send_packet_before_accept = cb_write_before_accept,
        .path_created_notify = cb_path_created,
        .path_removed_notify = cb_path_removed,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_SERVER) < 0) goto cleanup;
    xconfig.cfg_log_level = mqvpn_xqc_log_level(cfg->log_level);
    if (mqvpn_engine_keys_set_server(&xconfig, cfg->tls_key) != 0) {
        LOG_E(s, "cannot make the engine keys from the TLS key file '%s'", cfg->tls_key);
        goto cleanup;
    }

#if defined(__linux__)
    /* `cfg` is mqvpn_server_new's own parameter, holding the same udp_gso
     * value as s->config.udp_gso (memcpy'd above; never touched by the
     * [Hybrid]-only sanitize pass). tx_batch is recorded rather than
     * re-derived (see the client): the cs_input below feeds this same flag
     * to conn_settings.defer_send_flush, so the deferred flush cannot
     * outlive the batch callback it exists to fill. The GSO capability
     * probe and its "udp-gso: " marker are the POSIX bind's job. xquic
     * requires XQC_CONN_FLAG_SERVER_ACCEPT for batch sends on server conns,
     * so pre-accept traffic (cb_write_before_accept) keeps using
     * conn_send_packet_before_accept with scope 0. */
    if (mqvpn_tx_batch_register(cfg->udp_gso, cb_write_mmsg_ex, &tcbs, &xconfig))
        s->tx_batch = 1;
#endif

    /* xquic's clock is process-wide (see mqvpn_clock.c): refused while a
     * client of this process runs on an injected clock */
    if (mqvpn_xqc_clock_acquire(NULL, NULL) != 0) {
        LOG_E(s, "a client of this process runs on a different clock (xquic's "
                 "clock is process-wide)");
        goto cleanup;
    }
    s->xqc_clock_held = 1;
    s->engine = xqc_engine_create(XQC_ENGINE_SERVER, &xconfig, &engine_ssl, &engine_cbs,
                                  &tcbs, s);
    if (!s->engine) goto cleanup;

        /* Connection settings — see src/mqvpn_conn_settings.c for the full body. */
#if !defined(XQC_ENABLE_FEC) || !defined(XQC_ENABLE_XOR)
    if (cfg->scheduler == MQVPN_SCHED_BACKUP_FEC) {
        LOG_W(s, "backup_fec scheduler requested but library built without FEC "
                 "support (XQC_ENABLE_FEC/XQC_ENABLE_XOR); downgrading to minrtt");
    }
#endif
    xqc_conn_settings_t conn_settings;
    mqvpn_conn_settings_input_t cs_input = {
        .is_server = true,
        .enable_multipath = true, /* server: always on, see mqvpn_conn_settings.c */
        .scheduler = cfg->scheduler,
        .cc = cfg->cc,
        .init_max_path_id = cfg->init_max_path_id,
        .path_mtu = cfg->path_mtu,
        .pmtud = cfg->pmtud != 0,
        .reorder = cfg->reorder.mode != MQVPN_REORDER_OFF,
        /* recv_rate_bytes_per_sec: intentionally absent (=0) — client-only knob */
        .reinjection = cfg->reinjection,
        .reinj_srtt_factor_pct = cfg->reinj_srtt_factor_pct,
        .reinj_hard_deadline_ms = cfg->reinj_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = cfg->reinj_deadline_lower_bound_ms,
        /* set by the batched-send registration a few lines above; 0 on
         * non-Linux, where that block is compiled out entirely */
        .defer_send_flush = (s->tx_batch != 0),
        .disable_bbr2_fast_convergence = (s->config.bbr2_fast_convergence == 0),
        .disable_bbr2_rttvar_compensation = (s->config.bbr2_rttvar_compensation == 0),
    };
    mqvpn_build_conn_settings(&cs_input, &conn_settings);
    /* Read back from the built settings, so this is the flag set xquic is
     * handed (xqc_server_set_conn_settings copies cc_params whole). The
     * "bbr2 flags: " line is byte-identical on both endpoints. */
    if (conn_settings.cong_ctrl_callback.xqc_cong_ctl_init ==
        xqc_bbr2_cb.xqc_cong_ctl_init) {
        uint32_t f = conn_settings.cc_params.cc_optimization_flags;
        LOG_I(s, "bbr2 flags: fast_convergence=%s rttvar_compensation=%s",
              (f & XQC_BBR2_FLAG_FAST_CONVERGENCE) ? "on" : "off",
              (f & XQC_BBR2_FLAG_RTTVAR_COMPENSATION) ? "on" : "off");
    }
    xqc_server_set_conn_settings(s->engine, &conn_settings);

    if (cfg->reinjection == MQVPN_REINJ_DEADLINE) {
        /* Read back from the just-built conn_settings, not the raw config:
         * this reflects the 0->default fallback AND the lower<=hard clamp
         * applied in mqvpn_apply_reinjection(). */
        LOG_I(s,
              "reinjection enabled: mode=deadline factor_pct=%d hard_ms=%d lower_ms=%d",
              (int)(conn_settings.reinj_flexible_deadline_srtt_factor * 100 + 0.5),
              (int)(conn_settings.reinj_hard_deadline / 1000),
              (int)(conn_settings.reinj_deadline_lower_bound / 1000));
        if (!s->config.hybrid.enabled) {
            LOG_W(s, "reinjection mode=deadline protects only stream traffic; hybrid "
                     "lane is disabled, effect limited to control streams");
        }
    } else if (cfg->reinjection == MQVPN_REINJ_IDLE) {
        LOG_I(s, "reinjection enabled: mode=%s", mqvpn_reinj_to_name(cfg->reinjection));
    }

    /* H3 callbacks */
    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cb_h3_conn_create,
                .h3_conn_close_notify = cb_h3_conn_close,
                .h3_conn_handshake_finished = cb_h3_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_create_notify = cb_request_create,
                .h3_request_close_notify = cb_request_close,
                .h3_request_read_notify = cb_request_read,
                .h3_request_write_notify = cb_request_write,
                .h3_request_closing_notify = cb_request_closing_notify,
            },
        .h3_ext_dgram_cbs =
            {
                .dgram_read_notify = cb_dgram_read,
                .dgram_write_notify = cb_dgram_write,
                .dgram_acked_notify = cb_dgram_acked,
                .dgram_lost_notify = cb_dgram_lost,
                .dgram_mss_updated_notify = cb_dgram_mss_updated,
            },
    };
    if (xqc_h3_ctx_init(s->engine, &h3_cbs) != XQC_OK) goto cleanup;

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(s->engine, &h3s);

    return s;

cleanup:
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) mqvpn_xqc_clock_release();
    free(s);
    return NULL;
}

void
mqvpn_server_destroy(mqvpn_server_t *s)
{
    if (!s) return;

    /* Flush before the engine teardown when the deferred flush is engaged:
     * xqc_engine_destroy tears down queued connections without processing
     * them, so datagrams mqvpn_server_on_tun_packet already accepted would
     * be dropped. Best-effort, like the client side (see the comment in
     * mqvpn_client_disconnect): EAGAIN residue is still dropped below. */
    svr_flush_deferred_sends(s);

    /* Transmit-side offload summary; see the matching comment in
     * mqvpn_client_destroy — emitted after the flush above so a short run's
     * final deferred burst is counted, and the engine teardown below sends
     * nothing, so the totals are final here. */
    uint64_t tx_sends, tx_datagrams;
    svr_tx_totals(s, &tx_sends, &tx_datagrams);
    LOG_I(s, MQVPN_UDP_TX_LINE_FMT, tx_sends, tx_datagrams, s->config.udp_gso);

    /* Step 1: xqc_engine_destroy triggers h3_conn_close → session free */
    if (s->engine) {
        xqc_engine_destroy(s->engine);
        s->engine = NULL;
    }
    if (s->xqc_clock_held) {
        mqvpn_xqc_clock_release();
        s->xqc_clock_held = 0;
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Step 2: Defensive sweep — destroy any egress flows not torn down by
     * the request-closing notify during the engine destroy above (same
     * contingency the session sweep below defends against: a stream whose
     * h3_request_closing_notify didn't fire leaves its tcp_egress_flow on
     * the D3 list, leaking the open OS fd + heap). MUST run BEFORE the
     * session sweep below: svr_tcp_egress_flow_destroy dereferences
     * ef->stream->conn (via svr_conn_tcp_flow_count_ptr) to decrement the
     * per-connection flow counter, and svr_conn_free() below frees that
     * same conn — reversing the order would turn this leak fix into a
     * heap-use-after-free on any conn that hit both contingencies at once. */
    svr_tcp_egress_destroy_all(s);
#endif

    /* The engine teardown above fired the conn-close callbacks, so a clean
     * shutdown leaves the table empty; any slots still set here are the
     * contingency the sweep below defends against. Either way the accounting
     * must still be consistent — check before we start freeing. */
    svr_check_session_invariants(s);

    /* Step 3: Defensive sweep — free any sessions not freed by engine callbacks.
     * Uses svr_conn_free so the reorder engines are freed here too (the close
     * callback that would normally free them did not fire for these conns). */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        if (s->sessions[i]) {
            svr_conn_free(s->sessions[i]);
            s->sessions[i] = NULL;
        }
    }

    /* Step 4: every connection's release_scope has run (engine teardown plus
     * the sweeps above); only now may the shared transport be finalised.
     * Snapshot-then-clear before calling out, the same re-entrancy rule the
     * client uses when it finalises a path's transport. */
    {
        mqvpn_server_transport_ops_t tops = s->tops;
        void *tctx = s->transport_ctx;
        memset(&s->tops, 0, sizeof(s->tops));
        s->transport_ctx = NULL;
        if (tops.release) tops.release(tctx);
    }

    /* Step 5: free server handle */
    free(s);
}

int
mqvpn_server_set_transport(mqvpn_server_t *s, const mqvpn_server_transport_ops_t *ops,
                           void *transport_ctx, const struct sockaddr *local_addr,
                           socklen_t local_addrlen)
{
    /* Validate before mutating any state, and before the state check, so a
     * bad table is always INVALID_ARG. */
    if (!s || !ops) return MQVPN_ERR_INVALID_ARG;
    if (ops->struct_size <
        offsetof(mqvpn_server_transport_ops_t, send) + sizeof(ops->send))
        return MQVPN_ERR_INVALID_ARG;
    if (!ops->send) return MQVPN_ERR_INVALID_ARG;
    /* Reject (not clamp) an oversized addrlen: clamping still lets memcpy
     * over-read the caller's real sockaddr object, and every legitimate
     * sockaddr fits in sockaddr_storage, so an oversized length is always a
     * caller bug. Mirrors mqvpn_client_set_server_addr. */
    if (local_addr && local_addrlen > sizeof(s->local_addr)) return MQVPN_ERR_INVALID_ARG;
    /* Once, and before start: a second install would have to decide what to
     * do with the first ctx; refusing keeps ownership unambiguous. Either
     * refusal leaves the installed and the offered ctx untouched. */
    if (s->started || s->tops.send) return MQVPN_ERR_INVALID_STATE;

    svr_copy_transport_ops(&s->tops, ops);
    s->transport_ctx = transport_ctx;
    if (local_addr && local_addrlen > 0) {
        memcpy(&s->local_addr, local_addr, local_addrlen);
        s->local_addrlen = local_addrlen;
    }
    return MQVPN_OK;
}

int
mqvpn_server_start(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->started) return MQVPN_ERR_INVALID_ARG;
    int inner_mtu = (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    inner_mtu -=
        (int)mqvpn_dgram_ext_overhead(s->config.reorder.mode != MQVPN_REORDER_OFF, 0);
    if (s->pool.has_v6 && inner_mtu < IPV6_MIN_MTU) {
        LOG_E(s, "IPv6 requires an inner MTU of at least 1280 (PathMTU=%d, available=%d)",
              s->config.path_mtu, inner_mtu);
        return MQVPN_ERR_INVALID_ARG;
    }
    if (s->config.tun_mtu > inner_mtu) {
        LOG_W(s,
              "config MTU %d exceeds available inner MTU %d (PathMTU=%d); "
              "oversized tunnel packets may be dropped",
              s->config.tun_mtu, inner_mtu, s->config.path_mtu);
    }
    s->started = 1;

    /* Notify platform of TUN configuration via callback */
    mqvpn_tunnel_info_t info = {0};
    info.struct_size = sizeof(info);

    struct in_addr srv_addr;
    mqvpn_addr_pool_server_addr(&s->pool, &srv_addr);
    memcpy(info.assigned_ip, &srv_addr.s_addr, 4);
    info.assigned_prefix = (uint8_t)s->pool.prefix_len;
    memcpy(info.server_ip, &s->pool.base.s_addr, 4);
    info.server_prefix = (uint8_t)s->pool.prefix_len;
    s->tun_mtu = s->config.tun_mtu > 0
                     ? s->config.tun_mtu
                     : (int)mqvpn_pkt_out_size(s->config.path_mtu) - MQVPN_DGRAM_HEADROOM;
    info.mtu = s->tun_mtu;

    if (s->pool.has_v6) {
        struct in6_addr srv_addr6;
        mqvpn_addr_pool_server_addr6(&s->pool, &srv_addr6);
        memcpy(info.assigned_ip6, &srv_addr6, 16);
        info.assigned_prefix6 = (uint8_t)s->pool.prefix6;
        info.has_v6 = 1;
    }

    s->cbs.tunnel_config_ready(&info, s->user_ctx);

    LOG_I(s, "server started (subnet=%s, max_clients=%d)", s->config.subnet,
          s->max_clients);
    return MQVPN_OK;
}

int
mqvpn_server_stop(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    s->started = 0;
    return MQVPN_OK;
}

/* ─── I/O feed ─── */

int
mqvpn_server_on_socket_recv(mqvpn_server_t *s, const uint8_t *pkt, size_t len,
                            const struct sockaddr *peer, socklen_t peer_len)
{
    if (!s || !pkt || len == 0 || len > 65536) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);
    if (!s->engine) return MQVPN_ERR_ENGINE;

    uint64_t recv_time = now_us();
    xqc_int_t ret = xqc_engine_packet_process(
        s->engine, pkt, len, (struct sockaddr *)&s->local_addr, s->local_addrlen, peer,
        peer_len, (xqc_usec_t)recv_time, s);
    if (ret != XQC_OK) {
        LOG_D(s, "packet_process: %d", ret);
    }
    return MQVPN_OK;
}

void
mqvpn_server_on_egress_fd_ready(mqvpn_server_t *s, int fd, void *fd_ctx, int readable,
                                int writable)
{
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    svr_tcp_egress_fd_ready(s, fd, fd_ctx, readable, writable);
#else
    (void)s;
    (void)fd;
    (void)fd_ctx;
    (void)readable;
    (void)writable;
#endif
}

int
mqvpn_server_egress_fd_budget(mqvpn_server_t *s)
{
    /* Frozen snapshot from mqvpn_server_new — see svr_compute_egress_fd_
     * budget and the egress_fd_budget field comment for why this must not
     * recompute per call. Fed by config.hybrid.tcp_max_global_flows
     * (TcpMaxGlobalFlows in INI/JSON). */
    if (!s) return 0;
    return s->egress_fd_budget;
}

int
mqvpn_server_on_tun_packet(mqvpn_server_t *s, const uint8_t *pkt, size_t len)
{
    if (!s || !pkt || len == 0) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    if (s->n_sessions == 0) return MQVPN_OK;
    uint8_t ip_ver = pkt[0] >> 4;
    svr_conn_t *target = NULL;

    if (ip_ver == 4 && len >= 20) {
        struct in_addr dst_ip;
        memcpy(&dst_ip.s_addr, pkt + 16, 4);
        uint32_t offset = ntohl(dst_ip.s_addr) - ntohl(s->pool.base.s_addr);
        if (offset == 0 || offset > MQVPN_ADDR_POOL_MAX) return MQVPN_OK;
        target = s->sessions[offset];
    } else if (ip_ver == 6 && len >= 40 && s->pool.has_v6) {
        struct in6_addr dst_ip6;
        memcpy(&dst_ip6, pkt + 24, 16);
        uint32_t offset = mqvpn_addr_pool_offset6(&s->pool, &dst_ip6);
        if (offset == 0 || offset > MQVPN_ADDR_POOL_MAX) return MQVPN_OK;
        target = s->sessions[offset];
    } else {
        return MQVPN_OK;
    }

    if (!target || !target->tunnel_established) {
        /* §7.3: ICMP Dest Unreachable for unknown destination (rate limited) */
        if (ip_ver == 4) {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 4, 3, 1, pkt, len))
                LOG_D(s, "sent ICMP Dest Unreachable to TUN");
        } else {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 6, 1, 3, pkt, len))
                LOG_D(s, "sent ICMPv6 Dest Unreachable to TUN");
        }
        return MQVPN_OK;
    }

    /* §5/§9: reorder gating decides STAMP vs RAW vs DROP_MTU. Stamping is gated
     * on peer support (§19.3/§19.4): until the client advertised mqvpn-reorder,
     * everything stays RAW. The peek runs on the bare inner IP (5-tuple is
     * TTL-independent), with udp_mss as the "max inner without reorder" budget
     * (§9 — a STAMP consumes the reorder header's bytes of those). */
    size_t udp_mss = 0;
    if (target->dgram_mss > 0)
        udp_mss = xqc_h3_ext_masque_udp_mss(target->dgram_mss, target->masque_stream_id,
                                            MQVPN_CTX_IP);

    mqvpn_reorder_tx_peek_t peek = {0};
    size_t ptb_mtu = 0;
    mqvpn_rgate_verdict_t rv = mqvpn_rgate_decide(
        target->reorder_tx, target->peer_reorder_supported, s->config.reorder.mode, pkt,
        len, now_us(), (uint32_t)udp_mss, &peek, &ptb_mtu);
    int do_stamp = (rv == MQVPN_RGATE_STAMP);
    if (rv == MQVPN_RGATE_DROP_REORDER_MTU || rv == MQVPN_RGATE_DROP_RAW_MTU) {
        int sent;
        if (ip_ver == 4) {
            struct in_addr srv;
            mqvpn_addr_pool_server_addr(&s->pool, &srv);
            sent =
                mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 4,
                                     /*addr_ok=*/1, (const uint8_t *)&srv.s_addr, ptb_mtu,
                                     s->cbs.tun_output, s->user_ctx, pkt, len);
        } else {
            struct in6_addr srv6;
            mqvpn_addr_pool_server_addr6(&s->pool, &srv6);
            /* addr_ok: an IPv6 packet gets here only with an IPv6 pool */
            sent = mqvpn_rgate_send_ptb(&s->ptb_bucket, mqvpn_clock_mono_ms(), 6,
                                        /*addr_ok=*/1, srv6.s6_addr, ptb_mtu,
                                        s->cbs.tun_output, s->user_ctx, pkt, len);
        }
        if (sent) {
            if (rv == MQVPN_RGATE_DROP_REORDER_MTU) {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Frag Needed (reorder mtu=%zu) to TUN", ptb_mtu);
                else
                    LOG_D(s, "sent ICMPv6 PTB (reorder mtu=%zu) to TUN", ptb_mtu);
            } else {
                if (ip_ver == 4)
                    LOG_D(s, "sent ICMP Fragmentation Needed (mtu=%zu) to TUN", ptb_mtu);
                else
                    LOG_D(s, "sent ICMPv6 Packet Too Big (mtu=%zu) to TUN", ptb_mtu);
            }
        }
        return MQVPN_OK;
    }

    /* §7.3 step 4: TTL / Hop Limit decrement (RFC 9484 §4.3) */
    if (len > PACKET_BUF_SIZE) return MQVPN_ERR_INVALID_ARG;

    if (ip_ver == 4) {
        if (pkt[8] <= 1) {
            /* DL: source is on TUN side → ICMP goes via tun_output */
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 4, 11, 0, pkt, len))
                LOG_D(s, "sent ICMP Time Exceeded via TUN");
            return MQVPN_OK;
        }
    } else {
        if (pkt[7] <= 1) {
            if (svr_send_icmp(s, s->cbs.tun_output, s->user_ctx, 6, 3, 0, pkt, len))
                LOG_D(s, "sent ICMPv6 Time Exceeded via TUN");
            return MQVPN_OK;
        }
    }

    /* MASQUE frame: on STAMP the reorder header goes between the MASQUE
     * header (Context ID 2) and the inner IP packet, on RAW the bare packet
     * is framed (ID 0). The TTL is then decremented in the frame's copy of the packet
     * (one copy of pkt; see dgram_frame.h). */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *frame_buf = stack_buf;
    const size_t ext_len = do_stamp ? MQVPN_REORDER_HDR_LEN : 0;
    size_t cap = mqvpn_dgram_frame_cap(len, ext_len);
    if (cap > MASQUE_FRAME_BUF) cap = MASQUE_FRAME_BUF; /* larger never framed */
    if (cap > sizeof(stack_buf)) {
        frame_buf = malloc(cap);
        if (!frame_buf) return MQVPN_ERR_NO_MEMORY;
    } else {
        cap = sizeof(stack_buf);
    }
    size_t frame_written = 0;
    xqc_int_t xret =
        mqvpn_dgram_frame(frame_buf, cap, target->masque_stream_id,
                          do_stamp ? MQVPN_CTX_REORDER : MQVPN_CTX_IP,
                          do_stamp ? peek.hdr : NULL, ext_len, pkt, len, &frame_written);
    if (xret != XQC_OK) {
        if (frame_buf != stack_buf) free(frame_buf);
        return MQVPN_ERR_ENGINE;
    }
    mqvpn_ip_dec_ttl(frame_buf + frame_written - len, ip_ver);

    uint64_t dgram_id;
    uint32_t gen = target->session_gen;
    uint32_t fh =
        flow_hash_pkt(pkt, (int)len, target->eff_sched == MQVPN_SCHED_WLB_UDP_PIN);
    if (target->dgram_fq && !mqvpn_dgram_fq_empty(target->dgram_fq)) {
        xret = -XQC_EAGAIN; /* wait behind the packets already queued */
    } else {
        xqc_conn_set_dgram_flow_hash(xqc_h3_conn_get_xqc_conn(target->h3_conn), fh);
        xret =
            xqc_h3_ext_datagram_send(target->h3_conn, frame_buf, frame_written, &dgram_id,
                                     mqvpn_dgram_qos_level(target->eff_sched));
    }

    if (xret == -XQC_EAGAIN && !target->dgram_fq)
        target->dgram_fq =
            mqvpn_dgram_fq_new(MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_QUANTUM);
    if (xret == -XQC_EAGAIN && target->dgram_fq) {
        /* Queue it in its flow's FIFO, so a flow sending more than this
         * client's paths carry only loses its own packets (see the client's
         * tun_send_datagram, the same policy). */
        uint32_t key = flow_hash_pkt(pkt, (int)len, true);
        size_t stamp_off = do_stamp ? frame_written - len - ext_len : 0;
        mqvpn_dgram_fq_enqueue(target->dgram_fq, key, fh, stamp_off, frame_buf,
                               frame_written);
        if (frame_buf != stack_buf) free(frame_buf);
        svr_fq_count_drops(target);
        uint64_t dropped = mqvpn_dgram_fq_dropped(target->dgram_fq);
        if (dropped >= target->dgram_fq_dropped_logged + 1024 ||
            (dropped && !target->dgram_fq_dropped_logged)) {
            LOG_I(s,
                  "datagram queue full, dropped from the largest flow: dropped=%" PRIu64,
                  dropped);
            target->dgram_fq_dropped_logged = dropped;
        }
        svr_fq_drain(target);
        return MQVPN_OK;
    }
    if (frame_buf != stack_buf) free(frame_buf);

    if (xret == -XQC_EAGAIN) {
        /* No queue (allocation failed): drop it, as the client does. The TUN
         * is shared by every client, so pausing it here would stall all of
         * them until this one could send again. */
        target->dgram_dropped_cnt++;
        s->tun_drop_cnt++;
        if ((target->dgram_dropped_cnt % 1024) == 1) {
            LOG_I(s, "datagram dropped on EAGAIN: dropped=%" PRIu64,
                  target->dgram_dropped_cnt);
        }
        return MQVPN_OK;
    }
    if (xret == XQC_OK) {
        s->dgram_sent++;
        /* §10.3: advance the send_flow sequence only on a successful datagram. */
        if (do_stamp && target->session_gen == gen)
            mqvpn_reorder_tx_commit(target->reorder_tx, &peek, now_us());
    }
    if (xret < 0) {
        LOG_D(s, "datagram_send: %d", xret);
    }

    return MQVPN_OK;
}

/* ─── Tick ─── */

int
mqvpn_server_tick(mqvpn_server_t *s)
{
    if (!s) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(s);

    /* datagram queues are normally drained from dgram_write_notify; this
     * only keeps one that missed it from waiting forever */
    if (s->n_sessions > 0) {
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            if (s->sessions[i]) svr_fq_drain(s->sessions[i]);
        }
    }
    if (s->engine) xqc_engine_main_logic(s->engine);

    /* §5/§11.1: drive reorder RX gap timeouts + idle eviction for every active
     * session. Sessions are indexed by pool offset (1..MAX); the slot is set
     * only after ADDRESS_ASSIGN, but a conn's reorder_rx exists from accept. */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t t = now_us();
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (conn && conn->reorder_rx) mqvpn_reorder_rx_tick(conn->reorder_rx, t);
        }
    }

#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* Connect-timeout sweep over the D3 egress-flow list (one list, one
     * tick function — the future ACTIVE-idle-timeout work extends this
     * same walk rather than adding a second sweep). */
    svr_tcp_egress_tick(s, now_us());
#endif

    return MQVPN_OK;
}

/* ─── Query functions ─── */

int
mqvpn_server_get_stats(const mqvpn_server_t *s, mqvpn_stats_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->bytes_tx = s->bytes_tx;
    out->bytes_rx = s->bytes_rx;
    out->dgram_sent = s->dgram_sent;
    out->dgram_recv = s->dgram_recv;
    out->dgram_lost = s->dgram_lost;
    out->dgram_acked = s->dgram_acked;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* tcp_flows_active: whole-server count of currently open egress TCP
     * flows. tcp_egress_global_fd_count is the live, exactly-once
     * incremented/decremented admission counter (svr_tcp_egress_start_connect
     * / svr_tcp_egress_flow_destroy) — no separate list-length walk needed.
     * tcp_flows_total: cumulative admitted egress flows (never decrements).
     * tcp_flows_rejected: cumulative cap-503 rejections (global fd-budget +
     * per-session tcp_max_flows caps; ACL 403s and 5xx syscall failures are
     * not caps and are not counted). See tcp_egress.c for the sites. */
    out->tcp_flows_active = (uint64_t)s->tcp_egress_global_fd_count;
    out->tcp_flows_total = s->tcp_egress_flows_total_opened;
    out->tcp_flows_rejected = s->tcp_egress_flows_rejected_cap;
#endif
    svr_tx_totals(s, &out->udp_tx_sends, &out->udp_tx_datagrams);
    return MQVPN_OK;
}

uint64_t
mqvpn_server_uptime_seconds(const mqvpn_server_t *s)
{
    if (!s) return 0;
    uint64_t cur = now_us();
    if (cur <= s->boot_us) return 0;
    return (cur - s->boot_us) / 1000000;
}

const char *
mqvpn_server_scheduler_label(const mqvpn_server_t *s)
{
    if (!s) return "unknown";
    return mqvpn_scheduler_label(s->config.scheduler);
}

/* xqc_path_state_t values (private xqc_multipath.h). Uses the mqvpn mirror
 * constants rather than the xquic enum so this TU need not include xquic
 * internal headers — the values are part of the xquic stats contract and
 * are surfaced through the public control API. Every value is pinned to the
 * real enum by tests/test_xquic_abi_pin.c, so an upstream renumber fails
 * the build instead of silently mislabeling paths. */
const char *
mqvpn_path_state_label(int state)
{
    switch (state) {
    case MQVPN_XQC_PATH_STATE_INIT: return "init";
    case MQVPN_XQC_PATH_STATE_VALIDATING: return "validating";
    case MQVPN_XQC_PATH_STATE_ACTIVE: return "active";
    case MQVPN_XQC_PATH_STATE_CLOSING: return "closing";
    case MQVPN_XQC_PATH_STATE_CLOSED: return "closed";
    default: return "unknown";
    }
}

#ifdef XQC_ENABLE_FEC
/* Derive an operator-readable mp_state label by walking the per-path metrics
 * xquic populated. The raw xqc_conn_stats_t.mp_state field only distinguishes
 * "no multipath / not validated / validated" (values 0/2/1, see
 * xqc_multipath.c::xqc_conn_path_metrics_print) and cannot answer the
 * operationally interesting question "is the standby path the only one
 * carrying traffic right now?". The path-class signal lives in
 * paths_info[].path_app_status, which we summarise here.
 *
 * Result classes (returned as static strings):
 *   single_path           <= 1 active path, or multipath disabled
 *   active_with_standby   >= 2 active paths, mix of available + standby (good)
 *   standby_only          >= 1 standby active and 0 available (degraded)
 *   active_only           >= 2 active paths, all available, no standby
 *   unknown               NULL stats argument */
static const char *
derive_mp_state_label(const xqc_conn_stats_t *st)
{
    /* This function reads path_app_status via the public XQC_APP_PATH_STATUS_*
     * symbols (below), so it does not depend on their numeric values. The
     * path_state values it does depend on (via MQVPN_XQC_PATH_STATE_ACTIVE)
     * are pinned in tests/test_xquic_abi_pin.c. */
    if (!st) return "unknown";

    int available = 0, standby = 0;
    /* paths_info is now dynamically allocated (xquic PR3 §4.3 Rev 4);
     * iterate by paths_info_count. paths_info may be NULL when count==0. */
    for (uint32_t i = 0; st->paths_info && i < st->paths_info_count; i++) {
        const xqc_path_metrics_t *p = &st->paths_info[i];
        /* Only count ACTIVE paths; paths that are still validating,
         * closing, or already closed should not influence the
         * operator-facing label. */
        if (p->path_state != MQVPN_XQC_PATH_STATE_ACTIVE) continue;
        /* FROZEN means xquic flushed the send buffer and stopped forwarding
         * on that path (xqc_set_application_path_status, xqc_multipath.c).
         * It cannot contribute to operational redundancy — neither as
         * available nor as standby — so exclude it entirely. NONE and
         * AVAILABLE are both counted as available, matching xquic's own
         * convention in xqc_request_path_metrics_print. */
        if (p->path_app_status == XQC_APP_PATH_STATUS_FROZEN) continue;
        if (p->path_app_status == XQC_APP_PATH_STATUS_STANDBY) {
            standby++;
        } else {
            available++;
        }
    }

    int total = available + standby;
    if (total <= 1) return "single_path";
    if (available > 0 && standby > 0) return "active_with_standby";
    if (standby > 0) return "standby_only"; /* available == 0 */
    return "active_only";                   /* standby == 0 */
}
#endif /* XQC_ENABLE_FEC */

int
mqvpn_server_get_client_fec_stats(const mqvpn_server_t *s, const char *user,
                                  mqvpn_internal_fec_stats_t *out)
{
    /* NULL args are caller bugs. Map to -1 so the caller doesn't confuse them
     * with the legitimate "user not found" sentinel (0). */
    if (!s || !user || !out) return -1;
    memset(out, 0, sizeof(*out));

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)user;
    return -1;
#else
    /* sessions[] is a sparse pointer array; iterate non-null slots. Skip
     * connections that haven't completed the MASQUE tunnel — xqc_conn_get_stats
     * returns zeroed counters for half-attached conns, which would falsely
     * report (1, all-zero) and pollute the Prometheus output. Same guard as
     * mqvpn_server_get_client_info. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        if (strncmp(conn->username, user, sizeof(conn->username)) != 0) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        out->enable_fec = (uint8_t)st.enable_fec;
        out->mp_state = (uint8_t)st.mp_state;
        out->mp_state_label = derive_mp_state_label(&st);
        out->fec_send_cnt = (uint64_t)st.send_fec_cnt;
        out->fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        out->lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        out->total_app_bytes = st.total_app_bytes;
        out->standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        return 1;
    }
    return 0;
#endif
}

int
mqvpn_server_get_all_fec_stats(const mqvpn_server_t *s, mqvpn_internal_fec_entry_t *out,
                               int max)
{
    if (!s || !out || max <= 0) return -1;

#ifndef XQC_ENABLE_FEC
    (void)s;
    (void)out;
    (void)max;
    return -1;
#else
    int n = 0;
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && n < max; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        mqvpn_internal_fec_entry_t *e = &out[n];

        size_t ulen = strnlen(conn->username, sizeof(e->user) - 1);
        memcpy(e->user, conn->username, ulen);
        e->user[ulen] = '\0';

        e->stats.enable_fec = (uint8_t)st.enable_fec;
        e->stats.mp_state = (uint8_t)st.mp_state;
        e->stats.mp_state_label = derive_mp_state_label(&st);
        e->stats.fec_send_cnt = (uint64_t)st.send_fec_cnt;
        e->stats.fec_recover_cnt = (uint64_t)st.fec_recover_pkt_cnt;
        e->stats.lost_dgram_cnt = (uint64_t)st.lost_dgram_count;
        e->stats.total_app_bytes = st.total_app_bytes;
        e->stats.standby_app_bytes = st.standby_path_app_bytes;
        free(st.paths_info);
        n++;
    }
    return n;
#endif
}

int
mqvpn_server_get_reorder_stats(const mqvpn_server_t *s, mqvpn_reorder_stats_t *out)
{
    if (!s || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* Sum the per-conn RX snapshots across every live session that built a
     * reorder engine. reorder_rx is NULL on conns where reorder mode is OFF or
     * engine alloc failed (RAW fallback) — skip those. Unlike the FEC getters
     * we don't gate on tunnel_established: reorder_rx is only created during
     * accept and only ever fed post-tunnel, so a non-NULL reorder_rx already
     * implies an attached conn; its counters are zero until traffic flows. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->reorder_rx) continue;

        mqvpn_reorder_stats_t st;
        mqvpn_reorder_rx_get_stats(conn->reorder_rx, &st);

        /* Reuse the engine's single accumulation path so every stats field
         * (incl. the residence histogram + max) is carried — a hand-rolled
         * field list here silently dropped residence_bucket[]/residence_max_us. */
        mqvpn_reorder_stats_accumulate(out, &st);
    }
    return 0;
}

int
mqvpn_server_get_n_clients(const mqvpn_server_t *s)
{
    if (!s) return 0;
    return s->n_sessions;
}

int
mqvpn_server_list_users(const mqvpn_server_t *s, char names[][64], int max)
{
    if (!s || !names || max <= 0) return 0;
    int n = s->config.n_users < max ? s->config.n_users : max;
    for (int i = 0; i < n; i++)
        snprintf(names[i], 64, "%s", s->config.user_names[i]);
    return n;
}

int
mqvpn_server_add_user(mqvpn_server_t *s, const char *username, const char *key)
{
    return mqvpn_server_add_user_ip(s, username, key, NULL);
}

int
mqvpn_server_add_user_ip(mqvpn_server_t *s, const char *username, const char *key,
                         const char *ip)
{
    if (!s || !username || !key) return MQVPN_ERR_INVALID_ARG;

    /* The pool check is the server's; every other check is the config's. */
    if (ip) {
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) == 1 && !mqvpn_addr_pool_offset(&s->pool, &a))
            return MQVPN_ERR_INVALID_ARG;
    }

    uint32_t old_ip = svr_user_fixed_ip(s, username);
    int rc = mqvpn_config_add_user_ip(&s->config, username, key, ip);
    if (rc != MQVPN_OK) return rc;
    s->auth_required = 1;

    uint32_t new_ip = svr_user_fixed_ip(s, username);
    if (new_ip != old_ip) {
        if (old_ip) {
            struct in_addr oa = {.s_addr = old_ip};
            mqvpn_addr_pool_unreserve(&s->pool, &oa);
        }
        struct in_addr na = {.s_addr = new_ip};
        mqvpn_addr_pool_reserve(&s->pool, &na);

        /* Whoever holds the new address right now loses it. */
        uint32_t off = mqvpn_addr_pool_offset(&s->pool, &na);
        svr_conn_t *occupant = off ? s->sessions[off] : NULL;
        if (occupant) {
            LOG_I(s, "closing session of user %s: %s is now reserved for %s",
                  occupant->username, ip, username);
            svr_evict_session(s, occupant);
        }
        /* The user's other sessions hold the old address: reconnect. */
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            svr_conn_t *conn = s->sessions[i];
            if (conn && strcmp(conn->username, username) == 0) {
                LOG_I(s, "closing session of user %s: fixed IP changed to %s", username,
                      ip);
                svr_evict_session(s, conn);
            }
        }
    }
    svr_warn_shared_keys(s);
    return MQVPN_OK;
}

int
mqvpn_server_remove_user(mqvpn_server_t *s, const char *username)
{
    if (!s || !username || username[0] == '\0') return MQVPN_ERR_INVALID_ARG;

    uint32_t old_ip = svr_user_fixed_ip(s, username);
    if (mqvpn_config_remove_user(&s->config, username) != MQVPN_OK)
        return MQVPN_ERR_INVALID_ARG;
    if (old_ip) {
        struct in_addr oa = {.s_addr = old_ip};
        mqvpn_addr_pool_unreserve(&s->pool, &oa);
    }

    /* Disconnect active sessions for the removed user */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn) continue;
        if (strcmp(conn->username, username) == 0) {
            LOG_I(s, "disconnecting session for removed user '%s'", username);
            xqc_h3_conn_close(s->engine, &conn->cid);
        }
    }

    if (!svr_has_credential(s))
        LOG_W(s, "no credential left: every client is refused until a user is added");

    return MQVPN_OK;
}

/* The paths_info entries a client's status reports, kept in xquic's order:
 * every path not yet CLOSED, and closed ones while room is left. xquic
 * lists every path that reached ACTIVE, closed ones included, until the
 * connection ends, and each network that comes back takes a new path ID, so
 * a long-lived connection can list more than MQVPN_MAX_PATHS closed paths.
 * xquic puts the paths not yet CLOSED first; counting them first keeps them
 * all whatever the order.
 * Writes up to MQVPN_MAX_PATHS indices to idx and returns how many. */
static int
svr_status_paths(const xqc_conn_stats_t *st, uint32_t idx[MQVPN_MAX_PATHS])
{
    int n_open = 0;
    for (uint32_t p = 0; st->paths_info && p < st->paths_info_count; p++)
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) n_open++;

    int room_closed = n_open < MQVPN_MAX_PATHS ? MQVPN_MAX_PATHS - n_open : 0;
    int n = 0;
    for (uint32_t p = 0;
         st->paths_info && p < st->paths_info_count && n < MQVPN_MAX_PATHS; p++) {
        if (st->paths_info[p].path_state < MQVPN_XQC_PATH_STATE_CLOSED) {
            idx[n++] = p;
        } else if (room_closed > 0) {
            idx[n++] = p;
            room_closed--;
        }
    }
    return n;
}

/* Iteration order and the tunnel_established guard here are load-bearing:
 * mqvpn_server_get_client_reinject(), _sched() and _dedup() below mirror this
 * walk and must stay index-aligned — change all together. */
int
mqvpn_server_get_client_info(const mqvpn_server_t *server, mqvpn_client_info_t *out,
                             int max_clients, int *n_clients)
{
    if (!server || !out || max_clients <= 0 || !n_clients) return MQVPN_ERR_INVALID_ARG;

    mqvpn_server_t *s = (mqvpn_server_t *)server;
    int count = 0;

    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max_clients; i++) {
        svr_conn_t *conn = s->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_client_info_t *ci = &out[count];
        memset(ci, 0, sizeof(*ci));
        ci->struct_size = sizeof(*ci);
        snprintf(ci->username, sizeof(ci->username), "%s", conn->username);

        /* Format endpoint. peer_addr is sockaddr_storage because xquic may
         * deliver either sockaddr_in (IPv4 socket → 16 B) or sockaddr_in6
         * (IPv6 socket → 28 B). Dispatch by ss_family; for IPv6 also unwrap
         * IPv4-mapped (::ffff:x.x.x.x) so the dashboard shows the real v4. */
        char addr_str[INET6_ADDRSTRLEN] = {0};
        uint16_t port = 0;
        if (conn->peer_addr.ss_family == AF_INET) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)&conn->peer_addr;
            inet_ntop(AF_INET, &s4->sin_addr, addr_str, sizeof(addr_str));
            port = ntohs(s4->sin_port);
        } else if (conn->peer_addr.ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&conn->peer_addr;
            const uint8_t *b = s6->sin6_addr.s6_addr;
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 &&
                b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 &&
                b[10] == 0xff && b[11] == 0xff) {
                struct in_addr v4;
                memcpy(&v4, &b[12], 4);
                inet_ntop(AF_INET, &v4, addr_str, sizeof(addr_str));
            } else {
                inet_ntop(AF_INET6, &s6->sin6_addr, addr_str, sizeof(addr_str));
            }
            port = ntohs(s6->sin6_port);
        }
        snprintf(ci->endpoint, sizeof(ci->endpoint), "%s:%u", addr_str, port);

        ci->connected_at_us = conn->connected_at_us;

        /* Get xquic per-path stats. paths_info is dynamically allocated
         * (xquic PR3 §4.3 Rev 4); caller must free(). */
        xqc_conn_stats_t st = xqc_conn_get_stats(s->engine, &conn->cid);
        /* Not st.total_app_bytes: that one adds the received bytes too. */
        ci->bytes_tx = 0;
        ci->bytes_rx = 0;
        for (uint32_t p = 0; st.paths_info && p < st.paths_info_count; p++) {
            ci->bytes_tx += st.paths_info[p].path_send_bytes;
            ci->bytes_rx += st.paths_info[p].path_recv_bytes;
        }

        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];

            mqvpn_path_stats_t *ps = &ci->paths[k];
            mqvpn_path_stats_from_metrics(ps, pm);
        }
        ci->n_paths = np;
        free(st.paths_info);
        count++;
    }

    *n_clients = count;
    return MQVPN_OK;
}

int
mqvpn_server_get_client_reinject(const mqvpn_server_t *s,
                                 mqvpn_internal_client_reinject_t *out, int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same iteration order + tunnel_established guard as
     * mqvpn_server_get_client_info() so out[] stays index-aligned with that
     * call's client array within one control-command handler. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;

        mqvpn_internal_client_reinject_t *e = &out[count];
        e->n_paths = 0;

        xqc_conn_stats_t st = xqc_conn_get_stats(srv->engine, &conn->cid);
        /* The same paths as mqvpn_server_get_client_info() reports. */
        uint32_t idx[MQVPN_MAX_PATHS];
        int np = svr_status_paths(&st, idx);
        for (int k = 0; k < np; k++) {
            xqc_path_metrics_t *pm = &st.paths_info[idx[k]];
            e->paths[e->n_paths].path_id = pm->path_id;
            e->paths[e->n_paths].reinject_tx_bytes = pm->path_send_reinject_bytes;
            e->n_paths++;
        }
        free(st.paths_info);
        count++;
    }

    return count;
}

int
mqvpn_server_get_client_sched(const mqvpn_server_t *s, mqvpn_internal_client_sched_t *out,
                              int max)
{
    if (!s || !out || max <= 0) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        snprintf(out[count].scheduler, sizeof(out[count].scheduler), "%s",
                 mqvpn_sched_to_name(conn->eff_sched));
        out[count].vpn_ip[0] = out[count].vpn_ip6[0] = '\0';
        if (conn->assigned_ip.s_addr)
            inet_ntop(AF_INET, &conn->assigned_ip, out[count].vpn_ip,
                      sizeof(out[count].vpn_ip));
        if (conn->has_v6)
            inet_ntop(AF_INET6, &conn->assigned_ip6, out[count].vpn_ip6,
                      sizeof(out[count].vpn_ip6));
        count++;
    }
    return count;
}

int
mqvpn_server_get_client_dedup(const mqvpn_server_t *s, mqvpn_internal_client_dedup_t *out,
                              int max, int *n)
{
    if (!s || !out || max <= 0 || !n) return -1;

    mqvpn_server_t *srv = (mqvpn_server_t *)s;
    int count = 0;

    /* Same walk as mqvpn_server_get_client_info(); keep them in step. */
    for (int i = 1; i <= MQVPN_ADDR_POOL_MAX && count < max; i++) {
        svr_conn_t *conn = srv->sessions[i];
        if (!conn || !conn->tunnel_established) continue;
        out[count].dedup_dropped = conn->dedup_dropped_cnt;
        out[count].dedup_too_old = conn->dedup_too_old_cnt;
        count++;
    }
    *n = count;
    return 0;
}

int
mqvpn_server_get_interest(const mqvpn_server_t *s, mqvpn_interest_t *out)
{
    if (!s || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);

    int ms = (int)(s->next_wake_us / 1000);
    out->next_timer_ms = ms > 0 ? ms : 1;
#ifdef MQVPN_HYBRID_TCP_EGRESS_ENABLED
    /* next_wake_us above comes solely from xquic's event timer, which knows
     * nothing about the egress deadlines (connect timeout -> 504, ACTIVE
     * idle eviction) that svr_tcp_egress_tick enforces — on a quiet server
     * they could otherwise fire arbitrarily late. Clamp to a 1s ceiling
     * whenever any egress flow is live: a simple clamp on purpose (not the
     * exact nearest deadline — both deadlines have seconds granularity, so
     * sub-second precision buys nothing and the clamp can't go stale). */
    if (s->tcp_egress_flow_list_head != NULL && out->next_timer_ms > 1000)
        out->next_timer_ms = 1000;
#endif
    /* Reorder gap deadlines are not xquic timers either: a flow stalled behind
     * a lost datagram sends nothing, so without this the timeout waits for the
     * next unrelated wake (seconds on a quiet connection). */
    if (s->config.reorder.mode != MQVPN_REORDER_OFF && s->n_sessions > 0) {
        uint64_t deadline = UINT64_MAX;
        for (int i = 1; i <= MQVPN_ADDR_POOL_MAX; i++) {
            const svr_conn_t *conn = s->sessions[i];
            if (!conn || !conn->reorder_rx) continue;
            uint64_t d = mqvpn_reorder_rx_next_deadline_us(conn->reorder_rx);
            if (d < deadline) deadline = d;
        }
        if (deadline != UINT64_MAX) {
            uint64_t t = now_us();
            /* Compared as uint64: MaxWaitMs has no upper bound, so the
             * remaining time may not fit an int. */
            uint64_t gms = deadline > t ? (deadline - t) / 1000 + 1 : 1;
            if (gms < (uint64_t)out->next_timer_ms) out->next_timer_ms = (int)gms;
        }
    }
    out->tun_readable = 1;
    out->is_idle = (s->n_sessions == 0) ? 1 : 0;
    return MQVPN_OK;
}
