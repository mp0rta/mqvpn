// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_client.c — Client lifecycle, xquic engine, MASQUE CONNECT-IP
 *
 * Part of libmqvpn. No platform I/O — all I/O via callbacks.
 */

#include "libmqvpn.h"
#include "mqvpn_internal.h"
#include "mqvpn_path_stats.h"
#include "mqvpn_scheduler.h"
#include "mqvpn_sched_names.h" /* mqvpn_reinj_to_name for the startup log */
#include "mqvpn_config_rules.h"
#include "mqvpn_conn_settings.h"

#include <inttypes.h> /* PRIu64 in the udp-tx teardown line */
#include <stddef.h>   /* offsetof for the struct_size-guarded field copies */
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
#  include <arpa/inet.h>
#  include <pthread.h>
#endif
#ifndef _WIN32
#  include <errno.h>
#endif
#include <inttypes.h>
#include <time.h>
#include <assert.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>

#include "dgram_ctx.h"
#include "dgram_frame.h"
#include "flow_sched.h"
#include "hybrid/classifier.h"
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
#  include "hybrid/lwip_glue.h"
#  include "hybrid/tcp_lane.h"
#endif
#include "icmp.h"
#include "auth.h"
#include "mqvpn_pin.h"
#include "path_state_machine.h"
#include "reorder.h"
#include "reorder_gate.h"
#include "reorder_rx.h"
#include "reorder_tx.h"
#include "redundant_tx.h"
#include "dgram_fq.h"

/* ─── Constants ─── */

#define MAX_CAPSULE_BUF           65536
#define RECONNECT_BACKOFF_MAX_SEC 60
/* Force-close the QUIC handshake if it doesn't progress past CONNECTING within
 * this window, so a dead first-listed path triggers reconnect (and primary_path_idx
 * rotation, issue #46) rather than waiting for xquic's idle_time_out (120s). */
#define HANDSHAKE_STALL_TIMEOUT_MS 5000
/* PATH_RECREATE_* and PATH_STABLE_THRESHOLD_US relocated to path_state_machine.h
 * for PR4 — shared with path_state_machine.c. */

/* ─── Forward declarations ─── */

typedef struct cli_conn_s cli_conn_t;
typedef struct cli_stream_s cli_stream_t;

static int cli_start_connection(mqvpn_client_t *c);
static void cli_conn_destroy(mqvpn_client_t *c);

/* Map a non-200 CONNECT-IP :status to a pre-establishment failure reason.
 * Forward-declared here because the mqvpn_client_test_* wrapper cluster
 * and cli_connect_ip_on_headers both call it ahead of its
 * definition (above cb_h3_conn_close). */
static mqvpn_error_t cli_classify_status(int status);
/* Forward-declared for the mqvpn_client_test_* wrapper cluster only (their
 * production callers all sit below the definitions). */
static void cli_signal_connect_fail(cli_conn_t *conn, mqvpn_error_t reason,
                                    int status_for_log);
static void cli_notify_conn_closed(mqvpn_client_t *c, cli_conn_t *conn);
static void cli_connect_ip_scan_headers(cli_conn_t *conn,
                                        const xqc_http_headers_t *headers);
static void cli_connect_ip_on_request_close(cli_conn_t *conn);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
static void cli_connect_tcp_note_status(mqvpn_client_t *c, cli_conn_t *conn, int status);
#endif
static void client_release_path_hold(mqvpn_client_t *c);

/* Look up xquic per-path metrics by path_id in a stats snapshot.
 *
 * xqc_conn_stats_t.paths_info is a dynamically allocated buffer of
 * paths_info_count entries (xquic PR3 §4.3 Rev 4). Returns NULL if
 * path_id is not found. Read-only — caller may inspect any pm->* field
 * but must not write through the pointer. */
static inline const xqc_path_metrics_t *
xqc_find_path_metrics(const xqc_conn_stats_t *stats, uint64_t path_id)
{
    if (stats->paths_info == NULL) return NULL;
    for (uint32_t j = 0; j < stats->paths_info_count; j++) {
        const xqc_path_metrics_t *pm = &stats->paths_info[j];
        if (pm->path_id == path_id) return pm;
    }
    return NULL;
}

/* ─── Internal types ─── */

/* Per-path entry (Level 1 — survives reconnect).
 * Definition lives in path_entry_internal.h so that path_state_machine.c
 * and test_path_state_machine can construct slots directly. */
#include "path_entry_internal.h"

/* Whether redundant copies carry a sequence number on this connection. Starts
 * undecided; the first known capacity decides, and off is final. */
typedef enum {
    CLI_DEDUP_UNDECIDED = 0, /* capacity not known yet (or peer did not accept) */
    CLI_DEDUP_ACTIVE,
    CLI_DEDUP_OFF, /* no room for the header: off for the rest of the connection */
} cli_dedup_state_t;

/* Per-connection state (Level 2 — destroyed on reconnect) */
struct cli_conn_s {
    mqvpn_client_t *client;
    xqc_h3_conn_t *h3_conn;
    xqc_cid_t cid;
    size_t dgram_mss;
    xqc_h3_request_t *masque_request;
    uint64_t masque_stream_id;
    int tunnel_ok;
    /* xquic refused a datagram: stop reading the TUN until this connection's
     * write notify (a later connection never gets one for it) */
    int backpressure;
    int tunnel_notified; /* one-shot: a tunnel_closed already fired for this conn */
    mqvpn_error_t notified_reason; /* the reason it fired with */
    int addr_assigned;
    uint8_t assigned_ip[4];
    uint8_t assigned_prefix;
    int addr6_assigned;
    uint8_t assigned_ip6[16];
    uint8_t assigned_prefix6;
    uint64_t dgram_lost_cnt;
    uint64_t dgram_acked_cnt;

    /* Flow-aware reorder shim (§5). Created on connect when
     * cfg.reorder.mode != OFF, freed on conn teardown. peer_reorder_supported
     * gates TX stamping (§19.3/§19.4): set once negotiation confirms the peer
     * advertised mqvpn-reorder. */
    mqvpn_reorder_tx_t *reorder_tx;
    mqvpn_reorder_rx_t *reorder_rx;
    int peer_reorder_supported;
    /* mqvpn-dedup: this request advertised it; the deciding 200 echoed it. */
    int dedup_advertised;
    int peer_dedup_supported;
    /* Redundant copies carry a sequence number (Context ID 4) while the state
     * is active; off for the rest of the connection once the header has no
     * room. The next number is taken when a send is accepted, so a refused or
     * dropped packet leaves no gap. Both start at zero with each connection. */
    cli_dedup_state_t dedup_state;
    uint32_t dedup_next_seq;
    /* Server's mqvpn-scheduler echo from the deciding 200 (0 = none reported). */
    int has_peer_sched;
    int peer_sched;

    /* Redundant mode (client TX): created on connect when
     * cfg.redundant is set, freed on conn teardown. */
    mqvpn_redundant_tx_t *redundant_tx;
    uint64_t redundant_refresh_us; /* last 100 ms metrics/slot refresh */
    /* Datagrams xquic could not take yet, one FIFO per flow (dgram_fq.h);
     * NULL falls back to dropping and pausing the TUN. */
    mqvpn_dgram_fq_t *dgram_fq;
    uint64_t dgram_fq_dropped_logged;
    int redundant_full_warned; /* "tracking table full" logged, until select recovers */
    /* Test seam: NULL in production (the real xquic sends). */
    mqvpn_test_send_fn test_send;
    void *test_send_ud;

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* H2: lwIP TCP-lane stack. Created at tunnel-ready (needs the resolved
     * inner MTU) when hybrid is enabled and tcp mode != raw; freed on conn
     * teardown. This struct is private to this TU, so gating the field on
     * the build flag is ODR-safe. */
    mqvpn_lwip_ctx_t *lwip_ctx;
    /* H2: sticky per-flow lane table. Created ONLY when lwip_ctx creation
     * succeeded (the ingress fast path guards on tcp_lane alone and feeds
     * lwip_ctx, so the two must be coherent: both live or both NULL). Freed
     * BEFORE lwip_ctx on teardown — tcp_lane will eventually own pcb aborts
     * against the still-live stack. */
    mqvpn_tcp_lane_t *tcp_lane;
    /* A TCP-lane request on this connection was answered 501: the server does
     * not serve the lane (status.get reports hybrid "refused"). */
    int tcp_lane_refused;
#endif
};

/* Role of an H3 request stream. v0.8 has exactly one role; hybrid mode's
 * connect-tcp streams add more. Body/header handling in cb_request_read
 * dispatches on this. */
typedef enum {
    CLI_STREAM_ROLE_CONNECT_IP = 0,
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    CLI_STREAM_ROLE_CONNECT_TCP,
#endif
} cli_stream_role_t;

/* Per-stream state (Level 2) */
struct cli_stream_s {
    cli_conn_t *conn;
    xqc_h3_request_t *h3_request;
    cli_stream_role_t role;
    uint8_t *capsule_buf;
    size_t capsule_len;
    size_t capsule_cap;
};

/* ─── Client handle (opaque mqvpn_client_t) ─── */

struct mqvpn_client_s {
    /* Config (deep copy, Level 1) */
    mqvpn_config_t config;
    mqvpn_client_callbacks_t cbs;
    void *user_ctx;

    /* State machine */
    mqvpn_client_state_t state;

    /* xquic engine (Level 1) */
    xqc_engine_t *engine;
    /* holds a share of the process's xquic clock (mqvpn_xqc_clock_acquire) */
    int xqc_clock_held;

    /* Connection (Level 2, NULL when disconnected) */
    cli_conn_t *conn;

    /* Server address */
    struct sockaddr_storage server_addr;
    socklen_t server_addrlen;

    /* Tunnel info (after TUNNEL_READY) */
    uint8_t assigned_ip[4];
    uint8_t assigned_prefix;
    uint8_t server_ip[4];
    uint8_t server_prefix;
    int mtu;
    uint8_t assigned_ip6[16];
    /* wire value, write-only mirror of conn->assigned_prefix6 (no reader); the TUN
     * width is derived at the tunnel_info builder via mqvpn_tunnel_prefix6_effective */
    uint8_t assigned_prefix6;
    int has_v6;
    int tun_active;
    int last_notified_mtu;

    /* Stats */
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    /* Hybrid-mode per-lane TX counters. Stay 0 unless hybrid is enabled.
     * tcp_flows_rejected counts SYNs that wanted the TCP lane but were
     * refused pre-lwIP (cap or alloc failure); authoritative source for the
     * public tcp_flows_rejected stat surfaced by mqvpn_client_get_stats,
     * which reads THIS counter, not the lane's flows_rejected_cap — summing
     * them would double-count (the lane's rejected_cap/rejected_other split
     * overlaps this but is not equal). pkts_lane_tcp_dropped counts packets
     * lwIP refused. */
    uint64_t pkts_lane_tcp;
    uint64_t pkts_lane_dgram;
    uint64_t pkts_lane_raw;
    uint64_t tcp_flows_rejected;
    uint64_t pkts_lane_tcp_dropped;
    /* Outer-UDP TX syscall counters. These now come from the transports:
     * every send is issued by an ops table, so the core no longer counts
     * syscalls itself and instead reads mqvpn_transport_stats_t. The ratio
     * tx_datagrams / tx_sends is still the achieved batching factor: 1.0
     * means no GSO run and no sendmmsg batch ever formed, which the POSIX
     * bind's one-shot "udp-gso: GSO enabled" marker cannot distinguish
     * because that marker only reports the kernel capability probe — and it
     * is emitted by the bind (src/bind/posix.c), not from here: the core no
     * longer probes the kernel at all. The ratio stays meaningful with
     * UdpGso=false and on platforms without the batched callback, where it is
     * exactly 1.0 by construction. Reported by mqvpn_client_destroy as the
     * "udp-tx: " line.
     *
     * Retired transport telemetry: harvested from ops.get_stats() exactly once
     * per ctx at release. Live ctxs are summed on demand (client_tx_totals),
     * so the public udp_tx_* numbers survive any number of add/drop cycles. */
    uint64_t retired_tx_sends;
    uint64_t retired_tx_datagrams;
    int tx_zero_return_logged; /* once-per-client guard for the 0-return log */
    int srtt_ms;
    /* 1 = the batched send callback (cb_write_mmsg_ex) was registered. Also
     * drives conn_settings.defer_send_flush, so the two can never disagree — see
     * mqvpn_conn_settings.h. Independent of the transport's own GSO capability:
     * a bind without GSO still batches its writes. */
    int tx_batch;
    /* 1 once the BBR2 flag set has been logged; reconnects rebuild the same
     * settings and need not repeat it. */
    int bbr2_flags_logged;

    /* Multipath (Level 1) */
    path_entry_t paths[MQVPN_MAX_PATHS];
    int n_paths;
    int64_t next_path_handle;
    int multipath_ready; /* 1 after cb_ready_to_create_path */
    /* Bit i: mqvpn_client_reactivate_path() asked for paths[i] and xquic had
     * no path ID for it; cb_ready_to_create_path creates the path once xquic
     * has one. */
    uint32_t wait_path_id_mask;
    /* 1 from a scheduler request until TUNNEL_READY: secondary paths stay PENDING so
     * the server sees only path 0 when it swaps its scheduler. */
    int hold_extra_paths;
    /* A path was added with MQVPN_PATH_FLAG_BACKUP: from then on only flagged
     * paths are backups under backup_fec (client_path_is_backup). */
    int backup_flag_seen;
    /* Path index used for the QUIC handshake. Rotated on each reconnect so a
     * dead first path doesn't trap the client forever. */
    int primary_path_idx;

    /* Reconnect */
    int reconnect_attempts;
    uint64_t reconnect_scheduled_us;
    int shutting_down;
    /* Re-entrancy fence for the UNSAFE window of a connect transaction:
     * the pre-start slot reset + the connection bootstrap
     * (cli_start_connection), which fire path_event synchronously while
     * slots/conn ownership are mid-mutation. A callback calling
     * mqvpn_client_connect()/mqvpn_client_disconnect() there would
     * double-start, double-arm the retry backoff, or drive a
     * CLOSED->CONNECTING resurrection; while set, both entry points
     * return MQVPN_ERR_INVALID_ARG. Deliberately CLEARED before the
     * post-outcome callbacks (reconnect_scheduled on failure,
     * state_changed(CONNECTING) on success): those observe committed
     * state, and cancelling from them — e.g. disconnect() inside
     * reconnect_scheduled after a retry limit — must keep working.
     * Single writer (tick thread). */
    int in_connect;

    /* Log correlation + filtering */
    uint32_t conn_id; /* monotonic, bumped on each connect */
    mqvpn_log_level_t
        log_level; /* cached for early filtering in client_log/cb_xqc_log_write */

    /* Timer: next wake (from xquic set_event_timer) */
    uint64_t next_wake_us;

    /* Handshake stall watchdog. Set when entering CONNECTING, cleared on every
     * exit transition. Used to abort a CONNECTING that is making no progress
     * (typically a dead primary path) before xquic's 120s idle_time_out. */
    uint64_t handshake_started_us;
    /* Set when the watchdog gives up on a handshake, with the path it ran on;
     * cleared when the next attempt starts or the tunnel is established. */
    int handshake_timed_out;
    mqvpn_path_handle_t handshake_stalled_path;

    /* ICMP rate limits: Packet Too Big has its own bucket, so packets that
     * expire here (err_bucket) cannot starve path MTU discovery */
    mqvpn_ptb_bucket_t ptb_bucket;
    mqvpn_ptb_bucket_t err_bucket;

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
_Static_assert(MQVPN_MAX_PATHS <= 32, "wait_path_id_mask has one bit per path slot");

/* ─── State transition table (M0-5) ─── */

static const uint8_t state_transitions[MQVPN_STATE__COUNT][MQVPN_STATE__COUNT] = {
    /*                    IDLE CONN AUTH TREADY EST  RECON CLOSE */
    /* IDLE           */ {0, 1, 0, 0, 0, 0, 0},
    /* CONNECTING     */ {0, 0, 1, 0, 0, 1, 1},
    /* AUTHENTICATING */ {0, 0, 0, 1, 0, 1, 1},
    /* TUNNEL_READY   */ {0, 0, 0, 0, 1, 1, 1},
    /* ESTABLISHED    */ {0, 0, 0, 0, 0, 1, 1},
    /* RECONNECTING   */ {0, 1, 0, 0, 0, 0, 1},
    /* CLOSED         */ {0, 0, 0, 0, 0, 0, 0},
};

int
mqvpn_state_transition_valid(mqvpn_client_state_t from, mqvpn_client_state_t to)
{
    if (from < 0 || from >= MQVPN_STATE__COUNT || to < 0 || to >= MQVPN_STATE__COUNT)
        return 0;
    return state_transitions[from][to];
}

/* ─── Helpers ─── */

/* Injectable clock: use config clock_fn if set, else the library's clock
 * (mqvpn_clock.c), which is also the default clock of the xquic engine.
 * PR4 — non-static + visibility hidden so path_state_machine.c can call it
 * without exporting from libmqvpn.so. MSVC ignores visibility(). */
MQVPN_INTERNAL
uint64_t
client_now_us(const mqvpn_client_t *c)
{
    if (c->config.clock_fn) return c->config.clock_fn(c->config.clock_ctx);
    return mqvpn_clock_us();
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* lwIP glue shims (H2). Clock: same injected-clock rules as client_now_us. */
static uint64_t
cli_lwip_clock_wrapper(void *clock_ctx)
{
    return client_now_us((const mqvpn_client_t *)clock_ctx);
}

/* lwIP-generated packets (SYN-ACK, ACKs, downlink data) are locally
 * originated by the stack, not tunnel-forwarded — hand them straight to
 * cbs.tun_output (the same sink every other lane's TUN delivery ends at)
 * WITHOUT forward_inner_ip's TTL decrement / dgram stats, which are
 * forwarding semantics. */
static void
cli_lwip_output_wrapper(const uint8_t *pkt, size_t len, void *output_ctx)
{
    mqvpn_client_t *c = (mqvpn_client_t *)output_ctx;
    if (!c->tun_active) return;
    c->cbs.tun_output(pkt, len, c->user_ctx);
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

#if defined(__GNUC__) || defined(__clang__)
MQVPN_INTERNAL void client_log(mqvpn_client_t *c, mqvpn_log_level_t level,
                               const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif

/* PR4 — non-static + visibility hidden so path_state_machine.c can call it
 * without exporting from libmqvpn.so. MSVC ignores visibility(). */
MQVPN_INTERNAL
void
client_log(mqvpn_client_t *c, mqvpn_log_level_t level, const char *fmt, ...)
{
    if (!c->cbs.log || level < c->log_level) return;
    char buf[512];
    int off = snprintf(buf, sizeof(buf), "[conn:%u] ", c->conn_id);
    if (off < 0 || off >= (int)sizeof(buf)) off = 0;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + off, sizeof(buf) - off, fmt, ap);
    va_end(ap);
    c->cbs.log(level, buf, c->user_ctx);
}

/* PR4 - Fire public path_event callback from FSM body.
 * MSVC ignores visibility(). */
MQVPN_INTERNAL
void
path_fsm_fire_path_event(mqvpn_client_t *c, const path_entry_t *p)
{
    if (c->cbs.path_event) c->cbs.path_event(p->handle, p->status, c->user_ctx);
}

#define LOG_D(c, ...) client_log(c, MQVPN_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(c, ...) client_log(c, MQVPN_LOG_INFO, __VA_ARGS__)
#define LOG_W(c, ...) client_log(c, MQVPN_LOG_WARN, __VA_ARGS__)
#define LOG_E(c, ...) client_log(c, MQVPN_LOG_ERROR, __VA_ARGS__)

/* ─── Path observability helpers ─── */

/* PR4 — set_path_state_with_log / path_log_state_change relocated to
 * path_state_machine.c (declarations in path_state_machine.h). The bodies
 * still call client_log/client_now_us via the non-static accessors. */

/* Wrapper: check if path p has been in its current state too long, and if so
 * emit a LOG_W and debounce the next warning. */
static void
client_path_residence_check(mqvpn_client_t *c, path_entry_t *p, uint64_t now_us)
{
    if (!path_should_warn_residence(p, now_us)) return;

    switch (p->status) {
    /* The "stuck in PENDING" / "DEGRADED retry overdue" wordings are
     * grepped by scripts/ci_e2e/sanitizer_check.sh as a suite-wide
     * postcondition — rewording them silently disables that gate. */
    case MQVPN_PATH_PENDING:
        LOG_W(c, "path[%lld %s] stuck in PENDING for %llu ms", (long long)p->handle,
              p->name, (unsigned long long)((now_us - p->state_entered_at_us) / 1000));
        break;
    case MQVPN_PATH_DEGRADED:
        LOG_W(c, "path[%lld %s] DEGRADED retry overdue by %llu ms", (long long)p->handle,
              p->name, (unsigned long long)((now_us - p->recreate_after_us) / 1000));
        break;
    default: break;
    }
    p->last_residence_warn_at_us = now_us;
}

static void
client_set_state(mqvpn_client_t *c, mqvpn_client_state_t new_state)
{
    mqvpn_client_state_t old = c->state;
    if (old == new_state) return;
    assert(mqvpn_state_transition_valid(old, new_state) &&
           "mqvpn_client: invalid state transition");
    if (new_state == MQVPN_STATE_CONNECTING) {
        c->handshake_started_us = client_now_us(c);
    } else if (old == MQVPN_STATE_CONNECTING) {
        c->handshake_started_us = 0;
    }
    if (new_state == MQVPN_STATE_ESTABLISHED) c->handshake_timed_out = 0;
    c->state = new_state;
    if (c->cbs.state_changed) c->cbs.state_changed(old, new_state, c->user_ctx);
}

static int
client_handshake_stalled(const mqvpn_client_t *c, uint64_t now_us)
{
    if (c->state != MQVPN_STATE_CONNECTING) return 0;
    if (c->handshake_started_us == 0) return 0;
    if (now_us <= c->handshake_started_us) return 0;
    uint64_t elapsed = now_us - c->handshake_started_us;
    return elapsed >= (uint64_t)HANDSHAKE_STALL_TIMEOUT_MS * 1000;
}

#ifndef NDEBUG
#  ifdef _WIN32
#    define ASSERT_TICK_THREAD(c)                                   \
        do {                                                        \
            if (!(c)->owner_thread_set) {                           \
                (c)->owner_thread = GetCurrentThreadId();           \
                (c)->owner_thread_set = 1;                          \
            } else {                                                \
                assert((c)->owner_thread == GetCurrentThreadId() && \
                       "mqvpn_client: called from wrong thread");   \
            }                                                       \
        } while (0)
#  else
#    define ASSERT_TICK_THREAD(c)                                          \
        do {                                                               \
            if (!(c)->owner_thread_set) {                                  \
                (c)->owner_thread = pthread_self();                        \
                (c)->owner_thread_set = 1;                                 \
            } else {                                                       \
                assert(pthread_equal((c)->owner_thread, pthread_self()) && \
                       "mqvpn_client: called from wrong thread");          \
            }                                                              \
        } while (0)
#  endif
#else
#  define ASSERT_TICK_THREAD(c) ((void)0)
#endif

/* Find path by xquic path_id */
static path_entry_t *
find_path_by_xqc_id(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].xquic_path_live && c->paths[i].xqc_path_id == xqc_path_id)
            return &c->paths[i];
    }
    return NULL;
}

/* Find path by handle */
static path_entry_t *
find_path_by_handle(mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].handle == h) return &c->paths[i];
    }
    return NULL;
}

/* Returns the index of the first active path slot, or -1 if none. */
static int
first_active_idx(const mqvpn_client_t *c)
{
    if (!c) return -1;
    for (int i = 0; i < c->n_paths; i++)
        if (c->paths[i].transport_attached) return i;
    return -1;
}

/* Handle of the first attached slot, or -1. Exported (hidden visibility) for
 * tests that verify send-slot selection without driving xquic. */
MQVPN_INTERNAL
mqvpn_path_handle_t
mqvpn_client_first_active_handle(const mqvpn_client_t *c)
{
    int idx = first_active_idx(c);
    return idx >= 0 ? c->paths[idx].handle : -1;
}

/* Resolve the path slot used for sending on an xquic path_id, falling back
 * to the (rotated) primary slot if still active, else to the first active
 * slot. cb_write_socket_ex / cb_write_mmsg_ex both resolve through here.
 *
 * Two requirements compose here:
 *   - The handshake fallback must use `primary_path_idx` (rotation owner)
 *     so a dead first-configured path doesn't trap reconnect (issue #46).
 *   - After multipath setup, if the primary was dropped mid-session we
 *     must NOT hand back its stale slot — fall through to any active sibling
 *     (post-OMR-backport semantics; the core no longer issues the syscall
 *     itself, but a detached slot's transport is being torn down under it —
 *     the platform closes the socket — so offering datagrams there is the
 *     same dead end the EBADF / send-on-dead-iface guard covered).
 *
 * The first branch is deliberately unconditional: a path_id bound to a
 * dropped slot returns that slot (transport_attached == 0) so the caller
 * downgrades via path_send_dead_retcode during the drop window — it must NOT
 * fall through to a sibling (that would put this path's CIDs on another
 * path's 4-tuple and change the documented drop-window semantics). */
static path_entry_t *
get_path_entry_for_send(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    path_entry_t *p = find_path_by_xqc_id(c, xqc_path_id);
    if (p) return p; /* even if dropped: caller checks transport_attached */
    int pidx = c->primary_path_idx;
    if (pidx < c->n_paths && c->paths[pidx].transport_attached) return &c->paths[pidx];
    int idx = first_active_idx(c);
    return (idx >= 0) ? &c->paths[idx] : NULL;
}

/* Pick the next active path index for the next handshake attempt.
 * Skips paths that the platform has marked inactive or the library has
 * already closed. Returns the input index if no other candidate exists. */
static int
client_next_primary_idx(const mqvpn_client_t *c, int from_idx)
{
    if (c->n_paths <= 0) return 0;
    int start = (from_idx + 1) % c->n_paths;
    int i = start;
    do {
        const path_entry_t *p = &c->paths[i];
        if (p->transport_attached && p->status != MQVPN_PATH_CLOSED) return i;
        i = (i + 1) % c->n_paths;
    } while (i != start);
    return from_idx;
}

/* Test-only wrappers: expose primary-rotation internals so test_api can
 * lock in the issue #46 + OMR-backport composite fallback semantics
 * without driving xquic.  Hidden from libmqvpn.so's dynamic export
 * table (not part of public ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_set_primary_path_idx(mqvpn_client_t *c, int idx)
{
    if (!c) return -1;
    c->primary_path_idx = idx;
    return 0;
}

/* Test hook: handle of the slot get_path_entry_for_send() resolves for an
 * xquic path_id (-1 if none). Hidden visibility, not public ABI. */
MQVPN_INTERNAL
mqvpn_path_handle_t
mqvpn_client_test_get_send_handle_for_path(mqvpn_client_t *c, uint64_t xqc_path_id)
{
    if (!c) return -1;
    path_entry_t *p = get_path_entry_for_send(c, xqc_path_id);
    return p ? p->handle : -1;
}

/* Defined with the multipath helpers, below. */
static int client_path_is_backup(const mqvpn_client_t *c, const path_entry_t *p,
                                 int bootstrap);

/* Test hook: client_path_is_backup() for the slot `h`, -1 if there is none.
 * Hidden visibility, not public ABI. */
MQVPN_INTERNAL
int
mqvpn_client_test_path_is_backup(mqvpn_client_t *c, mqvpn_path_handle_t h, int bootstrap)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, h);
    return p ? client_path_is_backup(c, p, bootstrap) : -1;
}

/* Defined with the send callbacks, below. */
static int path_transport_send(mqvpn_client_t *c, path_entry_t *p,
                               const mqvpn_datagram_t *bufs, unsigned n,
                               const struct sockaddr *peer, socklen_t peerlen);

/* Test hook: run path_transport_send() on the slot `h` toward the configured
 * server address. Returns the mapped result (k / MQVPN_TX_WOULD_BLOCK /
 * MQVPN_TX_FAILED). Hidden visibility, not public ABI. */
MQVPN_INTERNAL
int
mqvpn_client_test_transport_send(mqvpn_client_t *c, mqvpn_path_handle_t h,
                                 const mqvpn_datagram_t *bufs, unsigned n)
{
    if (!c) return MQVPN_TX_FAILED;
    path_entry_t *p = find_path_by_handle(c, h);
    if (!p || !p->transport_attached) return MQVPN_TX_FAILED;
    return path_transport_send(c, p, bufs, n, (const struct sockaddr *)&c->server_addr,
                               c->server_addrlen);
}

MQVPN_INTERNAL
int
mqvpn_client_test_next_primary_idx(const mqvpn_client_t *c, int from_idx)
{
    if (!c) return -1;
    return client_next_primary_idx(c, from_idx);
}

MQVPN_INTERNAL
int
mqvpn_client_test_classify_status(int status)
{
    return (int)cli_classify_status(status);
}

/* Test-only: attach a bare (calloc-zeroed, no xquic) conn to the client so
 * the once-flag latch can be exercised without a live connection. Free with
 * mqvpn_client_test_conn_free (cli_conn_destroy handles the all-NULL conn).
 * Hidden from libmqvpn.so's dynamic export table (not part of the public
 * ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_conn_alloc(mqvpn_client_t *c)
{
    if (!c || c->conn) return -1;
    cli_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) return -1;
    conn->client = c;
    c->conn = conn;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_free(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_conn_destroy(c);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tunnel_notified(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tunnel_notified;
}

/* Test-only: drive the real pre-establishment failure-signal path
 * (cli_signal_connect_fail) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_signal_connect_fail(mqvpn_client_t *c, int reason, int status)
{
    if (!c || !c->conn) return -1;
    cli_signal_connect_fail(c->conn, (mqvpn_error_t)reason, status);
    return 0;
}

/* Test-only: drive the real cb_h3_conn_close platform-notify gate
 * (cli_notify_conn_closed) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_notify_conn_closed(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_notify_conn_closed(c, c->conn);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tunnel_ok(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tunnel_ok;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_shutting_down(mqvpn_client_t *c, int v)
{
    if (!c) return -1;
    c->shutting_down = v;
    return 0;
}

/* Test-only: drive the real CONNECT-IP response-header scan
 * (cli_connect_ip_scan_headers) on the attached test conn with a fabricated
 * header section of n (name, value) pairs. The xqc_http_headers_t is built
 * here so tests don't need xquic types. */
MQVPN_INTERNAL
int
mqvpn_client_test_scan_headers(mqvpn_client_t *c, const char **names, const char **values,
                               int n)
{
    enum { SCAN_MAX = 8 };
    xqc_http_header_t hs[SCAN_MAX];

    if (!c || !c->conn || !names || !values || n < 0 || n > SCAN_MAX) return -1;
    memset(hs, 0, sizeof(hs));
    for (int i = 0; i < n; i++) {
        hs[i].name.iov_base = (void *)names[i];
        hs[i].name.iov_len = strlen(names[i]);
        hs[i].value.iov_base = (void *)values[i];
        hs[i].value.iov_len = strlen(values[i]);
    }
    xqc_http_headers_t hdrs = {0};
    hdrs.headers = hs;
    hdrs.count = (size_t)n;
    hdrs.capacity = SCAN_MAX;
    cli_connect_ip_scan_headers(c->conn, &hdrs);
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
MQVPN_INTERNAL
void
mqvpn_client_test_tcp_note_status(mqvpn_client_t *c, int status)
{
    if (c && c->conn) cli_connect_tcp_note_status(c, c->conn, status);
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_tcp_refused(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->tcp_lane_refused;
}
#endif

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_reorder(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->peer_reorder_supported;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_dedup_advertised(mqvpn_client_t *c, int v)
{
    if (!c || !c->conn) return -1;
    c->conn->dedup_advertised = v;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_dedup(const mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    return c->conn->peer_dedup_supported;
}

MQVPN_INTERNAL
int
mqvpn_client_test_conn_peer_sched(mqvpn_client_t *c, int *out_sched)
{
    if (!c || !c->conn) return -1;
    if (out_sched) *out_sched = c->conn->peer_sched;
    return c->conn->has_peer_sched;
}

MQVPN_INTERNAL
void
mqvpn_client_test_set_hold_extra_paths(mqvpn_client_t *c, int v)
{
    c->hold_extra_paths = v;
}

MQVPN_INTERNAL
int
mqvpn_client_test_hold_extra_paths(mqvpn_client_t *c)
{
    return c->hold_extra_paths;
}

/* Test-only: drive the real CONNECT-IP final-close handling
 * (cli_connect_ip_on_request_close) on the attached test conn. */
MQVPN_INTERNAL
int
mqvpn_client_test_request_close_connect_ip(mqvpn_client_t *c)
{
    if (!c || !c->conn) return -1;
    cli_connect_ip_on_request_close(c->conn);
    return 0;
}

MQVPN_INTERNAL
uint64_t
mqvpn_client_test_get_handshake_started_us(const mqvpn_client_t *c)
{
    if (!c) return 0;
    return c->handshake_started_us;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_handshake_started_us(mqvpn_client_t *c, uint64_t us)
{
    if (!c) return -1;
    c->handshake_started_us = us;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_handshake_stalled(const mqvpn_client_t *c, uint64_t now_us)
{
    if (!c) return -1;
    return client_handshake_stalled(c, now_us) ? 1 : 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_force_state(mqvpn_client_t *c, mqvpn_client_state_t s)
{
    if (!c) return -1;
    client_set_state(c, s);
    return 0;
}

/* P1 test-only: force the client into the ESTABLISHED + multipath_ready
 * shape that gates the Recovery/Stability timer block in
 * mqvpn_client_get_interest, without driving a real handshake. Writes the
 * connection-level c->state / c->multipath_ready directly (bypassing the
 * transition table); these are NOT path_entry_t lifecycle fields, so no
 * LINT-ALLOW is required. Hidden from libmqvpn.so's dynamic export table
 * (not part of the public ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_force_established(mqvpn_client_t *c)
{
    if (!c) return -1;
    c->state = MQVPN_STATE_ESTABLISHED;
    c->multipath_ready = 1;
    return 0;
}

/* Test-only: kill the live connection through xquic's REAL local-close
 * machinery WITHOUT the disconnect bookkeeping (shutting_down stays 0 and
 * the state is not forced to CLOSED). The close notify then runs the same
 * path as a peer/transport-initiated death — cli_conn_destroy plus the
 * reconnect arming when enabled — leaving the path slots exactly as a
 * genuine drop leaves them (stale). Exists because the QUIC idle timeout is
 * a fixed 120 s (mqvpn_conn_settings.c), far beyond unit-test budgets.
 * Hidden from libmqvpn.so's dynamic export table (not part of the public
 * ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_kill_conn(mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->engine) return -1;
    xqc_conn_close(c->engine, &c->conn->cid);
    xqc_engine_main_logic(c->engine);
    return 0;
}

/* Test-only: the current connection's datagram queue. _set_dgram_fq(c, 0)
 * frees it, so a test can reach the backpressure stop that a full xquic send
 * queue takes without one (the next connection gets a new queue);
 * _set_dgram_fq(c, 1) gives a test connection one. _dgram_fq_dropped returns
 * the packets the queue dropped, -1 without a queue. Hidden from
 * libmqvpn.so's dynamic export table (not part of the public ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_set_dgram_fq(mqvpn_client_t *c, int on)
{
    if (!c || !c->conn) return -1;
    mqvpn_dgram_fq_free(c->conn->dgram_fq);
    c->conn->dgram_fq =
        on ? mqvpn_dgram_fq_new(MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_QUANTUM) : NULL;
    return on && !c->conn->dgram_fq ? -1 : 0;
}

/* Test-only: closes the CONNECT-IP stream, the H3 connection stays open. */
MQVPN_INTERNAL
int
mqvpn_client_test_close_tunnel_stream(mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->conn->masque_request) return -1;
    return xqc_h3_request_close(c->conn->masque_request);
}

MQVPN_INTERNAL
int64_t
mqvpn_client_test_dgram_fq_dropped(const mqvpn_client_t *c)
{
    if (!c || !c->conn || !c->conn->dgram_fq) return -1;
    return (int64_t)mqvpn_dgram_fq_dropped(c->conn->dgram_fq);
}

/* Test-only: read the armed reconnect deadline (0 = disarmed). Lets tests
 * pin the disarm-on-manual-connect / re-arm-on-failure contract without
 * exposing the field publicly. Hidden from libmqvpn.so's dynamic export
 * table (not part of the public ABI). */
MQVPN_INTERNAL
uint64_t
mqvpn_client_test_get_reconnect_scheduled_us(const mqvpn_client_t *c)
{
    return c ? c->reconnect_scheduled_us : 0;
}

/* P1 test-only: seed c->next_wake_us — the xquic-requested wake that
 * mqvpn_client_get_interest starts `ms` from (normally set by
 * cb_set_event_timer). Lets a pure-function test observe whether the
 * Recovery timer block clamps or leaves the wake untouched. Hidden from
 * libmqvpn.so's dynamic export table (not part of the public ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_set_next_wake_us(mqvpn_client_t *c, uint64_t us)
{
    if (!c) return -1;
    c->next_wake_us = us;
    return 0;
}

static int
client_validate_new_args(const mqvpn_config_t *cfg, const mqvpn_client_callbacks_t *cbs)
{
    if (!cfg || !cbs) return 0;
    if (cbs->abi_version != MQVPN_CALLBACKS_ABI_VERSION) return 0;
    if (!cbs->tun_output || !cbs->tunnel_config_ready) return 0;
    return 1;
}

static void
client_init_handle(mqvpn_client_t *c, const mqvpn_config_t *cfg,
                   const mqvpn_client_callbacks_t *cbs, void *user_ctx)
{
    memcpy(&c->config, cfg, sizeof(*cfg));
    /* Clamp to the caller's struct_size: a platform built against an older
     * (shorter) callbacks struct must not be over-read — appended fields
     * stay NULL (c is calloc'd), which is the "callback unset" state. */
    size_t cbs_size = (cbs->struct_size && cbs->struct_size < sizeof(*cbs))
                          ? cbs->struct_size
                          : sizeof(*cbs);
    memcpy(&c->cbs, cbs, cbs_size);
    c->user_ctx = user_ctx; // lgtm[cpp/stack-address-escape]
    c->log_level = cfg->log_level;
    c->state = MQVPN_STATE_IDLE;
    c->next_path_handle = 1;
    mqvpn_ptb_bucket_init(&c->ptb_bucket);
    mqvpn_ptb_bucket_init(&c->err_bucket);
}

static void
client_destroy_engine(mqvpn_client_t *c)
{
    if (!c) return;
    if (c->engine) {
        xqc_engine_destroy(c->engine);
        c->engine = NULL;
    }
    if (c->xqc_clock_held) {
        mqvpn_xqc_clock_release();
        c->xqc_clock_held = 0;
    }
}

/* Finalise a slot's transport exactly once: harvest ops.get_stats into the
 * retired totals (a failing get_stats consumes nothing), then ops.release.
 * Never closes anything — the platform owns the socket. The lifecycle flag
 * transport_released is set by the FSM (TRANSPORT_RELEASED) or, at destroy,
 * left as is because the object is going away. */
static void
client_finalize_transport(mqvpn_client_t *c, path_entry_t *p)
{
    /* Snapshot, then clear the slot BEFORE calling out: transport callbacks
     * must not re-enter the library, but if one does (platform bug) it finds
     * an already-finalised slot (ops.send == NULL) and cannot trigger a
     * second release. */
    mqvpn_path_ops_t ops = p->ops;
    void *ctx = p->transport_ctx;
    memset(&p->ops, 0, sizeof(p->ops)); /* send == NULL: nothing installed */
    p->transport_ctx = NULL;

    mqvpn_transport_stats_t st = {0};
    if (ops.get_stats && ops.get_stats(ctx, &st) == MQVPN_OK) {
        c->retired_tx_sends += st.tx_sends;
        c->retired_tx_datagrams += st.tx_datagrams;
    }
    if (ops.release) ops.release(ctx);
}

/* Field-guarded prefix copy of a caller's ops table: an optional function
 * pointer is taken only when the caller's struct_size covers it whole, so a
 * struct_size ending partway through a field can never yield a garbage
 * non-NULL pointer (a byte-wise memcpy of a prefix could). `send` presence
 * is validated by the caller. */
static void
client_copy_path_ops(mqvpn_path_ops_t *dst, const mqvpn_path_ops_t *src)
{
    memset(dst, 0, sizeof(*dst));
    dst->struct_size = sizeof(*dst);
    dst->send = src->send;
    if (src->struct_size >=
        offsetof(mqvpn_path_ops_t, get_stats) + sizeof(src->get_stats))
        dst->get_stats = src->get_stats;
    if (src->struct_size >= offsetof(mqvpn_path_ops_t, release) + sizeof(src->release))
        dst->release = src->release;
}

/* Public udp_tx_* view: retired totals + every live ctx's cumulative snapshot. */
static void
client_tx_totals(const mqvpn_client_t *c, uint64_t *sends, uint64_t *datagrams)
{
    uint64_t s = c->retired_tx_sends, d = c->retired_tx_datagrams;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (p->transport_released || !p->ops.get_stats) continue;
        mqvpn_transport_stats_t st = {0};
        if (p->ops.get_stats(p->transport_ctx, &st) == MQVPN_OK) {
            s += st.tx_sends;
            d += st.tx_datagrams;
        }
    }
    *sends = s;
    *datagrams = d;
}

static void
client_reset_path_runtime(mqvpn_client_t *c, path_entry_t *p)
{
    /* Pre-reconnect cleanup: a slot that was ACTIVE/STANDBY/DEGRADED before
     * reconnect must drop xquic-side state and fall back to PENDING so the
     * lifecycle invariant holds. Dispatched via PATH_EVENT_CONN_RESET which
     * centralises the field clearing + state transition in path_on_conn_reset. */

    /* Observability state (not §3.3 lifecycle field) — clear directly so the
     * next stuck-PENDING window can warn. */
    p->last_residence_warn_at_us = 0;

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_CONN_RESET, &ctx);
}

static void
client_reset_paths_for_reconnect(mqvpn_client_t *c)
{
    c->multipath_ready = 0;
    c->wait_path_id_mask = 0;
    c->hold_extra_paths = 0;
    for (int i = 0; i < c->n_paths; i++) {
        client_reset_path_runtime(c, &c->paths[i]);
    }
    /* Try the next configured path next time so a dead first path
     * (e.g. interface up but no upstream connectivity) doesn't trap us. */
    c->primary_path_idx = client_next_primary_idx(c, c->primary_path_idx);
}

static int
client_reconnect_delay_sec(const mqvpn_client_t *c)
{
    int base = c->config.reconnect_interval_sec;
    if (!mqvpn_reconnect_interval_ok(base)) base = MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT;

    int delay = base;
    for (int i = 0; i < c->reconnect_attempts && delay < RECONNECT_BACKOFF_MAX_SEC; i++)
        delay *= 2;
    if (delay > RECONNECT_BACKOFF_MAX_SEC) delay = RECONNECT_BACKOFF_MAX_SEC;
    return delay;
}

static int
client_arm_reconnect_timer(mqvpn_client_t *c)
{
    int delay = client_reconnect_delay_sec(c);
    c->reconnect_attempts++;
    c->reconnect_scheduled_us = client_now_us(c) + (uint64_t)delay * 1000000;
    return delay;
}

/* ================================================================
 *  xquic engine callbacks
 * ================================================================ */

static void
cb_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    mqvpn_client_t *c = (mqvpn_client_t *)user_data;
    c->next_wake_us = wake_after;
}

static void
cb_xqc_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    mqvpn_client_t *c = (mqvpn_client_t *)user_data;
    if (!c->cbs.log) return;

    /* Reverse map: xquic→mqvpn for display severity. xquic enum is
     * REPORT=0, FATAL=1, ERROR=2, WARN=3, STATS=4, INFO=5, DEBUG=6.
     * This is intentionally NOT the inverse of mqvpn_xqc_log_level
     * (mqvpn_conn_settings.c) — the forward map shifts INFO→WARN to
     * suppress xquic's per-packet noise at the engine level; this reverse
     * map keeps incoming severity honest so a real xquic warning is shown
     * as a warning, not relabelled as INFO. Don't symmetrize the two. */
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

    /* Early filter: skip snprintf for messages below configured level */
    if (ml < c->log_level) return;

    char msg[512];
    snprintf(msg, sizeof(msg), "[xquic] %.*s", (int)size, (const char *)buf);
    /* xquic logs these at ERROR for every failed send, EAGAIN included;
     * path_transport_send reports send failures itself, rate-limited. */
    if (strstr(msg, "|error send mmsg|") || strstr(msg, "|write_socket error|")) return;
    c->cbs.log(ml, msg, c->user_ctx);
}

/* ─── UDP write callback (xquic → network) ─── */

/* Return code for a per-path send the slot's transport reported as failed.
 *
 * Per xquic's write_socket_ex contract (xquic.h xqc_socket_write_ex_pt),
 * XQC_SOCKET_ERROR triggers xqc_conn_should_close(), which tears down the
 * WHOLE connection once it is down to its last active path (active_path_count
 * < 2).
 *
 * Design: a send error is NEVER taken as proof of path death. Path life is
 * decided solely by the platform monitors (netlink_mon / route_mon), which
 * detach a dead path (transport_attached=0). While any path is still attached,
 * a failed send is downgraded to EAGAIN (xquic keeps the connection and
 * retries); only when the monitors have detached every path does the hard
 * XQC_SOCKET_ERROR propagate and close/reconnect.
 *
 * Send errors are untrustworthy on macOS because IP_BOUND_IF does not
 * restrict the route lookup to the bound device up front the way Linux's
 * SO_BINDTODEVICE does — it validates interface consistency against a lookup
 * on the SHARED routing tree. A failover on a DIFFERENT interface invalidates
 * cached routes, forcing surviving sockets to re-run the lookup, and while
 * the table is being reconstructed there may transiently be no route
 * consistent with the bound scope: a send on a perfectly healthy path
 * fails. This applies even to a sole remaining path (e.g. during the scoped
 * server-pin re-install window), so the downgrade deliberately covers the
 * single-path case too — do NOT "tighten" this guard to exclude the failing
 * path itself; that reintroduces the ~5s full reconnect (new tunnel IP) on
 * transient flux. Other platforms' sockets do not fail this way, so this
 * branch rarely fires there. */
static ssize_t
path_send_dead_retcode(const mqvpn_client_t *c)
{
    return (first_active_idx(c) >= 0) ? XQC_SOCKET_EAGAIN : XQC_SOCKET_ERROR;
}

/* A failing path is offered every burst xquic sends (it gets EAGAIN from
 * path_send_dead_retcode and retries), so its failures are reported at most
 * once per interval, with the count of those not reported. */
#define PATH_SEND_FAIL_LOG_INTERVAL_US (10 * 1000000ULL)

/* Offer n datagrams to the slot's transport (§ ABI 3 send contract).
 * Precondition: p->transport_attached. Folds the 0-return contract
 * violation into MQVPN_TX_FAILED (logged once per client), reports FAILED
 * results per slot at a bounded rate (above), and accounts
 * bytes_tx for the accepted prefix on both the client and the slot.*
 * The result MUST be mapped explicitly at every callsite, never handed
 * back to xquic as-is: MQVPN_TX_WOULD_BLOCK(-1) / MQVPN_TX_FAILED(-2) are
 * numerically equal to XQC_SOCKET_ERROR(-1) / XQC_SOCKET_EAGAIN(-2) with
 * the meanings SWAPPED, so a bare `return k;` would turn a transient block
 * into a connection teardown. */
static int
path_send_failed(path_entry_t *p)
{
    /* on a path still coming up, the reason it does not; once up, not one */
    if (p->status == MQVPN_PATH_PENDING) p->fail = MQVPN_PATH_FAIL_SEND;
    return MQVPN_TX_FAILED;
}

static int
path_transport_send(mqvpn_client_t *c, path_entry_t *p, const mqvpn_datagram_t *bufs,
                    unsigned n, const struct sockaddr *peer, socklen_t peerlen)
{
    int k = p->ops.send(p->transport_ctx, bufs, n, peer, peerlen);
    if (k == 0) {
        if (!c->tx_zero_return_logged) {
            c->tx_zero_return_logged = 1;
            LOG_W(c,
                  "transport: send returned 0 (contract violation), treating as FAILED");
        }
        k = MQVPN_TX_FAILED;
    }
    if (k == MQVPN_TX_WOULD_BLOCK) return k;
    if (k < 0) {
        uint64_t now = client_now_us(c);
        if (p->send_fail_log_at_us == 0 ||
            now - p->send_fail_log_at_us >= PATH_SEND_FAIL_LOG_INTERVAL_US) {
            int idx = (int)(p - c->paths);
            if (p->send_fail_unlogged)
                LOG_E(c, "path[%d] (%s): send failed (%u more since the last report)",
                      idx, p->name, p->send_fail_unlogged);
            else
                LOG_E(c, "path[%d] (%s): send failed", idx, p->name);
            p->send_fail_log_at_us = now;
            p->send_fail_unlogged = 0;
        } else {
            p->send_fail_unlogged++;
        }
        return path_send_failed(p);
    }
    if ((unsigned)k > n) k = (int)n; /* defensive: never trust more than offered */
    uint64_t bytes = 0;
    for (int i = 0; i < k; i++)
        bytes += bufs[i].len;
    c->bytes_tx += bytes;
    p->bytes_tx += bytes;
    return k;
}

/* Non-path-aware send. UNREACHABLE on the client by construction, and kept
 * only so the callback table stays complete: xquic dispatches here solely in
 * the `else` of `if (conn->transport_cbs.write_socket_ex)`, and
 * init_xquic_engine always registers write_socket_ex — which xquic in turn
 * requires (a NULL one makes a NAT-rebinding path challenge fail outright).
 * `conn->transport_cbs` is a one-shot copy of the engine's table with no
 * per-connection override, so no configuration can route traffic here. It is
 * therefore also untestable; do not write a unit test against it, and do not
 * let its slot selection drift from get_path_entry_for_send's. */
static ssize_t
cb_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    /* Prefer the rotated handshake primary (issue #46); fall back to any
     * still-attached slot if the primary was dropped mid-session. */
    int idx;
    int pidx = c->primary_path_idx;
    if (pidx < c->n_paths && c->paths[pidx].transport_attached)
        idx = pidx;
    else
        idx = first_active_idx(c);
    if (idx < 0) return XQC_SOCKET_ERROR; /* no transport at all: as before */

    mqvpn_datagram_t d = {buf, size};
    int k = path_transport_send(c, &c->paths[idx], &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(c);
}

static ssize_t
cb_write_socket_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                   const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    path_entry_t *p = get_path_entry_for_send(c, path_id);
    /* A dropped slot bound to this path_id is returned deliberately and
     * refused here (drop-window semantics: never fall through to a sibling). */
    if (!p || !p->transport_attached) return path_send_dead_retcode(c);

    mqvpn_datagram_t d = {buf, size};
    int k = path_transport_send(c, p, &d, 1, peer, peerlen);
    if (k >= 1) return (ssize_t)size;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(c);
}

#if defined(__linux__)
/* Batched send: xquic hands a burst (<= XQC_MAX_SEND_MSG_ONCE) for one path;
 * the transport decides how to put it on the wire (GSO / sendmmsg / one by
 * one) and reports the accepted prefix, which is exactly xquic's mmsg
 * contract.
 *
 * Return shape: a DATAGRAM COUNT, not a byte count. xquic's own header doc
 * for write_mmsg_ex says "bytes of data which is successfully sent" and is
 * wrong — xqc_send_burst feeds the value straight into
 * xqc_on_packets_send_burst, which dequeues that many packet_outs. Trust the
 * code, not the doc; "fixing" this to return bytes would corrupt the send
 * queue. The single-datagram callbacks below do return bytes (xquic tests
 * `sent != len`). */
static ssize_t
cb_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov, unsigned int vlen,
                 const struct sockaddr *peer, socklen_t peerlen, void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;
    path_entry_t *p = get_path_entry_for_send(c, path_id);
    if (!p || !p->transport_attached) return path_send_dead_retcode(c);
    if (vlen == 0) return 0;
    if (vlen > XQC_MAX_SEND_MSG_ONCE) vlen = XQC_MAX_SEND_MSG_ONCE;

    mqvpn_datagram_t bufs[XQC_MAX_SEND_MSG_ONCE];
    for (unsigned int i = 0; i < vlen; i++) {
        bufs[i].data = (const uint8_t *)msg_iov[i].iov_base;
        bufs[i].len = msg_iov[i].iov_len;
    }
    int k = path_transport_send(c, p, bufs, vlen, peer, peerlen);
    if (k >= 1) return (ssize_t)k;
    if (k == MQVPN_TX_WOULD_BLOCK) return XQC_SOCKET_EAGAIN;
    return path_send_dead_retcode(c);
}
#endif

/* ─── TLS callbacks ─── */

/* The name the server certificate must match: the configured TLS server
 * name, or the server host when unset. Shared by the connect path (SNI) and
 * the verifier callback so both sides agree on one name. */
static const char *
cli_effective_sni(const mqvpn_config_t *cfg)
{
    return cfg->tls_server_name[0] ? cfg->tls_server_name : cfg->server_host;
}

/* A rejected server certificate, whoever judged it (the platform verifier or
 * the library): one ERROR line and tunnel_closed(MQVPN_ERR_TLS) now, instead
 * of a plain close after the 3-PTO drain that follows the handshake alert; the
 * conn-close notify that comes later is gated by tunnel_notified. Runs inside
 * xqc_engine_main_logic: the platform handler must not re-enter libmqvpn
 * (documented on mqvpn_tunnel_closed_fn). */
static void
cli_report_cert_rejected(cli_conn_t *conn)
{
    LOG_E(conn->client, "TLS certificate verification failed");
    cli_signal_connect_fail(conn, MQVPN_ERR_TLS, 0);
}

int
mqvpn_client_cert_verify_flags(const mqvpn_config_t *cfg)
{
    if (cfg->insecure) return XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;
    if (cfg->has_server_pin || cfg->cert_verify_fn)
        return XQC_TLS_CERT_FLAG_NEED_VERIFY | XQC_TLS_CERT_FLAG_APP_VERIFY;
    return XQC_TLS_CERT_FLAG_NEED_VERIFY;
}

int
mqvpn_client_cert_check(const mqvpn_config_t *cfg, const unsigned char *const certs[],
                        const size_t cert_len[], size_t n_certs, const char *hostname)
{
    if (cfg->has_server_pin) {
        /* The pin is the only judge: every failure below rejects, never
         * falls through to the verifier. */
        uint8_t got[MQVPN_PIN_LEN];
        if (n_certs == 0 || !certs || !cert_len || !certs[0]) return -1;
        if (mqvpn_pin_from_cert_der(certs[0], cert_len[0], got) != 0) return -1;
        return mqvpn_auth_ct_compare((const char *)got, MQVPN_PIN_LEN,
                                     (const char *)cfg->server_pin, MQVPN_PIN_LEN) == 0
                   ? 0
                   : -1;
    }
    if (!cfg->cert_verify_fn) return -1;
    return cfg->cert_verify_fn(certs, cert_len, n_certs, hostname,
                               cfg->cert_verify_ctx) == 0
               ? 0
               : -1;
}

/* xquic hands us the chain the server presented (leaf first, DER). Reached
 * on every handshake when a pin or a verifier is configured (APP_VERIFY): the
 * pin, else the verifier, is the sole judge. Without either, xquic's legacy path
 * routes only an unknown issuer (X509 error 20) here; refusing it is a library-side
 * rejection like any other, reported by cb_cert_verify_failed, so this site
 * stays silent rather than report it twice. insecure never gets here:
 * verify_mode is NONE and xquic installs no callback. An empty chain is
 * rejected by the ssl library before this point. conn_user_data is always
 * the cli_conn_t passed to xqc_h3_connect. */
static int
cb_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
               void *conn_user_data)
{
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    const mqvpn_config_t *cfg = &conn->client->config;

    if (mqvpn_client_cert_check(cfg, certs, cert_len, certs_len,
                                cli_effective_sni(cfg)) == 0)
        return 0;
    /* No pin and no verifier: xquic's library path reports it (see above). */
    if (cfg->has_server_pin || cfg->cert_verify_fn) cli_report_cert_rejected(conn);
    return -1;
}

/* xquic's library-side verification (no verifier) rejected the server
 * certificate: self-signed, unknown issuer, expired, hostname mismatch. Notify
 * only, once per handshake; never under APP_VERIFY (cb_cert_verify reported
 * that) nor under insecure. */
static void
cb_cert_verify_failed(int x509_err, void *conn_user_data)
{
    (void)x509_err; /* the public reason is TLS whichever X509 error it was */
    cli_report_cert_rejected((cli_conn_t *)conn_user_data);
}

static void
cb_save_token(const unsigned char *t, unsigned tl, void *u)
{
    (void)t;
    (void)tl;
    (void)u;
}
static void
cb_save_session(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}
static void
cb_save_tp(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}

/* ─── H3 connection callbacks ─── */

static int cli_masque_start_tunnel(cli_conn_t *conn);

static int
cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    conn->h3_conn = h3_conn;
    conn->dgram_mss = xqc_h3_ext_datagram_get_mss(h3_conn);
    return 0;
}

static void
cb_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    cli_conn_t *conn = (cli_conn_t *)user_data;
    conn->dgram_mss = xqc_h3_ext_datagram_get_mss(h3_conn);
    LOG_I(conn->client, "handshake finished (dgram_mss=%zu)", conn->dgram_mss);
    client_set_state(conn->client, MQVPN_STATE_AUTHENTICATING);
    cli_masque_start_tunnel(conn);
}

/* Map a non-200 CONNECT-IP :status to a pre-establishment failure reason.
 * Pure → unit-testable without a live connection. Per RFC 9110 §15.5.2 (401) /
 * §15.5.4 (403) both signal auth failure. NB: the server currently sends 403
 * for max-clients too, so a full server legibly surfaces as AUTH; giving
 * capacity a distinct status (503→MAX_CLIENTS) needs a server-side change and
 * is a documented follow-up, out of this plan's client+iOS scope. */
static mqvpn_error_t
cli_classify_status(int status)
{
    switch (status) {
    case 401:
    case 403: return MQVPN_ERR_AUTH;
    default: return MQVPN_ERR_PROTOCOL; /* incl. status 0 = no headers seen */
    }
}

/* Fire tunnel_closed(reason) exactly once per conn for a pre-establishment
 * failure: a non-200 CONNECT-IP status, the tunnel stream closing before 200,
 * or (TLS) the platform verifier or the library rejecting the server
 * certificate from inside the handshake. Notifies only — it does not abort the request
 * in-core (cross-platform full-stop is a documented follow-up); iOS's onTunnelClosed
 * turns this into a startTunnel throw. A TLS reason also keeps cb_h3_conn_close from
 * reconnecting. */
static void
cli_signal_connect_fail(cli_conn_t *conn, mqvpn_error_t reason, int status_for_log)
{
    mqvpn_client_t *c = conn->client;
    if (conn->tunnel_notified) return; /* once (calloc-zeroed at conn start) */
    assert(!conn->tunnel_ok);          /* every caller gates on !tunnel_ok / non-200 */
    conn->tunnel_notified = 1;
    conn->notified_reason = reason;
    /* "CONNECT-IP request failed" is an e2e marker (scripts/ci_e2e/test_multiclient.sh)
     * and must keep printing once for the CONNECT-IP witnesses. A TLS
     * rejection never sent a request, so it stays silent here —
     * cli_report_cert_rejected already logged "TLS certificate verification
     * failed". */
    if (reason != MQVPN_ERR_TLS)
        LOG_W(c, "CONNECT-IP request failed (status=%d) → tunnel_closed(%d)",
              status_for_log, (int)reason);
    if (c->cbs.tunnel_closed) c->cbs.tunnel_closed(reason, c->user_ctx);
}

/* cb_h3_conn_close's platform notification, factored out so the once-flag
 * gate is unit-testable without a live xqc_h3_conn_t (xqc_h3_conn_get_errno
 * dereferences it unconditionally). Do NOT discriminate on conn->tunnel_ok
 * here: vendored xquic runs the stream close-notify BEFORE the conn
 * close-notify (xqc_conn.c destroys streams first), so cb_request_close has
 * already zeroed tunnel_ok by now — a tunnel_ok test would be always-false
 * and mislabel post-establishment drops as PROTOCOL. The once-flag alone
 * gives exactly-once and preserves CLOSED for a genuine post-establishment
 * drop. */
static void
cli_notify_conn_closed(mqvpn_client_t *c, cli_conn_t *conn)
{
    if (c->cbs.tunnel_closed && !conn->tunnel_notified)
        c->cbs.tunnel_closed(MQVPN_ERR_CLOSED, c->user_ctx);
}

static int
cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    mqvpn_client_t *c = conn->client;

    int err = xqc_h3_conn_get_errno(h3_conn);
    /* Grepped by scripts/ci_transport_smoke.py (VN_REACTION): reword it there too. */
    LOG_I(c, "connection closed (errno=%d)", err);

    /* Notify platform (skip if a pre-establishment failure already fired). */
    cli_notify_conn_closed(c, conn);

    /* the same server would present the same certificate on every retry */
    int cert_rejected = conn->tunnel_notified && conn->notified_reason == MQVPN_ERR_TLS;
    cli_conn_destroy(c);

    if (!c->shutting_down && c->config.reconnect_enable && !cert_rejected) {
        int delay = client_arm_reconnect_timer(c);
        LOG_I(c, "reconnecting in %d seconds (attempt %d)...", delay,
              c->reconnect_attempts);
        client_set_state(c, MQVPN_STATE_RECONNECTING);
        if (c->cbs.reconnect_scheduled) c->cbs.reconnect_scheduled(delay, c->user_ctx);
        return 0;
    }

    client_set_state(c, MQVPN_STATE_CLOSED);
    return 0;
}

/* ─── MASQUE tunnel start ─── */

/* Append `authorization: Bearer <auth_key>` when configured. auth_buf is
 * caller-owned and must stay live until xqc_h3_request_send_headers (the
 * header only holds an iovec into it). Returns the new header count. Shared
 * by cli_masque_start_tunnel and cli_tcp_lane_open_stream. */
static int
cli_append_auth_header(const mqvpn_client_t *c, xqc_http_header_t *hdrs, int hdr_count,
                       char *auth_buf, size_t auth_buf_len)
{
    if (c->config.auth_key[0] == '\0') return hdr_count;
    snprintf(auth_buf, auth_buf_len, "Bearer %s", c->config.auth_key);
    hdrs[hdr_count].name = (struct iovec){.iov_base = "authorization", .iov_len = 13};
    hdrs[hdr_count].value =
        (struct iovec){.iov_base = auth_buf, .iov_len = strlen(auth_buf)};
    hdrs[hdr_count].flags = 0;
    return hdr_count + 1;
}

static int
cli_masque_start_tunnel(cli_conn_t *conn)
{
    mqvpn_client_t *c = conn->client;
    cli_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) return -1;
    stream->conn = conn;
    stream->role = CLI_STREAM_ROLE_CONNECT_IP;

    xqc_h3_request_t *req = xqc_h3_request_create(c->engine, &conn->cid, NULL, stream);
    if (!req) {
        LOG_E(c, "xqc_h3_request_create failed");
        free(stream);
        return -1;
    }
    stream->h3_request = req;
    conn->masque_request = req;

    char authority[280];
    snprintf(authority, sizeof(authority), "%s:%d", c->config.server_host,
             c->config.server_port);

    char auth_value[300];

    xqc_http_header_t hdrs[10] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "connect-ip", .iov_len = 10},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    int hdr_count = 6;
    hdr_count =
        cli_append_auth_header(c, hdrs, hdr_count, auth_value, sizeof(auth_value));
    /* §19.2/§19.3: advertise the reorder capability only when locally enabled AND
     * the rx engine actually allocated — advertising with a NULL engine would make
     * the server stamp packets we then drop (one-way blackhole). */
    if (mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx)) {
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_NAME,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = MQVPN_REORDER_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_REORDER_HDR_VALUE) - 1};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
    }
    /* Advertise dedup only when this client sends redundant copies. */
    conn->dedup_advertised =
        c->config.redundant && c->config.redundant_dedup && conn->redundant_tx != NULL;
    if (conn->dedup_advertised) {
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_NAME,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = MQVPN_DEDUP_HDR_VALUE,
                           .iov_len = sizeof(MQVPN_DEDUP_HDR_VALUE) - 1};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
    }
    if (c->config.request_server_scheduler) {
        const char *sn = mqvpn_sched_to_name(c->config.scheduler);
        hdrs[hdr_count].name =
            (struct iovec){.iov_base = MQVPN_SCHED_HDR_NAME,
                           .iov_len = sizeof(MQVPN_SCHED_HDR_NAME) - 1};
        hdrs[hdr_count].value =
            (struct iovec){.iov_base = (void *)sn, .iov_len = strlen(sn)};
        hdrs[hdr_count].flags = 0;
        hdr_count++;
        c->hold_extra_paths = 1;
    }
    xqc_http_headers_t headers = {.headers = hdrs, .count = hdr_count, .capacity = 10};

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0) {
        LOG_E(c, "send Extended CONNECT: %zd", ret);
        conn->masque_request = NULL;
        xqc_h3_request_close(req);
        return -1;
    }

    conn->masque_stream_id = xqc_h3_stream_id(req);
    LOG_I(c, "Extended CONNECT sent (stream_id=%" PRIu64 ")", conn->masque_stream_id);
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* H2: open the per-flow CONNECT `:protocol=mqvpn-tcp` H3 request for a
 * freshly lwIP-accepted TCP-lane flow. NOT static — called cross-TU from
 * tcp_lane.c's accept callback (the one deliberate coupling point; prototype
 * lives in tcp_lane.h). Every failure path here is post-SYN-ACK, so it must
 * reject via mqvpn_tcp_lane_abort_pending — never fall the flow back to RAW.
 *
 * Returns 0 when the flow proceeds; nonzero (abort_pending's return,
 * propagated verbatim) when a failure path tore the flow down AND
 * tcp_abort()ed its pcb. This runs INSIDE lwIP's accept callback frame,
 * which must return ERR_ABRT in that case — lwIP's tcp_process would
 * otherwise keep using the freed pcb (see the contracts in tcp_lane.h). */
int
cli_tcp_lane_open_stream(void *client_ctx, void *flow_handle, const mqvpn_flow_key_t *key)
{
    mqvpn_client_t *c = (mqvpn_client_t *)client_ctx;
    cli_conn_t *conn = c->conn;
    if (!conn || !conn->h3_conn) {
        /* Accept fired without a live H3 connection (teardown race) — the
         * flow can never become real. */
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }

    cli_stream_t *stream = calloc(1, sizeof(*stream));
    if (!stream) {
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }
    stream->conn = conn;
    stream->role = CLI_STREAM_ROLE_CONNECT_TCP;

    xqc_stream_settings_t ss = {
        .recv_rate_bytes_per_sec = mqvpn_tcp_stream_recv_rate(c->config.recv_rate_limit),
    };
    xqc_h3_request_t *req = xqc_h3_request_create(
        c->engine, &conn->cid, ss.recv_rate_bytes_per_sec ? &ss : NULL, stream);
    if (!req) {
        /* Known v1 simplification: NULL here is transient stream-credit
         * exhaustion, treated as a reject instead of queue-and-retry.
         * The concurrent flow count is NOT the binding constraint: QUIC
         * MAX_STREAMS is cumulative-id based, and xquic's peer side extends
         * the limit by another initial_max_streams_bidi (default 1024) each
         * time an opened stream id crosses half the current allowance
         * (xqc_stream_do_create_flow_ctl), so credit tracks streams opened,
         * not streams still open. What remains reachable is a burst that
         * opens more than the outstanding allowance within one RTT, before
         * the peer's MAX_STREAMS lands — likelier now that the flow cap can
         * be configured up to 4096. That degrades to a reset (tcp_abort) for
         * the one flow, never a hang, which is why it stays a reject. */
        LOG_E(c, "connect-tcp: xqc_h3_request_create failed (stream credit?)");
        free(stream);
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }
    stream->h3_request = req;

    char authority[280];
    snprintf(authority, sizeof(authority), "%s:%d", c->config.server_host,
             c->config.server_port);

    /* Original inner destination — see mqvpn_tcp_lane_format_connect_path's
     * doc comment (tcp_lane.h) for the key-field byte-order contract and the
     * MQVPN_TCP_CONNECT_PATH_CAP worst-case sizing this relies on. A negative
     * return is inet_ntop failure (path left unwritten) — reject via the same
     * abort path the allocation failures above use, so the later strlen(path)
     * never reads an uninitialized buffer. Dead today (AF_INET6 hardcoded,
     * cap large enough) but guards a future refactor. */
    char path[MQVPN_TCP_CONNECT_PATH_CAP];
    if (mqvpn_tcp_lane_format_connect_path(path, sizeof(path), key) < 0) {
        LOG_E(c, "connect-tcp: could not format request path");
        xqc_h3_request_close(req); /* close notify frees stream */
        return mqvpn_tcp_lane_abort_pending(flow_handle);
    }

    char auth_value[300];

    /* 2026-07-03 wire decision: `:protocol` is "mqvpn-tcp" (NOT connect-tcp),
     * and deliberately NO capsule-protocol / mqvpn-reorder headers — the TCP
     * lane carries a raw byte relay, not capsules, and reorder is a
     * DATAGRAM-lane concern. */
    xqc_http_header_t hdrs[6] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "mqvpn-tcp", .iov_len = 9},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = authority, .iov_len = strlen(authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = path, .iov_len = strlen(path)},
         .flags = 0},
    };
    int hdr_count = 5;
    hdr_count =
        cli_append_auth_header(c, hdrs, hdr_count, auth_value, sizeof(auth_value));
    xqc_http_headers_t headers = {.headers = hdrs, .count = hdr_count, .capacity = 6};

    mqvpn_tcp_lane_bind_h3_request(flow_handle, req, stream);

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0 && ret != -XQC_EAGAIN) {
        LOG_E(c, "connect-tcp: send headers failed (%zd)", ret);
        /* Remove the flow before closing: the close notify (it frees
         * `stream`) may run inside the close call and must not find it.
         * abort_pending never closes H3 itself. */
        int aborted = mqvpn_tcp_lane_abort_pending(flow_handle);
        xqc_h3_request_close(req);
        return aborted;
    }

    LOG_D(c, "connect-tcp: stream %" PRIu64 " opened for %s", xqc_h3_stream_id(req),
          path);
    return 0;
}

/* H2/Task 10: uplink body send for the TCP lane. Cross-TU like
 * cli_tcp_lane_open_stream above (prototype in tcp_lane.h) — tcp_lane.c
 * never includes xquic headers, so xquic's return codes are normalized to
 * the MQVPN_TCP_LANE_H3_SEND_* contract at this boundary. len == 0 with
 * fin == 1 is the uplink half-close (xqc_h3_request_send_body documents the
 * fin-only shape; data may be NULL then). */
ssize_t
cli_tcp_lane_h3_send(void *h3_request, const uint8_t *buf, size_t len, int fin)
{
    /* xquic's send_body takes a non-const buffer but only reads from it. */
    ssize_t ret =
        xqc_h3_request_send_body((xqc_h3_request_t *)h3_request,
                                 (unsigned char *)(uintptr_t)buf, len, fin ? 1 : 0);
    if (ret == -XQC_EAGAIN) return MQVPN_TCP_LANE_H3_SEND_AGAIN;
    if (ret < 0) return MQVPN_TCP_LANE_H3_SEND_ERR;
    return ret;
}

/* H2/Task 11: downlink body recv for the TCP lane. Cross-TU like
 * cli_tcp_lane_h3_send above — same one-way boundary, same normalization
 * duty, opposite direction. xqc_h3_request_recv_body (third_party/xquic
 * src/http3/xqc_h3_request.c) writes *fin unconditionally on every call
 * (starts XQC_FALSE, may become true), including alongside n > 0: the final
 * DATA frame's bytes and its FIN can arrive in the SAME recv_body call, not
 * only as a separate zero-byte "fin-only" call — both shapes are real wire
 * behavior (confirmed by reading the vendored implementation), not a
 * simplification tcp_lane.c's caller may skip handling. */
ssize_t
cli_tcp_lane_h3_recv(void *h3_request, uint8_t *buf, size_t len, int *fin)
{
    unsigned char xfin = 0;
    ssize_t n = xqc_h3_request_recv_body((xqc_h3_request_t *)h3_request, buf, len, &xfin);
    if (n == -XQC_EAGAIN) return MQVPN_TCP_LANE_H3_RECV_AGAIN;
    if (n < 0) return MQVPN_TCP_LANE_H3_RECV_ERR;
    *fin = xfin ? 1 : 0;
    return n;
}

/* H2/Task 12: close-mapping RST direction for the TCP lane. Cross-TU like
 * cli_tcp_lane_h3_send/_recv above — wraps xqc_h3_request_close (sends
 * RESET_STREAM to the peer; h3_request_close_notify fires later when xquic
 * finally destroys the request struct, whatever the close reason). void:
 * every caller in tcp_lane.c has already unconditionally decided the flow
 * is dead, so there is no different action to take on success vs. failure
 * here (matches tcp_abort's void contract on the pcb side). */
void
cli_tcp_lane_h3_close(void *h3_request)
{
    xqc_h3_request_close((xqc_h3_request_t *)h3_request);
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

/* ─── Capsule parsing ─── */

static int
stream_append_capsules(cli_stream_t *s, const uint8_t *buf, size_t len)
{
    if (len == 0) return 0;
    size_t need = s->capsule_len + len;
    if (need > MAX_CAPSULE_BUF) return -1;
    if (need > s->capsule_cap) {
        size_t cap = s->capsule_cap ? s->capsule_cap * 2 : 4096;
        while (cap < need) {
            if (cap > SIZE_MAX / 2) {
                cap = need;
                break;
            }
            cap *= 2;
        }
        uint8_t *nb = realloc(s->capsule_buf, cap);
        if (!nb) return -1;
        s->capsule_buf = nb;
        s->capsule_cap = cap;
    }
    memcpy(s->capsule_buf + s->capsule_len, buf, len);
    s->capsule_len += len;
    return 0;
}

/* RFC 9484 §4.7.1: a prefix length is at most the address length, and no
 * address bit beyond it is set. */
static int
ip_prefix_wellformed(uint8_t ip_ver, const uint8_t *addr, uint8_t prefix)
{
    unsigned bits = ip_ver == 4 ? 32 : 128;
    if (prefix > bits) return 0;
    for (unsigned bit = prefix; bit < bits; bit++)
        if (addr[bit / 8] & (0x80u >> (bit % 8))) return 0;
    return 1;
}

/* Whether an ADDRESS_ASSIGN capsule payload is well formed (RFC 9484
 * §4.7.1): every Assigned Address parses to the end of the payload and has a
 * well-formed prefix. The platforms size the TUN's netmask from the prefix,
 * so one that is out of range must not reach them. 0 if well formed, -1 if
 * not. Declared in mqvpn_internal.h for the unit tests. */
int
mqvpn_address_assign_validate(const uint8_t *payload, size_t len)
{
    while (len > 0) {
        uint64_t req_id;
        uint8_t ip_ver, ip_addr[16], prefix;
        size_t ip_len = sizeof(ip_addr), consumed;
        if (xqc_h3_ext_connectip_parse_address_assign(payload, len, &req_id, &ip_ver,
                                                      ip_addr, &ip_len, &prefix,
                                                      &consumed) != XQC_OK)
            return -1;
        if (!ip_prefix_wellformed(ip_ver, ip_addr, prefix)) return -1;
        payload += consumed;
        len -= consumed;
    }
    return 0;
}

/* Returns -1 on a malformed capsule (RFC 9484 §4.7.1 and §4.7.3); the caller
 * fails the connection. */
static int
process_capsules(cli_stream_t *stream)
{
    cli_conn_t *conn = stream->conn;
    mqvpn_client_t *c = conn->client;

    while (stream->capsule_len > 0) {
        uint64_t cap_type;
        const uint8_t *payload;
        size_t cap_len, consumed;

        xqc_int_t xret =
            xqc_h3_ext_capsule_decode(stream->capsule_buf, stream->capsule_len, &cap_type,
                                      &payload, &cap_len, &consumed);
        if (xret != XQC_OK) break;

        if (cap_type == XQC_H3_CAPSULE_ADDRESS_ASSIGN) {
            if (mqvpn_address_assign_validate(payload, cap_len) != 0) {
                LOG_E(c, "ADDRESS_ASSIGN validation failed");
                return -1;
            }
            const uint8_t *ap = payload;
            size_t aremain = cap_len;
            while (aremain > 0) {
                uint64_t req_id;
                uint8_t ip_ver, ip_addr[16], prefix;
                size_t ip_len = 16, aa_consumed;
                xret = xqc_h3_ext_connectip_parse_address_assign(
                    ap, aremain, &req_id, &ip_ver, ip_addr, &ip_len, &prefix,
                    &aa_consumed);
                if (xret != XQC_OK) break;

                if (ip_ver == 4 && !conn->addr_assigned) {
                    memcpy(conn->assigned_ip, ip_addr, 4);
                    conn->assigned_prefix = prefix;
                    conn->addr_assigned = 1;
                    memcpy(c->assigned_ip, ip_addr, 4);
                    c->assigned_prefix = prefix;
                    LOG_I(c, "ADDRESS_ASSIGN: IPv4 %d.%d.%d.%d/%d", ip_addr[0],
                          ip_addr[1], ip_addr[2], ip_addr[3], prefix);
                } else if (ip_ver == 6 && !conn->addr6_assigned) {
                    memcpy(conn->assigned_ip6, ip_addr, 16);
                    conn->assigned_prefix6 = prefix;
                    conn->addr6_assigned = 1;
                    memcpy(c->assigned_ip6, ip_addr, 16);
                    c->assigned_prefix6 = prefix;
                    c->has_v6 = 1;
                    char v6s[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, ip_addr, v6s, sizeof(v6s));
                    LOG_I(c, "ADDRESS_ASSIGN: IPv6 %s/%d", v6s, prefix);
                }
                ap += aa_consumed;
                aremain -= aa_consumed;
            }
        } else if (cap_type == XQC_H3_CAPSULE_ROUTE_ADVERTISEMENT) {
            xret = xqc_h3_ext_connectip_validate_route_advertisement(payload, cap_len);
            if (xret != XQC_OK) {
                LOG_E(c, "ROUTE_ADVERTISEMENT validation failed");
                return -1;
            }
            /* Log routes but no action needed */
        }

        if (consumed < stream->capsule_len)
            memmove(stream->capsule_buf, stream->capsule_buf + consumed,
                    stream->capsule_len - consumed);
        stream->capsule_len -= consumed;
    }
    return 0;
}

/* ─── H3 request callbacks ─── */

/* H2/Task 12: peer sent RESET_STREAM — xquic is already tearing this
 * request down (verified against the vendored source: this notify fires
 * ONLY on RESET_STREAM frame reception, never on a clean bidi-FIN
 * completion or on STOP_SENDING alone — see tcp_lane.h's
 * mqvpn_tcp_lane_on_h3_closing doc for the full citation trail). CONNECT-IP
 * ignores this: the tunnel stream has no separate per-flow teardown
 * concept, and its own close is handled via cb_request_close/
 * h3_conn_close_notify instead — routing it here too would be a no-op
 * anyway (mqvpn_tcp_lane_on_h3_closing only exists for the TCP lane), so
 * the CONNECT-IP case is simply not routed. (void)err: the flow is dead
 * either way, no err-code-specific handling needed (deliberate
 * simplification, matching cb_h3_conn_close's coarse-grained treatment
 * elsewhere in this file). */
static void
cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err, void *user_data)
{
    (void)h3_request;
    (void)err;
    cli_stream_t *stream = (cli_stream_t *)user_data;
    if (!stream) return;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    if (stream->role == CLI_STREAM_ROLE_CONNECT_TCP && stream->conn) {
        mqvpn_tcp_lane_on_h3_closing(stream->conn->tcp_lane, stream);
    }
#endif
}

/* CONNECT-IP tunnel stream reached its final close notify. Stream closed
 * without reaching 200 → pre-establishment failure. A prior non-200 status
 * already latched (once-flag dedups); a bare RST-before-headers is a generic
 * PROTOCOL failure. This is what unblocks iOS when the server RSTs the
 * tunnel stream after 403.
 *
 * Not during a LOCAL shutdown: mqvpn_client_disconnect sets shutting_down
 * before xqc_conn_close, and xquic destroys streams before the conn
 * close-notify, so this callback fires for our own teardown too — that must
 * stay MQVPN_ERR_CLOSED (delivered by cli_notify_conn_closed), not a
 * spurious PROTOCOL connect failure. */
static void
cli_connect_ip_on_request_close(cli_conn_t *conn)
{
    if (!conn->tunnel_ok && !conn->client->shutting_down)
        cli_signal_connect_fail(conn, MQVPN_ERR_PROTOCOL, 0);
    conn->tunnel_ok = 0;
}

static int
cb_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    cli_stream_t *stream = (cli_stream_t *)user_data;
    if (stream) {
        /* Only the CONNECT-IP tunnel stream owns tunnel_ok — a closing
         * per-flow connect-tcp stream must not flip the tunnel dead. */
        if (stream->conn && stream->role == CLI_STREAM_ROLE_CONNECT_IP) {
            cli_connect_ip_on_request_close(stream->conn);
        }
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
        /* Task 12 (reconciliation G): this is the FINAL close notify for
         * ANY reason (clean bidi-FIN, RST, or an explicit close call) —
         * xqc_h3_request_destroy calls it unconditionally right before
         * freeing the request struct (verified: exactly one call site,
         * third_party/xquic src/http3/xqc_h3_stream.c). Route to
         * on_h3_closing BEFORE freeing the stream below so no path can ever
         * leave a flow with a dangling h3_request/stream pointer: a flow
         * that already went through a different teardown (RST from us,
         * on_stream_rejected, on_relay_error, or the RESET_STREAM
         * closing-notify above) is already removed, so this is an
         * idempotent no-op lookup miss for it; a flow that reached this
         * point via a clean bidi-FIN completion has ALSO already cleared
         * its f->stream to NULL (tcp_lane_finish_clean_close runs
         * synchronously well before xquic gets around to destroying the
         * request, and transitions the flow to a CLOSING routing-residency
         * marker rather than removing it outright — C1 — but either way
         * f->stream == NULL never matches a real stream pointer, so the
         * lookup below still misses) — this call exists
         * for the one remaining shape: a request that closes for some
         * OTHER reason without either teardown path having run first. */
        if (stream->conn && stream->role == CLI_STREAM_ROLE_CONNECT_TCP) {
            mqvpn_tcp_lane_on_h3_closing(stream->conn->tcp_lane, stream);
        }
#endif
        free(stream->capsule_buf);
        free(stream);
    }
    return 0;
}

static int
apply_mtu_cap(int cfg_mtu, int negotiated, mqvpn_client_t *c)
{
    if (cfg_mtu > 0) {
        if (cfg_mtu < negotiated) {
            LOG_D(c, "capping MTU %d to config MTU %d", negotiated, cfg_mtu);
            return cfg_mtu;
        }
        if (cfg_mtu > negotiated) {
            LOG_W(c, "config MTU %d exceeds negotiated MTU %d, using %d", cfg_mtu,
                  negotiated, negotiated);
        }
    }
    return negotiated;
}

/* Scan one CONNECT-IP response header section (:status 200 → tunnel_ok,
 * mqvpn-reorder echo → peer_reorder_supported). Split from
 * cli_connect_ip_on_headers so tests can drive it with a fabricated
 * xqc_http_headers_t (no live xqc_h3_request_t needed). */
static void
cli_connect_ip_scan_headers(cli_conn_t *conn, const xqc_http_headers_t *headers)
{
    mqvpn_client_t *c = conn->client;
    /* Exactly one FINAL (>=200) :status decides the conn. Seeded from the
     * conn so a section arriving after the decision (duplicate pseudo-header
     * in a crafted response, or a later trailer section) can never fire
     * cli_signal_connect_fail with tunnel_ok already set, nor resurrect
     * tunnel_ok on a conn whose failure is already latched. */
    int final_seen = conn->tunnel_ok || conn->tunnel_notified;
    int decided_200 = 0;  /* THIS section carried the deciding 200 */
    int reorder_echo = 0; /* THIS section carried the mqvpn-reorder echo */
    int dedup_echo = 0;   /* THIS section carried the mqvpn-dedup echo */
    int sched_echo = -1;  /* THIS section's mqvpn-scheduler value, -1 = none/invalid */

    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            const unsigned char *v = h->value.iov_base;
            /* A value that is not exactly 3 digits is malformed (st = -1). */
            int st = -1;
            if (h->value.iov_len == 3 && v[0] >= '0' && v[0] <= '9' && v[1] >= '0' &&
                v[1] <= '9' && v[2] >= '0' && v[2] <= '9') {
                st = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
            }
            if (st >= 100 && st < 200) {
                /* Interim response — not a final status; a client MUST be
                 * able to parse 1xx before the final response and MAY
                 * ignore it (RFC 9110 §15.2.1). */
                LOG_I(c, "tunnel interim status=%d, awaiting final response", st);
            } else if (final_seen) {
                LOG_W(c, "tunnel duplicate :status %d ignored", st);
            } else if (st == 200) {
                final_seen = 1;
                decided_200 = 1;
                conn->tunnel_ok = 1;
                LOG_I(c, "tunnel 200 OK");
            } else if (st < 0) {
                final_seen = 1;
                LOG_W(c, "tunnel malformed :status");
                cli_signal_connect_fail(conn, MQVPN_ERR_PROTOCOL, 0);
            } else {
                final_seen = 1;
                LOG_W(c, "tunnel non-200 status=%d", st);
                cli_signal_connect_fail(conn, cli_classify_status(st), st);
            }
        }
        if (mqvpn_reorder_header_match(h->name.iov_base, h->name.iov_len,
                                       h->value.iov_base, h->value.iov_len)) {
            reorder_echo = 1;
        }
        if (mqvpn_dedup_header_match(h->name.iov_base, h->name.iov_len, h->value.iov_base,
                                     h->value.iov_len)) {
            dedup_echo = 1;
        }
        if (h->name.iov_len == sizeof(MQVPN_SCHED_HDR_NAME) - 1 &&
            memcmp(h->name.iov_base, MQVPN_SCHED_HDR_NAME, h->name.iov_len) == 0) {
            sched_echo = mqvpn_sched_from_name_n(h->value.iov_base, h->value.iov_len);
        }
    }

    /* §19.2/§19.3: the server echoes mqvpn-reorder in its 200 response
     * only — accept the echo solely from the section that carried the
     * deciding 200 (order independent within it), so an echo smuggled into
     * an interim response or trailers can't enable TX stamping. */
    if (decided_200 && reorder_echo) {
        conn->peer_reorder_supported = 1;
        LOG_I(c, "peer advertised mqvpn-reorder; TX stamping enabled");
    } else if (decided_200 &&
               mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx)) {
        /* Reorder off on the server, or a server that speaks another format. */
        LOG_I(c, "server did not accept mqvpn-reorder; reorder is off for this "
                 "connection");
    }
    /* Same rule for the dedup echo; the log is once per establishment. */
    if (decided_200) {
        /* An echo nobody asked for is ignored: a server must not switch a client
         * that did not advertise (RedundantDedup off) to Context ID 4. */
        if (dedup_echo && conn->dedup_advertised) {
            conn->peer_dedup_supported = 1;
            LOG_I(c, "peer advertised mqvpn-dedup; redundant copies carry a sequence "
                     "number");
        } else if (!dedup_echo && conn->dedup_advertised) {
            LOG_I(c, "server did not accept mqvpn-dedup; copies reach the application");
        }
    }
    /* Same rule for the scheduler echo: deciding 200 section only. */
    if (decided_200 && sched_echo >= 0) {
        conn->has_peer_sched = 1;
        conn->peer_sched = sched_echo;
    }
}

/* CONNECT-IP tunnel stream: response headers arrived. */
static void
cli_connect_ip_on_headers(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    unsigned char fin = 0;

    xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
    if (headers) cli_connect_ip_scan_headers(stream->conn, headers);
}

/* Decide whether redundant copies carry a sequence number, from the datagram
 * capacity udp_mss (before any configured MTU cap; 0 = not known yet, which
 * decides nothing). Called wherever the TUN MTU is computed, and again when an
 * IPv6 address arrives. With room (no IPv6 address, or at least 1280 left for
 * the inner packet) dedup is on; with none it is off for the rest of the
 * connection and never turns on again, so a frame made plain at the queue exit
 * (mqvpn_dgram_strip_ext) never needs its header back. */
static void
cli_dedup_update(cli_conn_t *conn, size_t udp_mss)
{
    if (!conn->peer_dedup_supported || conn->dedup_state == CLI_DEDUP_OFF || !udp_mss)
        return;
    if (!conn->addr6_assigned || udp_mss >= IPV6_MIN_MTU + MQVPN_DEDUP_HDR_LEN) {
        conn->dedup_state = CLI_DEDUP_ACTIVE;
        return;
    }
    conn->dedup_state = CLI_DEDUP_OFF;
    LOG_I(conn->client, "dedup off for this connection: no room for its header above the "
                        "IPv6 minimum MTU");
}

/* The datagram capacity for an inner packet once xquic has reported a usable
 * one, 0 while it has not (no datagram MSS yet, or under 68). */
static size_t
cli_known_udp_mss(const cli_conn_t *conn)
{
    if (conn->dgram_mss == 0) return 0;
    size_t udp_mss =
        xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
    return udp_mss >= 68 ? udp_mss : 0;
}

static inline int
cli_dedup_on(const cli_conn_t *conn)
{
    return conn->dedup_state == CLI_DEDUP_ACTIVE;
}

/* The TUN MTU for @mtu, the largest inner packet a DATAGRAM carries: capped
 * by the configured MTU, less the reorder or dedup header when in use. Call after
 * cli_check_ipv6_mtu(), whose capacity check makes the IPv6 floor safe even
 * when the configured cap is 1280. */
static int
cli_tun_mtu(cli_conn_t *conn, int mtu)
{
    mqvpn_client_t *c = conn->client;
    mtu = apply_mtu_cap(c->config.tun_mtu, mtu, c);
    int reorder_on =
        c->config.reorder.mode != MQVPN_REORDER_OFF && conn->peer_reorder_supported;
    size_t ext = mqvpn_dgram_ext_overhead(reorder_on, cli_dedup_on(conn));
    mtu -= (int)ext;
    if (ext && conn->addr6_assigned && mtu < IPV6_MIN_MTU) mtu = IPV6_MIN_MTU;
    return mtu;
}

/* Close a connection whose CONNECT-IP response cannot be used, and report
 * @reason once. */
static void
cli_fail_conn(cli_conn_t *conn, mqvpn_error_t reason)
{
    conn->tunnel_ok = 0;
    xqc_conn_close(conn->client->engine, &conn->cid);
    cli_signal_connect_fail(conn, reason, 0);
}

static int
cli_check_ipv6_mtu(cli_conn_t *conn, int mtu)
{
    mqvpn_client_t *c = conn->client;
    mtu -= (int)mqvpn_dgram_ext_overhead(
        c->config.reorder.mode != MQVPN_REORDER_OFF && conn->peer_reorder_supported, 0);
    if (!conn->addr6_assigned || mtu >= IPV6_MIN_MTU) return 0;
    LOG_E(c, "IPv6 requires an inner MTU of at least 1280 (available=%d)", mtu);
    cli_fail_conn(conn, MQVPN_ERR_INVALID_ARG);
    return -1;
}

/* CONNECT-IP tunnel stream: capsule body + ADDRESS_ASSIGN → tunnel_config_ready.
 * Returns -1 on capsule buffer failure. */
static int
cli_connect_ip_on_body(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    cli_conn_t *conn = stream->conn;
    mqvpn_client_t *c = conn->client;
    unsigned char fin = 0;

    unsigned char buf[4096];
    ssize_t n;
    do {
        n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin);
        if (n <= 0) break;
        if (stream_append_capsules(stream, buf, (size_t)n) < 0) return -1;
        if (process_capsules(stream) < 0) {
            /* A malformed message is a stream error (RFC 9297 §3.3), and the
             * tunnel is this stream: fail the connection, which reconnects
             * or stops like any other close. */
            cli_fail_conn(conn, MQVPN_ERR_PROTOCOL);
            return 0;
        }
    } while (!fin);

    if (conn->tunnel_notified) return 0;

    /* Validate even if IPv6 arrives in a later ADDRESS_ASSIGN capsule. */
    int tun_mtu = IPV6_MIN_MTU;
    const size_t known_mss = cli_known_udp_mss(conn);
    if (known_mss) tun_mtu = (int)known_mss;
    if (cli_check_ipv6_mtu(conn, tun_mtu) < 0) return 0;
    cli_dedup_update(conn, known_mss);
    tun_mtu = cli_tun_mtu(conn, tun_mtu);

    /* Notify platform on ADDRESS_ASSIGN */
    if (conn->addr_assigned && c->state != MQVPN_STATE_ESTABLISHED &&
        c->state != MQVPN_STATE_TUNNEL_READY) {
        c->mtu = tun_mtu;

        /* Hybrid: learn the tunnel subnet for the classifier's TCP-lane
         * exclusion. The full rationale (server ACL denies the tunnel
         * subnet unconditionally → lane could only RST; RAW keeps intra-VPN
         * TCP working) and the v4 /24 and v6 /112 widening rules (with their pool-width
         * limitations) live on mqvpn_tunnel_subnet_learn / mqvpn_tunnel_prefix6_effective
         * and client_tunnel_subnet in classifier.h. Deliberately OUTSIDE the
         * MQVPN_HYBRID_TCP_LANE_ENABLED block: lane-less builds still
         * classify for counters and must report the same verdicts.
         * client_tunnel_subnet[0] is v4 (always learned here); [1] is the v6
         * tunnel subnet, learned only once an IPv6 address has actually been
         * assigned. The classifier's family-aware TCP-lane carve-out consumes
         * [1] for v6 flows exactly as it consumes [0] for v4 (see
         * classify()'s tunnel-subnet check), for the same reason: laning a
         * tunnel-subnet destination would only draw a server RESET, so it
         * stays RAW. */
        mqvpn_tunnel_subnet_learn(conn->assigned_ip, (int)conn->assigned_prefix,
                                  &c->config.hybrid.client_tunnel_subnet[0]);
        if (conn->addr6_assigned) {
            mqvpn_tunnel_subnet_learn_v6(conn->assigned_ip6, (int)conn->assigned_prefix6,
                                         &c->config.hybrid.client_tunnel_subnet[1]);
        }

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
        /* Sanitize the [Hybrid] block at its consumer, BEFORE the enabled
         * gate below (validate-at-consumer pattern — mirrors
         * mqvpn_reorder_config_validate at mqvpn_reorder_rx_new and the
         * server-side check in mqvpn_server_new): the INI/JSON loaders store
         * raw scalars, so an invalid block (e.g. TcpMaxFlows = 0) reaches
         * here unchecked and would size the lane's flow table from garbage.
         * PER-FIELD reset (mqvpn_hybrid_config_sanitize), never a
         * whole-block default reset: enabled and every valid field stay as
         * configured — an unrelated scalar typo must not silently disable
         * the whole TCP lane (nor, on the server side, drop ACL policy).
         * Warned per field; never a hard failure. Idempotent across
         * reconnects: the reset makes the config valid, so the warns fire
         * at most once per client. */
        {
            const char *bad_fields[8];
            int n_bad = mqvpn_hybrid_config_sanitize(&c->config.hybrid, bad_fields, 8);
            for (int i = 0; i < n_bad && i < 8; i++)
                LOG_W(c, "invalid [Hybrid] %s; using default", bad_fields[i]);
        }
        /* H2: bring up the lwIP TCP-lane stack now that the inner MTU is
         * resolved (lwIP derives each pcb's MSS from netif->mtu at accept
         * time). Gate mirrors the classifier's TCP-lane rule: enabled &&
         * tcp mode != raw. Alloc failure degrades to RAW (lwip_ctx stays
         * NULL), same policy as the reorder engines above. The !lwip_ctx
         * guard's stale-MTU case is unreachable today: this block only
         * re-fires for a NEW conn (reconnect destroys the old conn — and
         * its lwip_ctx — first), never twice on the same conn. */
        if (!conn->lwip_ctx && c->config.hybrid.enabled &&
            c->config.hybrid.tcp_mode != MQVPN_HYBRID_TCP_RAW) {
            conn->lwip_ctx = mqvpn_lwip_ctx_new(cli_lwip_clock_wrapper, c,
                                                cli_lwip_output_wrapper, c, tun_mtu);
            if (!conn->lwip_ctx)
                LOG_W(c, "lwIP ctx create failed; TCP lane disabled (RAW fallback)");
        }
        /* Flow table rides the same lifecycle. Coherence rule: tcp_lane is
         * created only when lwip_ctx exists, and a tcp_lane alloc failure
         * tears lwip_ctx back down — the ingress path guards on tcp_lane
         * alone and dereferences lwip_ctx. Hash seed mirrors the reorder
         * engines' per-conn derivation (client clock ^ conn_id; §6.2 needs
         * no peer agreement). */
        if (conn->lwip_ctx && !conn->tcp_lane) {
            uint64_t lane_seed = client_now_us(c) ^ ((uint64_t)c->conn_id << 32);
            conn->tcp_lane = mqvpn_tcp_lane_new(&c->config.hybrid, lane_seed, c,
                                                cli_lwip_clock_wrapper, c);
            if (!conn->tcp_lane) {
                LOG_W(c, "tcp_lane alloc failed; TCP lane disabled (RAW fallback)");
                mqvpn_lwip_ctx_free(conn->lwip_ctx);
                conn->lwip_ctx = NULL;
            } else {
                /* Task 8: accepted flows land in the lane's accept callback,
                 * which opens the per-flow H3 stream back through
                 * cli_tcp_lane_open_stream above. */
                mqvpn_lwip_ctx_set_accept_cb(conn->lwip_ctx, mqvpn_tcp_lane_lwip_accept,
                                             conn->tcp_lane);
                /* Surface the lane's pcb-pool clamp: a configured cap above
                 * the build profile's pool bound is silently reduced inside
                 * lane_new (by design), so this is the one place the
                 * operator learns their value was not honored. */
                uint32_t eff = mqvpn_tcp_lane_effective_max_flows(conn->tcp_lane);
                if (eff < c->config.hybrid.tcp_max_flows) {
                    LOG_W(c,
                          "hybrid: tcp_max_flows %u clamped to %u (lwIP pcb pool bound)",
                          c->config.hybrid.tcp_max_flows, eff);
                }
            }
        }
#endif

        /* Build tunnel info for callback */
        mqvpn_tunnel_info_t info = {0};
        info.struct_size = sizeof(info);
        memcpy(info.assigned_ip, conn->assigned_ip, 4);
        info.assigned_prefix = conn->assigned_prefix;
        /* Server IP is .1 in same subnet */
        memcpy(info.server_ip, conn->assigned_ip, 3);
        info.server_ip[3] = 1;
        info.server_prefix = conn->assigned_prefix;
        info.mtu = tun_mtu;
        if (conn->addr6_assigned) {
            memcpy(info.assigned_ip6, conn->assigned_ip6, 16);
            info.assigned_prefix6 =
                (uint8_t)mqvpn_tunnel_prefix6_effective(conn->assigned_prefix6);
            info.has_v6 = 1;
        }
        info.has_server_scheduler = conn->has_peer_sched;
        info.server_scheduler = conn->has_peer_sched ? conn->peer_sched : 0;

        /* The handshake validates only the bootstrap path (xquic path id 0):
         * drive it VALIDATING -> ACTIVE via the standard event. A replacement
         * path in the primary slot is still being validated by xquic and
         * waits for the validation poll after ESTABLISHED. */
        int pidx = c->primary_path_idx;
        if (c->n_paths > 0 && pidx < c->n_paths && c->paths[pidx].transport_attached &&
            c->paths[pidx].state == PATH_LC_VALIDATING &&
            c->paths[pidx].xqc_path_id == 0) {
            path_entry_t *pp = &c->paths[pidx];
            /* The connection started on a backup path (the primary was not
             * up, or a reconnect rotated onto the backup): tell the peer it
             * is STANDBY, so traffic moves to the primary once it is added. */
            int backup = client_path_is_backup(c, pp, 1);
            if (backup &&
                xqc_conn_mark_path_standby(c->engine, &conn->cid, 0) != XQC_OK) {
                LOG_W(c, "path %s: cannot mark the backup path standby", pp->name);
                backup = 0;
            }
            path_event_ctx_t v_ctx = {
                .validated_target = backup ? PATH_LC_STANDBY : PATH_LC_ACTIVE,
                .now_us = client_now_us(c),
            };
            path_on_event(c, pp, PATH_EVENT_VALIDATION_OK, &v_ctx);
        }

        client_set_state(c, MQVPN_STATE_TUNNEL_READY);
        LOG_D(c, "firing tunnel_config_ready callback");
        c->cbs.tunnel_config_ready(&info, c->user_ctx);
        c->reconnect_attempts = 0;
        if (c->config.request_server_scheduler) {
            const char *req = mqvpn_sched_to_name(c->config.scheduler);
            if (info.has_server_scheduler)
                LOG_I(c, "server scheduler: %s (requested %s)",
                      mqvpn_sched_to_name((mqvpn_scheduler_t)info.server_scheduler), req);
            else
                LOG_I(c, "server did not report its scheduler (requested %s)", req);
        }
        client_release_path_hold(c);
    }
    return 0;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* Parse the numeric ":status" pseudo-header out of a response header block.
 * Returns the parsed status code, or -1 if absent/malformed. Kept local
 * (not shared with cli_connect_ip_on_headers above): that function only
 * ever matches the exact literal "200", never needs a general numeric
 * range, and factoring a shared helper would mean touching the already-
 * shipped CONNECT-IP tunnel path for no behavioral gain here. */
static int
cli_connect_tcp_parse_status(xqc_http_headers_t *hdrs)
{
    for (int i = 0; i < (int)hdrs->count; i++) {
        xqc_http_header_t *h = &hdrs->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            size_t n = h->value.iov_len;
            char buf[8];
            if (n == 0 || n >= sizeof(buf)) return -1;
            memcpy(buf, h->value.iov_base, n);
            buf[n] = '\0';
            /* Reject strtol's leading-whitespace/sign lenience (" 200",
             * "+200") — a :status value must start with a digit. */
            if (buf[0] < '0' || buf[0] > '9') return -1;
            char *end = NULL;
            long v = strtol(buf, &end, 10);
            if (end == buf || *end != '\0' || v < 100 || v > 599) return -1;
            return (int)v;
        }
    }
    return -1;
}

/* The status half of cli_connect_tcp_on_headers. A 501 is the server's answer
 * to a protocol it does not serve, so a server without the lane refuses every
 * flow with it: latched for status.get, logged once per connection. */
static void
cli_connect_tcp_note_status(mqvpn_client_t *c, cli_conn_t *conn, int status)
{
    if (status != 501) return;
    if (!conn->tcp_lane_refused)
        LOG_W(c, "server does not serve TCP boost (mqvpn-tcp answered 501); TCP "
                 "connections through the tunnel are reset");
    conn->tcp_lane_refused = 1;
}

/* mqvpn-tcp CONNECT stream: response headers gate the flow. A 2xx moves the
 * flow PENDING_STREAM -> ACTIVE (uplink may now flow); anything else is a
 * rejection routed to the lane (Task 12 does the real tcp_abort + removal;
 * this only signals it). */
static void
cli_connect_tcp_on_headers(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    uint8_t fin = 0;
    xqc_http_headers_t *hdrs = xqc_h3_request_recv_headers(h3_request, &fin);
    if (!hdrs) return;

    int status = cli_connect_tcp_parse_status(hdrs);
    cli_connect_tcp_note_status(stream->conn->client, stream->conn, status);
    if (status >= 200 && status < 300) {
        mqvpn_tcp_lane_on_stream_established(stream->conn->tcp_lane, stream);
    } else {
        mqvpn_tcp_lane_on_stream_rejected(stream->conn->tcp_lane, stream);
    }
}

/* mqvpn-tcp CONNECT stream: response body. Routes to the per-flow downlink
 * pump (tcp_lane.c), which locates the flow by this stream's back-pointer
 * and drains xqc_h3_request_recv_body into lwIP via tcp_write.
 *
 * Return value contract — deliberately ALWAYS 0, never the pump's result:
 * verified against xquic (third_party/xquic src/http3/xqc_h3_stream.c)
 * that a negative return from h3_request_read_notify propagates up through
 * xqc_h3_stream_process_bidi -> xqc_h3_stream_process_in ->
 * XQC_H3_CONN_ERR, which closes the WHOLE H3/QUIC connection. That is the
 * correct behavior for cli_connect_ip_on_body's -1 (the CONNECT-IP request
 * IS the tunnel — if it's broken, the connection is dead anyway), but it
 * would be catastrophic here: one flow's relay error killing every other
 * TCP-lane flow AND the CONNECT-IP tunnel on the same connection. Fatal
 * downlink errors are instead handled entirely inside
 * mqvpn_tcp_lane_downlink_pump via mqvpn_tcp_lane_on_relay_error (routes
 * just this flow to CLOSING); Task 12 tears down only that flow's pcb/H3
 * request. */
static int
cli_connect_tcp_on_body(cli_stream_t *stream, xqc_h3_request_t *h3_request)
{
    (void)h3_request; /* the pump re-derives it from the flow via `stream` */
    mqvpn_tcp_lane_downlink_pump(stream->conn->tcp_lane, stream);
    return 0;
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

static int
cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                void *user_data)
{
    cli_stream_t *stream = (cli_stream_t *)user_data;

    switch (stream->role) {
    case CLI_STREAM_ROLE_CONNECT_IP:
        if (flag & XQC_REQ_NOTIFY_READ_HEADER)
            cli_connect_ip_on_headers(stream, h3_request);
        if (flag & XQC_REQ_NOTIFY_READ_BODY)
            return cli_connect_ip_on_body(stream, h3_request);
        return 0;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    case CLI_STREAM_ROLE_CONNECT_TCP:
        if (flag & XQC_REQ_NOTIFY_READ_HEADER)
            cli_connect_tcp_on_headers(stream, h3_request);
        /* READ_BODY is the common case; READ_EMPTY_FIN is the OTHER real
         * wire shape for a downlink close (third_party/xquic
         * src/http3/xqc_h3_request.c xqc_h3_request_on_recv_empty_fin):
         * fired standalone, WITHOUT READ_BODY, when a bodiless FIN STREAM
         * frame arrives after every previously-buffered body byte has
         * already been drained (read_flag == NULL at that point). Missing
         * this notify would mean a peer that FINs on an idle/fully-drained
         * stream never gets its downlink half-close observed — the flow
         * would hang forever waiting for a body notify that never comes.
         * cli_connect_tcp_on_body's recv_body call correctly reports this
         * as n==0 && *fin==1 either way (verified in the vendored source),
         * so one handler covers both notify shapes. */
        if (flag & (XQC_REQ_NOTIFY_READ_BODY | XQC_REQ_NOTIFY_READ_EMPTY_FIN))
            return cli_connect_tcp_on_body(stream, h3_request);
        return 0;
#endif
    }
    /* No default: -Wswitch-ready shape; unknown roles intentionally no-op. */
    return 0;
}

static int
cb_request_write(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    cli_stream_t *stream = (cli_stream_t *)user_data;
    switch (stream->role) {
    case CLI_STREAM_ROLE_CONNECT_IP:
        /* No consumer today — deliberately no plumbing (nothing withholds
         * uplink writes on the CONNECT-IP tunnel stream). */
        return 0;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    case CLI_STREAM_ROLE_CONNECT_TCP:
        /* Uplink re-arm: flush the flow's H3 retry queue and resume the
         * withheld lwIP receive window (Task 10). */
        return mqvpn_tcp_lane_on_h3_writable(stream->conn->tcp_lane, stream);
#endif
    }
    return 0;
}

/* ─── Datagram callbacks ─── */

/*
 * forward_inner_ip — post-process one de-stamped inner IP packet and hand it to
 * TUN. Shared by the RAW dispatch in cb_dgram_read AND the reorder RX deliver()
 * callback, so reordered packets get identical TTL/hop-limit + ICMP handling
 * (§5: both paths MUST be semantically identical). `pkt[0..len)` is the bare
 * inner IP packet (no reorder header).
 */
static void
forward_inner_ip(cli_conn_t *conn, const uint8_t *pkt, size_t len)
{
    mqvpn_client_t *c = conn->client;
    if (len < 1) return;

    uint8_t ip_ver = pkt[0] >> 4;
    if (len > PACKET_BUF_SIZE) return;

    if (ip_ver == 4) {
        if (len < IPV4_MIN_HDR) {
            LOG_D(c, "dgram: IPv4 too short (%zu bytes)", len);
            return;
        }
        if (pkt[8] <= 1) {
            if (c->conn && c->conn->addr_assigned)
                mqvpn_icmp_send_v4(c->cbs.tun_output, c->user_ctx, &c->err_bucket,
                                   mqvpn_clock_mono_ms(), c->conn->assigned_ip, 11, 0, 0,
                                   pkt, len);
            return;
        }
    } else if (ip_ver == 6) {
        if (len < IPV6_MIN_HDR || !conn->addr6_assigned) {
            LOG_D(c, "dgram: IPv6 too short or no addr6 (%zu bytes)", len);
            return;
        }
        if (pkt[7] <= 1) {
            if (c->conn && c->conn->addr6_assigned)
                mqvpn_icmp_send_v6(c->cbs.tun_output, c->user_ctx, &c->err_bucket,
                                   mqvpn_clock_mono_ms(), c->conn->assigned_ip6, 3, 0, 0,
                                   pkt, len);
            return;
        }
    } else {
        LOG_D(c, "dgram: unknown IP version %d", ip_ver);
        return;
    }

    /* The TTL / hop limit is decremented in a copy: pkt is xquic's buffer. */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *fwd_pkt = len <= sizeof(stack_buf) ? stack_buf : malloc(len);
    if (!fwd_pkt) return;
    memcpy(fwd_pkt, pkt, len);
    mqvpn_ip_dec_ttl(fwd_pkt, ip_ver);

    c->dgram_recv++;
    c->cbs.tun_output(fwd_pkt, len, c->user_ctx);
    if (fwd_pkt != stack_buf) free(fwd_pkt);
}

/* Reorder RX deliver() trampoline: routes in-order packets from the reorder
 * engine through the same forward_inner_ip post-processing. */
static void
cli_reorder_deliver(const uint8_t *pkt, size_t len, void *ctx)
{
    forward_inner_ip((cli_conn_t *)ctx, pkt, len);
}

static void
cb_dgram_read(xqc_h3_conn_t *h3_conn, const void *data, size_t data_len, void *user_data,
              uint64_t ts)
{
    (void)h3_conn;
    (void)ts;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    if (!conn) return;
    mqvpn_client_t *c = conn->client;
    if (!c->tun_active) return;

    uint64_t qsid = 0, ctx_id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    xqc_int_t xret = xqc_h3_ext_masque_unframe_udp((const uint8_t *)data, data_len, &qsid,
                                                   &ctx_id, &payload, &payload_len);
    if (xret != XQC_OK) {
        LOG_D(c, "dgram: unframe failed (xret=%d, data_len=%zu)", xret, data_len);
        return;
    }
    /* RFC 9297 §2.1: only datagrams of the tunnel request; RFC 9484 §6: a
     * Context ID this endpoint does not know is dropped silently. */
    if (qsid != conn->masque_stream_id / 4) {
        LOG_D(c, "dgram: qsid %" PRIu64 " is not the tunnel stream; dropping", qsid);
        return;
    }
    switch (ctx_id) {
    case MQVPN_CTX_IP: {
        uint8_t ver = payload_len ? (uint8_t)(payload[0] >> 4) : 0;
        if (ver != 4 && ver != 6) {
            LOG_D(c, "dgram: context 0 payload is not an IP packet; dropping");
            return;
        }
        forward_inner_ip(conn, payload, payload_len);
        return;
    }
    case MQVPN_CTX_REORDER:
        /* reorder_rx exists exactly when this client advertised mqvpn-reorder */
        if (!conn->reorder_rx) {
            LOG_D(c, "dgram: reorder context but rx engine off; dropping");
            return;
        }
        mqvpn_reorder_rx_on_packet(conn->reorder_rx, payload, payload_len,
                                   client_now_us(c));
        return;
    default: LOG_D(c, "dgram: unknown context ID %" PRIu64 "; dropping", ctx_id); return;
    }
}

static void cli_fq_drain(mqvpn_client_t *c, cli_conn_t *conn);

static void
cb_dgram_write(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    cli_conn_t *conn = (cli_conn_t *)user_data;
    if (!conn) return;
    mqvpn_client_t *c = conn->client;

    cli_fq_drain(c, conn);
    if (conn->backpressure) {
        conn->backpressure = 0;
        if (c->cbs.ready_for_tun) c->cbs.ready_for_tun(c->user_ctx);
    }
}

/* Shared by the xquic callbacks and the test hook. With redundant mode the
 * counters stay "one per original": the tracker returns 1 on the first ack /
 * the last loss of an original, -1 for an ordinary (untracked) datagram. */
static void
cli_dgram_notify(cli_conn_t *conn, uint64_t id, int acked)
{
    if (!conn) return;
    if (conn->redundant_tx) {
        int r = acked ? mqvpn_redundant_tx_on_acked(conn->redundant_tx, id)
                      : mqvpn_redundant_tx_on_lost(conn->redundant_tx, id);
        if (r != 1 && r != -1) return;
    }
    if (acked) {
        conn->dgram_acked_cnt++;
        conn->client->dgram_acked++;
    } else {
        conn->dgram_lost_cnt++;
        conn->client->dgram_lost++;
    }
}

static void
cb_dgram_acked(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    cli_dgram_notify((cli_conn_t *)ud, id, 1);
}

static int
cb_dgram_lost(xqc_h3_conn_t *h, uint64_t id, void *ud)
{
    (void)h;
    cli_dgram_notify((cli_conn_t *)ud, id, 0);
    return 0;
}

static void
cb_dgram_mss_updated(xqc_h3_conn_t *h, size_t mss, void *ud)
{
    (void)h;
    cli_conn_t *conn = (cli_conn_t *)ud;
    if (!conn) return;
    conn->dgram_mss = mss;
    mqvpn_client_t *c = conn->client;
    LOG_I(c, "datagram MSS updated: %zu", mss);

    if (c->tun_active) {
        size_t udp_mss =
            xqc_h3_ext_masque_udp_mss(mss, conn->masque_stream_id, MQVPN_CTX_IP);
        if (udp_mss >= 68) {
            int new_mtu = (int)udp_mss;
            if (cli_check_ipv6_mtu(conn, new_mtu) < 0) return;
            cli_dedup_update(conn, udp_mss);
            new_mtu = cli_tun_mtu(conn, new_mtu);
            if (new_mtu != c->last_notified_mtu) {
                c->mtu = new_mtu;
                c->last_notified_mtu = new_mtu;
                if (c->cbs.mtu_updated) c->cbs.mtu_updated(new_mtu, c->user_ctx);
            }
        }
    }
}

/* ─── Multipath helpers ─── */

/* Whether a path runs STANDBY. Under failover, a path is a backup when it
 * carries MQVPN_PATH_FLAG_BACKUP, so a primary that is dropped and added
 * again comes back AVAILABLE, and a path's role never depends on the paths
 * added before or after it. Under backup_fec the flag decides once a path
 * was added with it; until then every path but the bootstrap one (xquic
 * path id 0) is a backup, as before the flag existed. */
static int
client_path_is_backup(const mqvpn_client_t *c, const path_entry_t *p, int bootstrap)
{
    if (!mqvpn_sched_secondary_standby(c->config.scheduler)) return 0;
    if (c->config.scheduler == MQVPN_SCHED_FAILOVER || c->backup_flag_seen)
        return (p->flags & MQVPN_PATH_FLAG_BACKUP) != 0;
    return !bootstrap;
}

/* Call xqc_conn_create_path() for p. On OK, *out_path_id receives the new
 * xqc-side path_id; on fail it is 0. */
static xqc_int_t
create_xquic_path(mqvpn_client_t *c, const path_entry_t *p, uint64_t *out_path_id)
{
    int path_status = client_path_is_backup(c, p, 0) ? 1 : 0;
    *out_path_id = 0;
    return xqc_conn_create_path(c->engine, &c->conn->cid, out_path_id, path_status);
}

/* Classify an xqc_conn_create_path() result per spec §6.6. */
static activate_result_t
activate_classify(xqc_int_t ret)
{
    if (ret == 0) return ACTIVATE_OK;
    if (ret == -XQC_EMP_CREATE_PATH) return ACTIVATE_PERMANENT_FAIL;
    return ACTIVATE_TRANSIENT_FAIL;
}

/* PR4 — Call xqc_conn_create_path() and classify per spec §6.6.
 * On OK, *out_path_id receives the new xqc-side path_id; on fail it is 0.
 * The caller passes the classification + path_id into path_on_event()'s
 * ctx (RETRY_TIMER / MANUAL_REACTIVATE).
 *
 * requested: the platform asked for the path (mqvpn_client_reactivate_path).
 * A refusal for want of a path ID then marks the slot in wait_path_id_mask,
 * and reactivate_waiting_paths carries the request out when xquic has one.
 * The retry timer (requested = 0) marks nothing: its refused attempt is a
 * failed retry like any other. Any attempt xquic does not refuse that way
 * ends the wait. */
static activate_result_t
activate_via_xquic_classify(mqvpn_client_t *c, const path_entry_t *p, int requested,
                            uint64_t *out_path_id)
{
    xqc_int_t ret = create_xquic_path(c, p, out_path_id);
    uint32_t bit = 1u << (p - c->paths);
    if (ret != -XQC_EMP_NO_AVAIL_PATH_ID)
        c->wait_path_id_mask &= ~bit;
    else if (requested)
        c->wait_path_id_mask |= bit;
    return activate_classify(ret);
}

/* Create an xquic path for a secondary path entry. Thin caller — all state
 * mutation happens inside path_on_event(ACTIVATE_REQUESTED) per spec §6.6.
 *
 * xquic opens a new path only on the next unused path ID, and only once the
 * server has acknowledged a connection ID of ours for it
 * (xqc_conn_get_available_path_id): after the handshake, the server's ACKs
 * of the connection IDs we issue for every path ID make the path IDs usable
 * one after another, and past the path ID limit its MAX_PATH_ID grant adds
 * more. Until then xqc_conn_create_path() fails with
 * -XQC_EMP_NO_AVAIL_PATH_ID, and xquic calls ready_to_create_path_notify
 * again as soon as a path ID is usable. That is no failure of the path: the
 * slot stays PENDING for cb_ready_to_create_path, as before multipath was
 * ready, and spends neither a retry nor the retry delay on it. Returns -1
 * then, 0 otherwise.
 *
 * A backup path (client_path_is_backup) is created in STANDBY (path_status=1):
 * xquic's backup_fec scheduler routes only FEC repair symbols to it, and the
 * failover one no data while an AVAILABLE path works. Per xquic's public
 * API: 1 = STANDBY, anything else = AVAILABLE (xqc_conn_create_path() in xquic.h). */
static int
client_activate_path(mqvpn_client_t *c, path_entry_t *p, int idx)
{
    if (p->xquic_path_live) return 0;

    uint64_t new_id = 0;
    xqc_int_t ret = create_xquic_path(c, p, &new_id);
    if (ret == -XQC_EMP_NO_AVAIL_PATH_ID) {
        LOG_I(c, "path[%d] activate: no path ID available yet, waiting for one", idx);
        return -1;
    }
    activate_result_t r = activate_classify(ret);
    LOG_I(c, "path[%d] activate: result=%s id=%llu", idx,
          r == ACTIVATE_OK               ? "OK"
          : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                         : "TRANSIENT",
          (unsigned long long)new_id);

    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = client_now_us(c),
    };
    path_on_event(c, p, PATH_EVENT_ACTIVATE_REQUESTED, &ctx);
    return 0;
}

/* Activate every path currently in PATH_LC_PENDING, in slot order, until
 * xquic has no path ID for one (see client_activate_path): it would refuse
 * the paths after it alike, and they all wait for the next
 * ready_to_create_path notification. Returns -1 then, 0 otherwise.
 *
 * PR3 translator: the legacy predicate (xquic_path_live=0 && transport_attached=1)
 * is now expressed by the PENDING lifecycle state. CREATE_WAIT slots (also
 * have xquic_path_live=0) are correctly skipped — they wait for their retry
 * timer in tick(), not for re-activation here. */
static int
activate_pending_paths(mqvpn_client_t *c)
{
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        if (p->state != PATH_LC_PENDING) continue;
        if (client_activate_path(c, p, i) < 0) return -1;
    }
    return 0;
}

static int reactivate_slot_eligible(const path_entry_t *p);

/* Carry out each reactivation in wait_path_id_mask, in slot order, until
 * xquic has no path ID for one again: the same attempt and event as in
 * mqvpn_client_reactivate_path(). The bit of a slot that call would refuse
 * by now is dropped. */
static void
reactivate_waiting_paths(mqvpn_client_t *c)
{
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        uint32_t bit = 1u << i;
        if (!(c->wait_path_id_mask & bit)) continue;
        if (reactivate_slot_eligible(p) != MQVPN_OK) {
            c->wait_path_id_mask &= ~bit;
            continue;
        }
        uint64_t new_id = 0;
        activate_result_t r = activate_via_xquic_classify(c, p, 1, &new_id);
        if (c->wait_path_id_mask & bit) return; /* no path ID again */
        LOG_I(c, "path[%d] path ID available, reactivating: result=%s id=%llu", i,
              r == ACTIVATE_OK               ? "OK"
              : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                             : "TRANSIENT",
              (unsigned long long)new_id);
        path_event_ctx_t ctx = {
            .result = r,
            .new_xqc_path_id = new_id,
            .now_us = client_now_us(c),
        };
        path_on_event(c, p, PATH_EVENT_MANUAL_REACTIVATE, &ctx);
    }
}

/* End the post-request hold (TUNNEL_READY): secondary paths may now activate.
 * If multipath_ready is still 0, cb_ready_to_create_path activates later. */
static void
client_release_path_hold(mqvpn_client_t *c)
{
    if (!c->hold_extra_paths) return;
    c->hold_extra_paths = 0;
    if (c->multipath_ready && c->config.multipath) activate_pending_paths(c);
}

/* ─── Multipath callbacks ─── */

static void
cb_ready_to_create_path(const xqc_cid_t *cid, void *conn_user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;

    c->multipath_ready = 1;
    if (!c->config.multipath || c->hold_extra_paths) return;

    if (activate_pending_paths(c) < 0) return; /* none left for the waiting paths */
    reactivate_waiting_paths(c);
}

MQVPN_INTERNAL
void
mqvpn_client_test_reset_paths_for_reconnect(mqvpn_client_t *c)
{
    client_reset_paths_for_reconnect(c);
}

MQVPN_INTERNAL
void
mqvpn_client_test_ready_to_create_path(mqvpn_client_t *c)
{
    cb_ready_to_create_path(NULL, c->conn);
}

MQVPN_INTERNAL
void
mqvpn_client_test_release_path_hold(mqvpn_client_t *c)
{
    client_release_path_hold(c);
}

/* PR4 — path_recreate_backoff relocated to path_state_machine.c
 * (declaration in path_state_machine.h). */

/* Test-only wrapper: drives the synchronous activation failure path via
 * path_on_event(). Hidden from libmqvpn.so's dynamic export table (not
 * part of public ABI). The event chosen depends on current state — fresh
 * PENDING slots take ACTIVATE_REQUESTED, retry-armed slots (CREATE_WAIT /
 * DEGRADED) take RETRY_TIMER. */
MQVPN_INTERNAL
int
mqvpn_client_apply_path_activation_failure(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                           uint64_t now_us)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.result = ACTIVATE_TRANSIENT_FAIL, .now_us = now_us};
    path_event_t ev = (p->state == PATH_LC_PENDING) ? PATH_EVENT_ACTIVATE_REQUESTED
                                                    : PATH_EVENT_RETRY_TIMER;
    path_on_event(c, p, ev, &ctx);
    return 0;
}

/* Test-only wrapper: drives the permanent path-create failure path via
 * path_on_event(). Hidden from libmqvpn.so's dynamic export table. */
MQVPN_INTERNAL
int
mqvpn_client_test_apply_path_create_permanent_failure(mqvpn_client_t *c,
                                                      mqvpn_path_handle_t handle)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.result = ACTIVATE_PERMANENT_FAIL,
                            .now_us = client_now_us(c)};
    path_event_t ev = (p->state == PATH_LC_PENDING) ? PATH_EVENT_ACTIVATE_REQUESTED
                                                    : PATH_EVENT_RETRY_TIMER;
    path_on_event(c, p, ev, &ctx);
    return 0;
}

/* PR3 test-only wrapper: forces a slot into VALIDATING with the given
 * xqc_path_id (so find_path_by_xqc_id can resolve later). Hidden from
 * libmqvpn.so's dynamic export table.
 *
 * §7.1 visibility=hidden test wrapper: seed VALIDATING-shape invariants
 * directly so tests can pin transitions without spinning up xquic. Each
 * direct write carries a LINT-ALLOW trailer for check_lifecycle_field_writes.sh. */
MQVPN_INTERNAL
int
mqvpn_client_test_force_validating(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                   uint64_t xqc_path_id)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    /* Force the slot into VALIDATING — the invariants for VALIDATING
     * require transport_attached=1, transport_released=0, xquic_path_live=1,
     * recreate_after_us=0 (see path_invariant_check in path_state_machine.c).
     * transport_released is the one input NOT seeded below: it comes from
     * mqvpn_client_add_path, which every caller runs first (as it used to
     * supply the fd). That needs no runtime guard. A caller that skipped
     * add_path entirely has no slot at all, so find_path_by_handle above
     * returns NULL and this returns -1 before anything is seeded. The
     * reachable misuse is a slot whose transport is not attached — never
     * added, or already released, which path_entry_init and the release path
     * both leave at transport_released=1 — and that fails VALIDATING's
     * attached_ok assertion in the path_invariant_check at the end of this
     * function. The wrapper is test-only and its callers
     * run from the Debug build, where that check is compiled in. */
    p->transport_attached = 1;    /* LINT-ALLOW: test wrapper seed */
    p->xquic_path_live = 1;       /* LINT-ALLOW: test wrapper seed */
    p->xqc_path_id = xqc_path_id; /* LINT-ALLOW: test wrapper seed */
    p->recreate_after_us = 0;     /* LINT-ALLOW: test wrapper seed */
    p->path_stable_since_us = 0;  /* LINT-ALLOW: test wrapper seed */
    p->recreate_retries = 0;      /* LINT-ALLOW: test wrapper seed */
    set_path_state_with_log(c, p, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
    path_invariant_check(p);
    return 0;
}

MQVPN_INTERNAL
void
mqvpn_client_test_validation_ok(mqvpn_client_t *c, mqvpn_path_handle_t h)
{
    path_entry_t *p = c ? find_path_by_handle(c, h) : NULL;
    if (!p) return;
    path_event_ctx_t ctx = {.validated_target = PATH_LC_ACTIVE,
                            .now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_VALIDATION_OK, &ctx);
    path_invariant_check(p);
}

/* PR3 test-only: seed a path slot's Stability-timer inputs
 * (path_stable_since_us + xquic_path_live) so the Stability-timer block in
 * mqvpn_client_get_interest can be exercised without a live xquic engine
 * driving the VALIDATING -> ACTIVE transition that normally sets them. This
 * is the parallel of the Recovery-timer seed used by the recovery tests
 * (recreate_after_us via apply_path_activation_failure). Pass xquic_live=0 to
 * model a stability anchor left on a path xquic no longer considers live — the
 * block must stay inert in that case (guard: path_stable_since_us > 0 &&
 * xquic_path_live). Does NOT run path_invariant_check: it deliberately writes
 * a non-lifecycle-consistent shape to isolate the get_interest read path.
 * Hidden from libmqvpn.so's dynamic export table (not part of the public ABI). */
MQVPN_INTERNAL
int
mqvpn_client_test_set_path_stable_us(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                     uint64_t stable_since_us, int xquic_live)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    p->path_stable_since_us = stable_since_us; /* LINT-ALLOW: test wrapper seed */
    p->xquic_path_live = xquic_live ? 1 : 0;   /* LINT-ALLOW: test wrapper seed */
    return 0;
}

/* PR3 test-only wrapper: forces a slot into VALIDATING then dispatches
 * path_on_event(XQUIC_REMOVED). Used by test_api to pin the
 * VALIDATING -> CREATE_WAIT dispatch without spinning up a live xquic
 * engine. Hidden from libmqvpn.so's dynamic export table. */
MQVPN_INTERNAL
int
mqvpn_client_test_force_validating_then_remove(mqvpn_client_t *c,
                                               mqvpn_path_handle_t handle,
                                               uint64_t xqc_path_id)
{
    if (mqvpn_client_test_force_validating(c, handle, xqc_path_id) < 0) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_XQUIC_REMOVED, &ctx);
    return 0;
}

static int path_xquic_abandon_due(const path_entry_t *p);

/* Test-only: expose the shared abandon-emission predicate by handle so tests
 * can pin that a live primary (xqc_path_id 0) is abandoned on removal.
 * Hidden from libmqvpn.so's dynamic export table. */
MQVPN_INTERNAL
int
mqvpn_client_test_abandon_due(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return -1;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return -1;
    return path_xquic_abandon_due(p);
}

/* PR3 test-only getter: expose internal lifecycle state name + recreate_retries
 * by handle so tests can pin transitions that don't change the public
 * 5-state projection (e.g. CREATE_WAIT and PENDING both map to PENDING).
 * Returns the lifecycle name (static string, never NULL on success), writes
 * recreate_retries to *out_retries. Returns NULL on bad input. Hidden from
 * libmqvpn.so's dynamic export table. */
MQVPN_INTERNAL
const char *
mqvpn_client_test_get_path_state_name(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                      int *out_retries)
{
    if (!c) return NULL;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return NULL;
    if (out_retries) *out_retries = p->recreate_retries;
    return path_lifecycle_name(p->state);
}

/* PR4 — cb_path_removed is a thin caller that dispatches
 * PATH_EVENT_XQUIC_REMOVED. State-aware retry-target dispatch (VALIDATING ->
 * CREATE_WAIT, ACTIVE/STANDBY -> DEGRADED, CLOSED_DROPPED -> FREE on cleanup)
 * is centralised in path_on_xquic_removed in path_state_machine.c. */
static void
cb_path_removed(const xqc_cid_t *cid, uint64_t path_id, void *conn_user_data)
{
    (void)cid;
    cli_conn_t *conn = (cli_conn_t *)conn_user_data;
    mqvpn_client_t *c = conn->client;

    path_entry_t *p = find_path_by_xqc_id(c, path_id);
    if (!p) {
        LOG_D(c, "cb_path_removed: no slot for path_id=%" PRIu64, path_id);
        return;
    }

    LOG_I(c, "xquic removed path: path_id=%" PRIu64 " iface=%s state=%s", path_id,
          p->name, path_lifecycle_name(p->state));

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_XQUIC_REMOVED, &ctx);
}

/* ─── Connection destroy (Level 2) ─── */

static void
cli_conn_destroy(mqvpn_client_t *c)
{
    if (!c->conn) return;

    cli_conn_t *conn = c->conn;

    /*
     * Note: h3_conn and masque_request are owned by the xquic engine.
     * When the connection is closed normally, xquic releases them via
     * the close notify callbacks. We only need to free the conn struct.
     *
     * For reconnect (Level 2 teardown), the connection close callbacks
     * have already been invoked by xquic before we reach here, so
     * h3_conn/masque_request are already invalid.
     */
    conn->h3_conn = NULL;
    conn->masque_request = NULL;
    conn->tunnel_ok = 0;
    conn->addr_assigned = 0;
    conn->addr6_assigned = 0;

    if (conn->reorder_tx) {
        mqvpn_reorder_tx_free(conn->reorder_tx);
        conn->reorder_tx = NULL;
    }
    if (conn->reorder_rx) {
        mqvpn_reorder_rx_free(conn->reorder_rx);
        conn->reorder_rx = NULL;
    }
    mqvpn_redundant_tx_free(conn->redundant_tx);
    conn->redundant_tx = NULL;
    mqvpn_dgram_fq_free(conn->dgram_fq);
    conn->dgram_fq = NULL;

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* Teardown contract: tcp_lane BEFORE lwip_ctx — flow teardown will
     * eventually abort pcbs, which needs the stack still alive. */
    if (conn->tcp_lane) {
        mqvpn_tcp_lane_free(conn->tcp_lane);
        conn->tcp_lane = NULL;
    }
    if (conn->lwip_ctx) {
        mqvpn_lwip_ctx_free(conn->lwip_ctx);
        conn->lwip_ctx = NULL;
    }
#endif

    free(conn);
    c->conn = NULL;
}

/* ─── Scheduler precondition predicate (used by client + server) ─── */

bool
mqvpn_check_scheduler_preconditions(mqvpn_scheduler_t scheduler, int n_paths)
{
    return scheduler == MQVPN_SCHED_BACKUP_FEC && n_paths < 2;
}

#include "mqvpn_engine_keys.h"

/* ─── Start a QUIC/H3 connection ─── */

static int
cli_start_connection(mqvpn_client_t *c)
{
    /* Invariant: starting requires no live connection. Every legitimate
     * entry satisfies it — initial connect from IDLE never created one,
     * and both reconnect entries (tick_reconnect, manual connect from
     * RECONNECTING) run only after cb_h3_conn_close destroyed and NULLed
     * c->conn. The reachable violation is a re-entrant lifecycle call: the
     * pre-start slot reset fires path_event synchronously (documented
     * contract), and an observer calling mqvpn_client_connect() from there
     * would otherwise start a SECOND connection whose c->conn overwrite
     * makes a later close notify free the wrong connection. Refuse instead. */
    if (c->conn) {
        LOG_W(c, "connection start refused: a connection already exists");
        return -1;
    }

    c->handshake_timed_out = 0;          /* a new attempt */
    for (int i = 0; i < c->n_paths; i++) /* a failed send names only its attempt */
        if (c->paths[i].fail == MQVPN_PATH_FAIL_SEND)
            c->paths[i].fail = MQVPN_PATH_FAIL_NONE;
    c->conn_id++;
    cli_conn_t *conn = calloc(1, sizeof(*conn));
    if (!conn) return -1;
    conn->client = c;

    int multipath = c->config.multipath ? 1 : 0;

    /* Guard: primary path must be platform-attached before we create the
     * xquic connection (avoids leaking an xquic conn on early bail-out). */
    if (c->n_paths > 0 && c->primary_path_idx < c->n_paths) {
        path_entry_t *pp = &c->paths[c->primary_path_idx];
        if (!pp->transport_attached) {
            LOG_W(c, "primary path[%s] not ready (attached=%d state=%s)", pp->name,
                  pp->transport_attached, path_lifecycle_name(pp->state));
            goto cleanup;
        }
    }

    /* Connection settings — see src/mqvpn_conn_settings.c for the full body. */
    xqc_conn_settings_t cs;
    mqvpn_conn_settings_input_t cs_input = {
        .is_server = false,
        .enable_multipath = (multipath != 0),
        .scheduler = c->config.scheduler,
        .cc = c->config.cc,
        .init_max_path_id = c->config.init_max_path_id,
        .path_mtu = c->config.path_mtu,
        .pmtud = c->config.pmtud != 0,
        .reorder = c->config.reorder.mode != MQVPN_REORDER_OFF,
        .dedup = c->config.redundant && c->config.redundant_dedup,
        .recv_rate_bytes_per_sec = c->config.recv_rate_limit,
        .reinjection = c->config.reinjection,
        .reinj_srtt_factor_pct = c->config.reinj_srtt_factor_pct,
        .reinj_hard_deadline_ms = c->config.reinj_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = c->config.reinj_deadline_lower_bound_ms,
        /* set by init_xquic_engine, which runs in mqvpn_client_new() before
         * any cli_start_connection() — connect and reconnect alike */
        .defer_send_flush = (c->tx_batch != 0),
        .disable_bbr2_fast_convergence = (c->config.bbr2_fast_convergence == 0),
        .disable_bbr2_rttvar_compensation = (c->config.bbr2_rttvar_compensation == 0),
    };
    mqvpn_build_conn_settings(&cs_input, &cs);
    /* Read back from the built settings, so this is the flag set xquic is
     * handed. The "bbr2 flags: " line is byte-identical on both endpoints. */
    if (!c->bbr2_flags_logged &&
        cs.cong_ctrl_callback.xqc_cong_ctl_init == xqc_bbr2_cb.xqc_cong_ctl_init) {
        uint32_t f = cs.cc_params.cc_optimization_flags;
        LOG_I(c, "bbr2 flags: fast_convergence=%s rttvar_compensation=%s",
              (f & XQC_BBR2_FLAG_FAST_CONVERGENCE) ? "on" : "off",
              (f & XQC_BBR2_FLAG_RTTVAR_COMPENSATION) ? "on" : "off");
        c->bbr2_flags_logged = 1;
    }

    if (c->config.reinjection == MQVPN_REINJ_DEADLINE) {
        /* Read back from the just-built cs, not the raw config: this
         * reflects the 0->default fallback AND the lower<=hard clamp
         * applied in mqvpn_apply_reinjection(). */
        LOG_I(c,
              "reinjection enabled: mode=deadline factor_pct=%d hard_ms=%d lower_ms=%d",
              (int)(cs.reinj_flexible_deadline_srtt_factor * 100 + 0.5),
              (int)(cs.reinj_hard_deadline / 1000),
              (int)(cs.reinj_deadline_lower_bound / 1000));
        if (!c->config.hybrid.enabled) {
            LOG_W(c, "reinjection mode=deadline protects only stream traffic; hybrid "
                     "lane is disabled, effect limited to control streams");
        }
    } else if (c->config.reinjection == MQVPN_REINJ_IDLE) {
        LOG_I(c, "reinjection enabled: mode=%s",
              mqvpn_reinj_to_name(c->config.reinjection));
    }

    if (c->config.redundant) {
        char ports[MQVPN_REDUNDANT_MAX_PORTS * 6 + 4] = "all";
        for (int i = 0, o = 0; i < c->config.n_redundant_ports; i++) {
            int n = snprintf(ports + o, sizeof(ports) - (size_t)o, "%s%u", i ? "," : "",
                             (unsigned)c->config.redundant_ports[i]);
            if (n < 0 || (size_t)n >= sizeof(ports) - (size_t)o) break;
            o += n;
        }
        LOG_I(c, "redundant mode enabled: ports=%s", ports);
        if (c->config.scheduler == MQVPN_SCHED_BACKUP_FEC)
            LOG_W(c, "redundant mode has no effect with scheduler backup_fec (the "
                     "second path stays on standby)");
    }

    /* One owner of the certificate decision, readable from the config alone:
     * insecure → none (xquic never calls cb_cert_verify); pin or verifier → the
     * platform or pin, on every handshake (APP_VERIFY); otherwise the library's root
     * store + hostname check. insecure must stay first: it takes precedence
     * over a verifier (mqvpn_client_new warned about that). */
    xqc_conn_ssl_config_t ssl_cfg;
    memset(&ssl_cfg, 0, sizeof(ssl_cfg));
    ssl_cfg.cert_verify_flag = mqvpn_client_cert_verify_flags(&c->config);

    const char *sni = cli_effective_sni(&c->config);

    const xqc_cid_t *cid =
        xqc_h3_connect(c->engine, &cs, NULL, 0, sni, 0, &ssl_cfg,
                       (struct sockaddr *)&c->server_addr, c->server_addrlen, conn);
    if (!cid) {
        LOG_E(c, "xqc_h3_connect failed");
        goto cleanup;
    }

    /* cid may be misaligned inside xquic's internal structures */
    memcpy(&conn->cid, (const void *)cid, sizeof(conn->cid));
    if (conn->h3_conn) xqc_h3_ext_datagram_set_user_data(conn->h3_conn, conn);

    /* Primary path: xquic synchronously creates path_id 0 as part of conn
     * creation. PR4 transitions PENDING -> VALIDATING via direct write
     * (LINT-ALLOW marker) since no xqc_conn_create_path() is called and
     * EVENT_ACTIVATE_REQUESTED would be a semantic mismatch (no activation
     * attempt was made). Spec §8.1 "special invariant site". */
    if (c->n_paths > 0 && c->primary_path_idx < c->n_paths) {
        path_entry_t *pp = &c->paths[c->primary_path_idx];
        pp->xqc_path_id = 0;     /* LINT-ALLOW: primary bootstrap */
        pp->xquic_path_live = 1; /* LINT-ALLOW: primary bootstrap */
        set_path_state_with_log(c, pp, PATH_LC_VALIDATING, PATH_REASON_ACTIVATE_OK);
        path_invariant_check(pp);
    }

    c->conn = conn; /* ownership transfer — cleanup won't free */

    conn->dgram_fq = mqvpn_dgram_fq_new(MQVPN_DGRAM_FQ_MAX_BYTES, MQVPN_DGRAM_FQ_QUANTUM);
    if (!conn->dgram_fq)
        LOG_W(c, "datagram queue alloc failed; dropping datagrams xquic cannot take");

    if (c->config.redundant) {
        conn->redundant_tx = mqvpn_redundant_tx_new();
        if (!conn->redundant_tx)
            LOG_W(c, "redundant mode alloc failed; sending without redundancy");
    }
    /* §5: create the reorder shim engines when locally enabled. TX stamping
     * stays gated on peer_reorder_supported (set later by negotiation), so until
     * then everything is sent RAW. RX is created so we can accept stamped
     * datagrams as soon as the peer advertises support. The hash seeds need not
     * match the peer (§6.2); derive them from the client clock + conn_id. */
    if (c->config.reorder.mode != MQVPN_REORDER_OFF) {
        uint64_t seed_base = client_now_us(c) ^ ((uint64_t)c->conn_id << 32);
        conn->reorder_tx = mqvpn_reorder_tx_new(&c->config.reorder, seed_base);
        conn->reorder_rx = mqvpn_reorder_rx_new(
            &c->config.reorder, seed_base ^ 0x9e3779b9, cli_reorder_deliver, conn);
        if (!conn->reorder_tx || !conn->reorder_rx) {
            LOG_W(c, "reorder engine alloc failed; falling back to RAW");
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

    conn = NULL;

    LOG_I(c, "connecting to %s:%d (multipath=%d, paths=%d)", c->config.server_host,
          c->config.server_port, multipath, c->n_paths);
    return 0;

cleanup:
    free(conn);
    return -1;
}

/* ================================================================
 *  Public API — Lifecycle
 * ================================================================ */


/* Create xquic engine with transport + H3 + datagram callbacks. Returns 0 on success. */
static int
init_xquic_engine(mqvpn_client_t *c)
{
    const mqvpn_config_t *cfg = &c->config;
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = cb_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = cb_xqc_log_write,
                .xqc_log_write_stat = cb_xqc_log_write,
            },
    };

    /* The receive times handed to xqc_engine_packet_process() come from
     * client_now_us(), so xquic's timers must run on the same clock: the
     * injected one (Android: CLOCK_BOOTTIME) or the library's. xquic's clock
     * is process-wide (see mqvpn_clock.c), so take a share of it; it is
     * refused while another client or a server runs on a different clock. */
    if (mqvpn_xqc_clock_acquire(cfg->clock_fn, cfg->clock_ctx) != 0) {
        LOG_E(c, "another client or server of this process runs on a different "
                 "clock (xquic's clock is process-wide)");
        return -1;
    }
    c->xqc_clock_held = 1;
    if (cfg->clock_fn) engine_cbs.realtime_ts = mqvpn_xqc_clock_now;
    engine_cbs.monotonic_ts = mqvpn_xqc_clock_now;

    xqc_transport_callbacks_t tcbs = {
        .write_socket = cb_write_socket,
        .write_socket_ex = cb_write_socket_ex,
        .save_token = cb_save_token,
        .save_session_cb = cb_save_session,
        .save_tp_cb = cb_save_tp,
        .cert_verify_cb = cb_cert_verify,
        .cert_verify_failed_notify = cb_cert_verify_failed,
        .ready_to_create_path_notify = cb_ready_to_create_path,
        .path_removed_notify = cb_path_removed,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) goto fail;
    xconfig.cfg_log_level = mqvpn_xqc_log_level(cfg->log_level);
    if (mqvpn_engine_keys_set_client(&xconfig) != 0) goto fail;

#if defined(__linux__)
    /* tx_batch is recorded rather than re-derived: cli_start_connection()
     * feeds this same flag to conn_settings.defer_send_flush, so the deferred
     * flush cannot outlive the batch callback it exists to fill. Running the
     * GSO capability probe and emitting its "udp-gso: " marker are the POSIX
     * bind's job (src/bind/posix.c); the kernel GSO sockopt itself and the
     * per-send cmsg live beside it in posix_offload.c. */
    if (mqvpn_tx_batch_register(cfg->udp_gso, cb_write_mmsg_ex, &tcbs, &xconfig))
        c->tx_batch = 1;
#endif

    c->engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl, &engine_cbs,
                                  &tcbs, c);
    if (!c->engine) goto fail;

    /* H3 callbacks */
    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = cb_h3_conn_create,
                .h3_conn_close_notify = cb_h3_conn_close,
                .h3_conn_handshake_finished = cb_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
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
    if (xqc_h3_ctx_init(c->engine, &h3_cbs) != XQC_OK) goto fail;

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(c->engine, &h3s);
    return 0;

fail:
    client_destroy_engine(c);
    return -1;
}

mqvpn_client_t *
mqvpn_client_new(const mqvpn_config_t *cfg, const mqvpn_client_callbacks_t *cbs,
                 void *user_ctx)
{
    if (!client_validate_new_args(cfg, cbs)) return NULL;

    mqvpn_client_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;

    client_init_handle(c, cfg, cbs, user_ctx);

    /* insecure=1 means xquic never consults cert_verify_cb (verify_mode NONE),
     * so a configured verifier is silently dead. Config is final here, so
     * warn once at creation rather than on every (re)connect. */
    if (c->config.insecure && c->config.cert_verify_fn)
        LOG_W(c, "insecure=1 overrides the configured certificate verifier: "
                 "the server certificate will not be checked");
    if (c->config.insecure && c->config.has_server_pin)
        LOG_W(c, "insecure=1 overrides the configured server pin: "
                 "the server certificate will not be checked");

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* Load-time visibility for the lane's pcb-pool clamp: the value is
     * silently reduced at lane creation (by design — see tcp_lane.c), and
     * the establishment-time warn is easy to miss in production. Surface
     * the override where the operator reads startup logs. Judge the
     * SANITIZED value — tunnel setup expands 0 to the library default,
     * which on the iOS profile already exceeds the pool bound. */
    {
        mqvpn_hybrid_config_t hcfg = c->config.hybrid;
        (void)mqvpn_hybrid_config_sanitize(&hcfg, NULL, 0);
        if (hcfg.enabled && hcfg.tcp_mode != MQVPN_HYBRID_TCP_RAW &&
            hcfg.tcp_max_flows > mqvpn_tcp_lane_pool_flow_bound()) {
            LOG_W(c,
                  "hybrid: configured tcp_max_flows %u exceeds lwIP pcb pool bound "
                  "%u and will be clamped at tunnel setup",
                  hcfg.tcp_max_flows, mqvpn_tcp_lane_pool_flow_bound());
        }
    }
#endif

    if (init_xquic_engine(c) < 0) {
        client_destroy_engine(c);
        free(c);
        return NULL;
    }

    return c;
}

/* One definition of the client's deferred-flush gate (the server's twin is
 * svr_flush_deferred_sends): drive the engine once iff the batched send path
 * is engaged and something can be queued — tunnel_ok is exactly the
 * precondition on_tun_packet enforces, so nothing can be queued before it,
 * and running the engine mid-handshake can tear the connection down
 * (ASan-caught on test_client_disconnect_from_connecting). */
static void
cli_flush_deferred_sends(mqvpn_client_t *c)
{
    if (c->tx_batch && c->engine && c->conn && c->conn->tunnel_ok)
        xqc_engine_main_logic(c->engine);
}

void
mqvpn_client_destroy(mqvpn_client_t *client)
{
    if (!client) return;

    /* The flush below can close the connection (send error, timer).
     * shutting_down suppresses the reconnect branch of cb_h3_conn_close —
     * NOT every callback: state_changed and tunnel_closed can still fire
     * from inside this destroy, exactly as they can from inside
     * mqvpn_client_disconnect. That is the documented contract (see
     * mqvpn_client_destroy in libmqvpn.h): consumers must not touch the
     * handle after calling destroy, including from callbacks it fires. */
    client->shutting_down = 1;

    /* Same reason as in mqvpn_client_disconnect: destroy must not silently
     * drop datagrams the API already accepted but the caller has not ticked
     * out yet. Best-effort, like the disconnect-time flush: one engine pass
     * cannot drain what the socket refuses (EAGAIN residue is dropped by
     * the engine teardown below) — see the disconnect comment. */
    cli_flush_deferred_sends(client);

    /* Transmit-side offload summary — the TX counterpart of the "udp-rx: "
     * line platform_linux.c emits at teardown. Emitted after the flush
     * above so a short run's final deferred burst is counted; the engine
     * teardown below sends nothing (xqc_engine_destroy destroys its queued
     * connections outright rather than closing them), so no datagram can
     * land after this line and the totals are final here. Unconditional —
     * including udp_gso=0 — so e2e and bench parse one stable line per run
     * regardless of configuration.
     * Deliberately NOT prefixed "udp-gso: ": that prefix is an enablement
     * marker whose absence is asserted when UdpGso=false. */
    uint64_t tx_sends, tx_datagrams;
    client_tx_totals(client, &tx_sends, &tx_datagrams);
    LOG_I(client, MQVPN_UDP_TX_LINE_FMT, tx_sends, tx_datagrams, client->config.udp_gso);

    client_destroy_engine(client);
    cli_conn_destroy(client);

    /* Whole-object teardown finalises every ctx the platform still has
     * attached (no released-notification is expected after destroy). The
     * native sockets stayed open through the engine teardown above because
     * the final flush may have sent on them; the platform closes them next. */
    for (int i = 0; i < client->n_paths; i++) {
        path_entry_t *p = &client->paths[i];
        if (!p->transport_released) client_finalize_transport(client, p);
    }
    free(client);
}

int
mqvpn_client_connect(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    /* Re-entrancy fence: the reset/bootstrap below fire callbacks
     * synchronously; a callback re-entering connect() mid-transaction must
     * be refused (see the in_connect field comment). */
    if (c->in_connect) {
        LOG_W(c, "connect() re-entered from a client callback; rejected");
        return MQVPN_ERR_INVALID_ARG;
    }

    if (!mqvpn_state_transition_valid(c->state, MQVPN_STATE_CONNECTING))
        return MQVPN_ERR_INVALID_ARG;

    c->in_connect = 1;

    /* Manual re-establishment from RECONNECTING (the transition table's only
     * other entry into CONNECTING): run the same pre-start reset the internal
     * retry path (tick_reconnect) runs. The dead connection's slots still
     * carry xquic-side bindings — xquic never fires path_removed_notify on
     * conn destroy — plus stale ACTIVE/DEGRADED states and multipath_ready=1.
     * Starting on them force-writes a DEGRADED primary to VALIDATING (Debug
     * invariant abort) and leaves stale-ACTIVE secondaries permanently
     * un-activatable (activate_pending_paths is PENDING-only: silent
     * multipath loss). Also disarm the pending retry so tick_reconnect cannot
     * start a second connection on top of this one; on start failure below
     * the timer is re-armed, so a failed manual attempt cannot strand a
     * RECONNECTING client with automatic retry disabled. */
    int from_reconnecting = (c->state == MQVPN_STATE_RECONNECTING);
    if (from_reconnecting) {
        c->reconnect_scheduled_us = 0;
        client_reset_paths_for_reconnect(c);
    }

    /* Warn if the scheduler choice has unmet path-count preconditions.
     * This is a snapshot at connect time — adding a second path later via
     * mqvpn_client_add_path() resolves the underlying issue but does
     * not retract the warning. Acceptable tradeoff: the warning is
     * informational only and the typical backup_fec deployment configures
     * both paths before connect(). */
    if (mqvpn_check_scheduler_preconditions(c->config.scheduler, c->n_paths)) {
        LOG_W(c,
              "backup_fec scheduler is most effective with >=2 paths; "
              "currently %d path(s) configured",
              c->n_paths);
    }

    /* Warn if backup_fec was selected via the public API on a build that
     * lacks FEC — mqvpn_apply_scheduler() will silently downgrade to MINRTT.
     * The CLI parser rejects "backup_fec" earlier in this case, but direct
     * libmqvpn API consumers (e.g. JNI/Kotlin SDK in M3) don't go through
     * the parser. */
#if !defined(XQC_ENABLE_FEC) || !defined(XQC_ENABLE_XOR)
    if (c->config.scheduler == MQVPN_SCHED_BACKUP_FEC) {
        LOG_W(c, "backup_fec scheduler requested but library built without FEC "
                 "support (XQC_ENABLE_FEC/XQC_ENABLE_XOR); downgrading to minrtt");
    }
#endif

    int start_rc = cli_start_connection(c);
    /* The unsafe window — slot reset + connection bootstrap — ends here.
     * Callbacks fired below (reconnect_scheduled on failure, state_changed
     * on success) observe committed, consistent state, so lifecycle calls
     * from them are legitimate again: in particular an embedder cancelling
     * the retry via disconnect() from reconnect_scheduled must keep
     * working (it did before this fence existed). */
    c->in_connect = 0;

    if (start_rc < 0) {
        /* Restore the automatic retry disarmed above — otherwise a failed
         * manual attempt leaves a RECONNECTING client with a zero timer and
         * tick_reconnect never fires again (permanent reconnect loss).
         * Mirrors tick_reconnect's own failure handling. The state re-check
         * skips the re-arm when a re-entrant connect() already moved the
         * client to CONNECTING (a connection IS underway then). */
        if (from_reconnecting && c->state == MQVPN_STATE_RECONNECTING) {
            int delay = client_arm_reconnect_timer(c);
            LOG_I(c, "manual reconnect failed, retrying in %ds (attempt %d)", delay,
                  c->reconnect_attempts);
            if (c->cbs.reconnect_scheduled)
                c->cbs.reconnect_scheduled(delay, c->user_ctx);
        }
        return MQVPN_ERR_ENGINE;
    }

    client_set_state(c, MQVPN_STATE_CONNECTING);
    /* Platform drives the engine via tick() — no main_logic here */
    return MQVPN_OK;
}

int
mqvpn_client_disconnect(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    /* Re-entrancy fence: disconnecting from inside a callback fired by an
     * in-progress connect transaction would tear down mid-reset state
     * (CLOSED->CONNECTING resurrection in release, transition assert in
     * debug). Refused; disconnect after the connect call returns. */
    if (c->in_connect) {
        LOG_W(c, "disconnect() re-entered from a client callback; rejected");
        return MQVPN_ERR_INVALID_ARG;
    }

    if (c->state == MQVPN_STATE_CLOSED || c->state == MQVPN_STATE_IDLE) return MQVPN_OK;

    c->shutting_down = 1;
    if (c->conn && c->engine) {
        /* Flush before closing, not only after. With the deferred flush
         * engaged (tx_batch), mqvpn_client_on_tun_packet returns MQVPN_OK
         * once the datagram is queued, so a caller that disconnects before
         * its next tick() would otherwise lose it: xqc_conn_close runs
         * xqc_conn_shutdown immediately (mqvpn leaves xquic's linger off)
         * and that drops the send queue. Without deferral each send had
         * already been attempted at accept time, so this restores the
         * pre-deferral behavior for the common case. Best-effort, not a
         * guarantee: one engine pass cannot drain what the socket refuses —
         * on EAGAIN xquic keeps the packets queued and the close below
         * drops them, exactly as a blocked send could already lose packets
         * before deferral existed. A real guarantee needs an async draining
         * state (keep ticking until empty), which the synchronous
         * disconnect/destroy API deliberately does not promise.
         *
         * The tunnel_ok/mid-handshake gating rationale lives on
         * cli_flush_deferred_sends. The re-check below covers the
         * established case, where an idle timeout or error can still close
         * the conn inside this flush. */
        cli_flush_deferred_sends(c);
        if (c->conn && c->engine) {
            xqc_conn_close(c->engine, &c->conn->cid);
            xqc_engine_main_logic(c->engine);
        }
    }
    client_set_state(c, MQVPN_STATE_CLOSED);
    return MQVPN_OK;
}

/* ─── Path management ─── */

/* Map the slot's lifecycle state after the synchronous activation half of
 * mqvpn_client_add_path to the public add-path outcome.
 *
 * Called only when activation was attempted (multipath_ready was true).
 *
 * @invariant post-activate: s ∈ {
 *     VALIDATING, ACTIVE, STANDBY,    // sync success (xqc path live)
 *     PENDING,                         // no path ID yet: activates from
 *                                      // cb_ready_to_create_path
 *     CREATE_WAIT,                     // sync transient failure
 *     CLOSED_RECOVERABLE               // sync permanent failure (budget/OOM)
 * }
 * activate_pending_paths -> client_activate_path always lands the slot in
 * one of these 6 states. The other 3 (DEGRADED, CLOSED_DROPPED,
 * CLOSED_FREE) only occur if an upstream invariant is violated — fail
 * loud in debug/ASAN builds, fall back to OK in release so a freshly-
 * added handle still reports "stored, will activate later" semantics
 * rather than misclassifying as a hard failure. */
static mqvpn_add_path_outcome_t
add_path_outcome_from_state(path_lifecycle_t s)
{
    /* PR4 — function-local _Static_assert removed; the equivalent
     * compile-time pin now lives at file scope in path_state_machine.h
     * (consolidated to header). */

    switch (s) {
    case PATH_LC_PENDING:
    case PATH_LC_VALIDATING:
    case PATH_LC_ACTIVE:
    case PATH_LC_STANDBY: return MQVPN_ADD_PATH_OK;
    case PATH_LC_CREATE_WAIT: return MQVPN_ADD_PATH_TRANSIENT_FAIL;
    case PATH_LC_CLOSED_RECOVERABLE: return MQVPN_ADD_PATH_PERMANENT_FAIL;
    case PATH_LC_DEGRADED:
    case PATH_LC_CLOSED_DROPPED:
    case PATH_LC_CLOSED_FREE:
        /* Unreachable per the post-activate invariant above. Asserts
         * trip in debug / ASAN / UBSan so FSM regressions surface in CI
         * rather than silently degrading bench numbers. */
        assert(0 && "add_path_outcome_from_state: lifecycle invariant violated");
        return MQVPN_ADD_PATH_OK;
    }
    /* Unreachable: compiler exhaustiveness (-Wswitch-enum) + the
     * _Static_assert above cover every path_lifecycle_t value. Kept as
     * a last-resort runtime guard in case either guard is locally
     * disabled. */
    assert(0 && "add_path_outcome_from_state: unknown lifecycle value");
    return MQVPN_ADD_PATH_OK;
}

mqvpn_path_handle_t
mqvpn_client_add_path(mqvpn_client_t *c, const mqvpn_path_desc_t *desc,
                      const mqvpn_path_ops_t *ops, void *transport_ctx,
                      mqvpn_add_path_outcome_t *outcome)
{
    if (!c || !ops) return -1;
    ASSERT_TICK_THREAD(c);
    if (ops->struct_size < offsetof(mqvpn_path_ops_t, send) + sizeof(ops->send))
        return -1;
    if (!ops->send) return -1;
    /* Validate before mutating any slot. An oversized local_addr_len used to
     * be stored verbatim while its copy was skipped, and
     * mqvpn_client_on_socket_recv() then copied that many bytes out of the
     * slot into a stack sockaddr_storage on every received packet — an
     * over-read and a stack overflow. Bound it by both ends of the copy
     * (desc->local_addr is the source, the slot's sockaddr_storage the
     * destination) and reject, as mqvpn_server_set_transport and
     * mqvpn_client_set_server_addr do. */
    if (desc &&
        desc->struct_size >=
            offsetof(mqvpn_path_desc_t, local_addr_len) + sizeof(desc->local_addr_len) &&
        (desc->local_addr_len > sizeof(desc->local_addr) ||
         desc->local_addr_len > sizeof(((path_entry_t *)0)->local_addr)))
        return -1;

    /* Reuse only a fully released slot. A CLOSED_DROPPED slot whose platform
     * has not yet called on_platform_path_released still owns a ctx that is
     * owed exactly one release; recycling it would orphan that ctx and make
     * the late notification land on a recycled handle. Append instead; -1
     * only when the table is full (documented behaviour of the re-add path). */
    int idx = -1;
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].state == PATH_LC_CLOSED_FREE) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (c->n_paths >= MQVPN_MAX_PATHS) return -1;
        idx = c->n_paths++;
    }

    path_entry_t *p = &c->paths[idx];
    /* Slot init (§7.1 file-scope allow — slot has no prior state to preserve).
     * path_entry_init leaves p->state at PATH_LC_CLOSED_FREE so EVENT_ADD
     * transitions cleanly to PENDING; the attached/released flags are
     * applied inside path_on_add. */
    path_entry_init(p);
    c->wait_path_id_mask &= ~(1u << idx);
    p->handle = c->next_path_handle++;
    client_copy_path_ops(&p->ops, ops);
    p->transport_ctx = transport_ctx;

    if (desc) {
        /* Field-guarded reads (same rule as the ops table): a field is taken
         * only when the caller's struct_size covers it whole. */
#define DESC_HAS(f) \
    (desc->struct_size >= offsetof(mqvpn_path_desc_t, f) + sizeof(desc->f))
        if (DESC_HAS(iface)) {
            memcpy(p->name, desc->iface, sizeof(p->name));
            p->name[sizeof(p->name) - 1] = '\0';
        }
        if (DESC_HAS(local_addr) && DESC_HAS(local_addr_len) &&
            desc->local_addr_len > 0) {
            memcpy(&p->local_addr, desc->local_addr, desc->local_addr_len);
            p->local_addr_len = desc->local_addr_len;
        }
        if (DESC_HAS(platform_net_id)) p->platform_net_id = desc->platform_net_id;
        if (DESC_HAS(flags)) p->flags = desc->flags;
        if (p->flags & MQVPN_PATH_FLAG_BACKUP) c->backup_flag_seen = 1;
#undef DESC_HAS
    }

    path_event_ctx_t add_ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_ADD, &add_ctx);

    if (outcome) *outcome = MQVPN_ADD_PATH_OK;
    if (c->multipath_ready && c->config.multipath && c->conn && !c->hold_extra_paths) {
        activate_pending_paths(c);
        if (outcome) *outcome = add_path_outcome_from_state(p->state);
    }
    return p->handle;
}

/* Abandon-emission predicate shared by REMOVE_API and PLATFORM_DROP: any
 * live xquic path must be abandoned toward the peer on removal. xqc_path_id 0
 * is the live initial path (primary bootstrap), not an unset sentinel, so the
 * id takes no part in the decision — skipping it left the server scheduling
 * downlink onto a dead primary for its full liveness timeout. engine/conn
 * availability is checked at the call sites (environmental, not path shape). */
static int
path_xquic_abandon_due(const path_entry_t *p)
{
    return p->xquic_path_live != 0;
}

int
mqvpn_client_remove_path(mqvpn_client_t *c, mqvpn_path_handle_t path)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    path_entry_t *p = find_path_by_handle(c, path);
    if (!p) return MQVPN_ERR_INVALID_ARG;
    if (p->state == PATH_LC_CLOSED_FREE) return MQVPN_OK;

    /* Spec §5.0: REMOVE_API allows orderly xquic close. Issue before
     * dispatch so the FSM stays xquic-API-free (avoids layer leak). */
    if (path_xquic_abandon_due(p) && c->engine && c->conn)
        xqc_conn_close_path(c->engine, &c->conn->cid, p->xqc_path_id);

    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_REMOVE_API, &ctx);
    return MQVPN_OK;
}

int
mqvpn_client_drop_path(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    /* PR5: thin wrapper of mqvpn_client_on_platform_path_dropped() with
     * NULL info (no diagnostic context). Preserved for ABI compat. */
    return mqvpn_client_on_platform_path_dropped(c, handle, NULL);
}

int
mqvpn_client_on_platform_path_dropped(mqvpn_client_t *c, mqvpn_path_handle_t handle,
                                      const mqvpn_platform_path_event_info_t *info)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;

    /* NULL info case is silent (preserve pre-PR5 drop_path log-free behavior).
     * Only log when caller provided diagnostic context. */
    if (info && info->iface[0]) {
        LOG_I(c, "platform path dropped: handle=%lld iface=%s reason=%d",
              (long long)handle, info->iface, (int)info->reason);
    }

    /* Draft-21 PATH_ABANDON: tell xquic to abandon the dead path so its
     * CID/path_id slot is released for reuse. Non-blocking (queues frame
     * on an alternate path). Fails gracefully if this is the only active
     * path or if the connection is already closing. */
    if (path_xquic_abandon_due(p) && c->engine && c->conn)
        xqc_conn_close_path(c->engine, &c->conn->cid, p->xqc_path_id);

    /* before the dispatch: its path_event reports why */
    p->fail = MQVPN_PATH_FAIL_DROPPED;
    p->drop_reason = info ? info->reason : MQVPN_PLATFORM_REASON_UNKNOWN;
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_PLATFORM_DROP, &ctx);
    return MQVPN_OK;
}

int
mqvpn_client_on_platform_path_released(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;                 /* unknown or recycled handle */
    if (p->state == PATH_LC_CLOSED_FREE) return MQVPN_OK; /* late duplicate */
    if (p->state != PATH_LC_CLOSED_DROPPED) {
        LOG_W(c,
              "path[%s] TRANSPORT_RELEASED in state %s: drop/remove must precede release",
              p->name, path_lifecycle_name(p->state));
        return MQVPN_ERR_INVALID_STATE;
    }
    if (p->transport_released || !p->ops.send)
        return MQVPN_OK; /* duplicate (or re-entered mid-finalise) */

    /* Exactly once: harvest + release here (the FSM stays free of transport
     * calls, mirroring how PATH_ABANDON is emitted by the caller of
     * PLATFORM_DROP), then let the FSM flip the flag and re-evaluate the gate. */
    client_finalize_transport(c, p);
    path_event_ctx_t ctx = {.now_us = client_now_us(c)};
    path_on_event(c, p, PATH_EVENT_TRANSPORT_RELEASED, &ctx);
    return MQVPN_OK;
}

/* ─── Path re-activation (platform-triggered) ─── */

/* Per-slot eligibility for platform-driven reactivation. Returns MQVPN_OK
 * if the slot is in a state where the next action would be a retry — i.e.
 * xquic-side dead and waiting (DEGRADED, CREATE_WAIT) or fully closed but
 * platform-restorable (CLOSED_RECOVERABLE). VALIDATING is excluded by the
 * xquic_path_live==1 check; PENDING (never tried) is excluded so the normal
 * cb_ready_to_create_path drain remains authoritative on first activation.
 *
 * CREATE_WAIT was added by PR3 as the post-VALIDATING-fail state; before
 * that split the same slot would have been in DEGRADED. */
static int
reactivate_slot_eligible(const path_entry_t *p)
{
    if (p->xquic_path_live) return MQVPN_ERR_INVALID_STATE;
    if (!p->transport_attached) return MQVPN_ERR_INVALID_STATE;
    if (p->state != PATH_LC_DEGRADED && p->state != PATH_LC_CREATE_WAIT &&
        p->state != PATH_LC_CLOSED_RECOVERABLE)
        return MQVPN_ERR_INVALID_STATE;
    return MQVPN_OK;
}

int
mqvpn_client_reactivate_path(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    /* Conn-level guards (preserved from main 433272f). */
    if (c->state != MQVPN_STATE_ESTABLISHED || !c->multipath_ready)
        return MQVPN_ERR_INVALID_STATE;

    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;

    /* Per-slot eligibility: DEGRADED / CREATE_WAIT / CLOSED_RECOVERABLE only.
     * Entry gate (live regression follow-up — main 433272f). Defense in depth
     * with path_on_manual_reactivate's own 3-state check. */
    int gate = reactivate_slot_eligible(p);
    if (gate != MQVPN_OK) return gate;

    LOG_I(c, "platform reactivating path: %s (state=%s)", p->name,
          path_lifecycle_name(p->state));

    uint64_t new_id = 0;
    activate_result_t r = activate_via_xquic_classify(c, p, 1, &new_id);
    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = client_now_us(c),
    };
    path_on_event(c, p, PATH_EVENT_MANUAL_REACTIVATE, &ctx);

    /* path_on_event(MANUAL_REACTIVATE) lands the slot in VALIDATING on OK,
     * or leaves state unchanged on TRANSIENT/PERMANENT. */
    if (p->state != PATH_LC_VALIDATING) return MQVPN_ERR_ENGINE;
    return MQVPN_OK;
}

/* PR3 test-only helper: runs only the per-slot eligibility gate of
 * mqvpn_client_reactivate_path. Bypasses the c->state==ESTABLISHED +
 * multipath_ready guard and the live activation call so tests can pin
 * the gate without a real engine/conn. Hidden from libmqvpn.so's
 * dynamic export table. */
MQVPN_INTERNAL
int
mqvpn_client_test_reactivate_slot_eligible(mqvpn_client_t *c, mqvpn_path_handle_t handle)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    path_entry_t *p = find_path_by_handle(c, handle);
    if (!p) return MQVPN_ERR_INVALID_ARG;
    return reactivate_slot_eligible(p);
}

int
mqvpn_client_set_tun_active(mqvpn_client_t *c, int active, int tun_fd)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    c->tun_active = active;
    (void)tun_fd;

    if (active && c->state == MQVPN_STATE_TUNNEL_READY)
        client_set_state(c, MQVPN_STATE_ESTABLISHED);

    return MQVPN_OK;
}

/* ─── I/O feed ─── */

/* Outcome of ingress validation / lane decision — internal to the TUN path. */
typedef enum {
    TUN_INGRESS_PROCEED = 0,
    TUN_INGRESS_DROP, /* consumed (silent drop or ICMP emitted): return MQVPN_OK */
} tun_ingress_verdict_t;

/* Src-address validation. ip_ver is computed by the CALLER (pkt[0] >> 4) and
 * passed by value; the caller also keeps the IPv4 len < IPV4_MIN_HDR check
 * (its return value differs). All failures here are silent drops.
 * PRECONDITION: for ip_ver == 4 the caller has ensured len >= IPV4_MIN_HDR
 * (the memcmp below reads pkt[12..15]). */
static tun_ingress_verdict_t
tun_validate_src(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *pkt, size_t len,
                 uint8_t ip_ver)
{
    if (ip_ver == 4) {
        if (conn->addr_assigned && memcmp(pkt + 12, conn->assigned_ip, 4) != 0) {
            LOG_D(c, "tun drop: IPv4 src mismatch (len=%zu)", len);
            return TUN_INGRESS_DROP; /* silently drop: src mismatch */
        }
    } else if (ip_ver == 6) {
        if (len < IPV6_MIN_HDR || !conn->addr6_assigned) {
            LOG_D(c, "tun drop: IPv6 too short or no addr6 (len=%zu)", len);
            return TUN_INGRESS_DROP;
        }
        if (memcmp(pkt + 8, conn->assigned_ip6, 16) != 0) {
            LOG_D(c, "tun drop: IPv6 src mismatch (len=%zu)", len);
            return TUN_INGRESS_DROP;
        }
    } else {
        LOG_D(c, "tun drop: unknown IP version %d (len=%zu)", ip_ver, len);
        return TUN_INGRESS_DROP;
    }
    return TUN_INGRESS_PROCEED;
}

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
/* Paths a new TCP-lane flow could actually be striped across right now.
 * Same slot array mqvpn_client_get_paths() aggregates; only PATH_LC_ACTIVE
 * counts — VALIDATING/STANDBY/DEGRADED paths carry no scheduled traffic,
 * so they don't justify the TCP-lane detour under tcp=auto. */
static int
active_paths_count(const mqvpn_client_t *c)
{
    int n = 0;
    for (int i = 0; i < c->n_paths; i++)
        if (c->paths[i].state == PATH_LC_ACTIVE) n++;
    return n;
}

/* SYN-time lane verdict (spec: snapshot at flow creation, never
 * re-evaluated mid-flow — callers invoke this exactly once per new flow,
 * right before mqvpn_tcp_lane_on_syn commits it). Returns 1 = TCP lane,
 * 0 = sticky RAW. */
static int
hybrid_tcp_syn_policy(const mqvpn_client_t *c)
{
    switch (c->config.hybrid.tcp_mode) {
    case MQVPN_HYBRID_TCP_STREAM: return 1;
    case MQVPN_HYBRID_TCP_RAW:
        return 0; /* unreachable: classifier never
                   * yields LANE_TCP under tcp=raw */
    case MQVPN_HYBRID_TCP_AUTO: break;
    }
    return active_paths_count(c) >= 2;
}
#endif /* MQVPN_HYBRID_TCP_LANE_ENABLED */

/* ICMP Packet Too Big for a packet that did not fit, from the client's own
 * tunnel address (rate limited in c->ptb_bucket). */
static void
cli_send_ptb(mqvpn_client_t *c, cli_conn_t *conn, uint8_t ip_ver, size_t mtu,
             const uint8_t *pkt, size_t len)
{
    int addr_ok = ip_ver == 4 ? conn->addr_assigned : conn->addr6_assigned;
    const uint8_t *src_ip = ip_ver == 4 ? conn->assigned_ip : conn->assigned_ip6;
    mqvpn_rgate_send_ptb(&c->ptb_bucket, mqvpn_clock_mono_ms(), ip_ver, addr_ok, src_ip,
                         mtu, c->cbs.tun_output, c->user_ctx, pkt, len);
}

/* Reorder STAMP/RAW/DROP_MTU decision + both ICMP PTB paths (stamped
 * over-MTU and RAW over-MTU). Computes udp_mss internally. Caller must
 * zero-initialize *do_stamp, *redundant and *peek: early returns (drops before the gate)
 * leave all three untouched; the gate itself sets *do_stamp from the verdict and
 * fills peek->hdr only on STAMP. */
static tun_ingress_verdict_t
tun_decide_lane(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *pkt, size_t len,
                uint8_t ip_ver, int *do_stamp, mqvpn_reorder_tx_peek_t *peek,
                int *redundant)
{
    /* Hybrid H2: classify, then route TCP-lane candidates through the
     * sticky per-flow table — feed lwIP or fall to RAW. `break` out of the
     * switch IS the RAW fallthrough (continues to the reorder gating
     * below). DGRAM verdicts fall through to the existing reorder
     * STAMP/RAW gating unchanged. Skipped entirely when hybrid is
     * disabled (default) — zero hot-path cost. */
    if (c->config.hybrid.enabled) {
        mqvpn_flow_key_t flow_key;
        /* Set on entry to the LANE_TCP case; every exit from it EXCEPT the
         * lwIP hand-off (which returns TUN_INGRESS_DROP before reaching the
         * post-switch bump) is a fall-back to the RAW lane, so this flag
         * lets those packets land in pkts_lane_raw — keeping the
         * tcp+dgram+raw partition total. Without it, a TCP candidate that
         * fell back to RAW (sticky-RAW marker, cap-rejected SYN, non-SYN on
         * an unknown flow, marker-cap refusal, or a lane-less build) would
         * be transmitted RAW yet counted in no lane at all. */
        int tcp_candidate_to_raw = 0;
        switch (mqvpn_hybrid_classify(pkt, len, &c->config.hybrid, &flow_key)) {
        case MQVPN_LANE_TCP:
            /* pkts_lane_tcp is deliberately NOT incremented here: at this
             * point the packet is only TCP-shaped (IPv4 TCP, hybrid
             * enabled, tcp mode != raw) — whether it actually reaches the
             * TCP lane still depends on the per-flow sticky verdict below
             * (an established sticky-RAW flow, a cap-rejected new flow, or
             * a non-SYN packet on an unknown flow all `break` out to RAW
             * without ever touching lwIP). Counting here would make
             * pkts_lane_tcp indistinguishable between a sticky-RAW flow and
             * a real TCP-lane flow under tcp=auto. The counter is bumped
             * instead right before the lwIP hand-off below, once the
             * verdict has actually resolved to "feed lwIP"; every OTHER
             * exit from this case is a RAW fall-back (tcp_candidate_to_raw,
             * counted in pkts_lane_raw after the switch). */
            tcp_candidate_to_raw = 1;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
            if (conn->tcp_lane) { /* implies lwip_ctx != NULL (coherence
                                   * rule at the creation site) */
                int is_raw = 0, is_closing = 0;
                int found = mqvpn_tcp_lane_lookup(conn->tcp_lane, &flow_key, &is_raw,
                                                  &is_closing);

                /* Flags parse: needed whenever the entry is unknown OR is a
                 * CLOSING routing-residency marker (C1) OR a sticky-RAW
                 * marker (I2) — a pure SYN in any of those cases needs
                 * re-evaluating for tuple reuse. The common established-
                 * flow case (found, ACTIVE / PENDING-anything) skips this
                 * parse (and the ISN parse below) entirely. */
                int is_syn = 0;
                uint32_t pkt_isn = 0;
                if (!found || is_closing || is_raw) {
                    /* mqvpn_tcp_syn_flag is family-aware (v4 IHL-derived
                     * offset, v6 fixed offset 40) — no ip_ver gate needed
                     * here. The classifier already excluded ext-header/
                     * fragmented v6 (MQVPN_LANE_TCP only fires for
                     * base-NH==TCP), so a v6 is_syn here is always
                     * lane-terminable. */
                    is_syn = mqvpn_tcp_syn_flag(pkt, len);
                    if (is_syn) pkt_isn = mqvpn_tcp_syn_isn(pkt, len);
                }
                if (found && is_syn) {
                    if (is_closing) {
                        /* C1: tuple reuse after close. The prior connection
                         * on this 5-tuple already finished (CLOSING grace-
                         * sweep residency, see tcp_lane_finish_clean_close)
                         * — this is a genuinely new connection. Evaluate it
                         * as brand-new; mqvpn_tcp_lane_on_syn removes the
                         * stale CLOSING marker itself (see its own comment)
                         * before committing the fresh verdict. */
                        found = 0;
                    } else if (is_raw && pkt_isn != mqvpn_tcp_lane_marker_isn(
                                                        conn->tcp_lane, &flow_key)) {
                        /* I2: a different ISN on a sticky-RAW marker means a
                         * genuinely new connection reusing this 5-tuple
                         * (ephemeral port recycling under tcp=auto) — the
                         * old RAW verdict must not apply to it forever.
                         * Same-ISN (the common case: a SYN retransmit of the
                         * SAME still-forming/RAW-committed handshake) stays
                         * sticky-RAW below without ever reaching here. */
                        found = 0;
                    }
                }

                if (!found) {
                    if (!is_syn) {
                        /* Non-SYN for an unknown flow: evicted, mid-stream
                         * (hybrid just enabled), or inbound-connection
                         * traffic (SYN|ACK is deliberately not
                         * flow-starting — see mqvpn_tcp_syn_flag). No
                         * sticky decision to honor — RAW. Do NOT call
                         * on_syn: committing a NEW flow is a SYN-only
                         * action. */
                        break;
                    }
                    int want_tcp = hybrid_tcp_syn_policy(c);
                    if (mqvpn_tcp_lane_on_syn(conn->tcp_lane, &flow_key, want_tcp,
                                              pkt_isn) < 0) {
                        /* Cap hit BEFORE lwIP saw the SYN — safe RAW
                         * fallback (on_syn contract in tcp_lane.h; Task 8's
                         * post-accept rejection point must abort instead).
                         * A want_tcp=0 refusal is just the marker cap: the
                         * flow stays unsticky, not a TCP-lane rejection. */
                        if (want_tcp) c->tcp_flows_rejected++;
                        break;
                    }
                    if (!want_tcp) break; /* sticky-RAW just recorded */
                    /* want_tcp: fall through to feed lwIP */
                } else if (is_raw) {
                    break; /* sticky RAW: same-ISN retransmit (or non-SYN) */
                }
                /* found && is_closing && !is_syn falls through here too:
                 * routing residency (C1) — feed whatever this packet is
                 * (the LAST_ACK final ACK, a TIME_WAIT-era stray, ...) to
                 * lwIP, which demuxes it against its OWN pcb/TIME_WAIT
                 * state; we are only routing, not relaying. */

                /* The verdict has resolved to "feed lwIP" — this IS the TCP
                 * lane, count it here (see the case-entry comment above for
                 * why counting at classify-time instead would conflate
                 * sticky-RAW/rejected packets with real TCP-lane ones). */
                c->pkts_lane_tcp++;
                if (mqvpn_lwip_input(conn->lwip_ctx, pkt, len) < 0)
                    c->pkts_lane_tcp_dropped++;
                /* Consumed by lwIP. MUST be an explicit TUN_INGRESS_DROP:
                 * proceeding would ALSO send the packet RAW via
                 * tun_send_datagram (double-processing). */
                return TUN_INGRESS_DROP;
            }
#endif
            /* No tcp_lane (build flag off or alloc failed): RAW, as H1. */
            break;
        case MQVPN_LANE_DGRAM: c->pkts_lane_dgram++; break;
        case MQVPN_LANE_RAW: c->pkts_lane_raw++; break;
        }
        /* A TCP candidate that fell back to RAW (see tcp_candidate_to_raw's
         * declaration): count it in the raw lane exactly once here. Cannot
         * double-count with the MQVPN_LANE_RAW case above — that case never
         * sets the flag — nor with the lwIP hand-off, which returns before
         * reaching this point. */
        if (tcp_candidate_to_raw) c->pkts_lane_raw++;
    }

    /* §5/§9: reorder gating decides STAMP vs RAW vs DROP_MTU. Stamping is
     * additionally gated on peer support (§19.3/§19.4): until the peer advertises
     * mqvpn-reorder, everything stays RAW (wire-compatible with non-reorder
     * peers). udp_mss is the max inner IP that fits the DATAGRAM; with reorder a
     * STAMP consumes the reorder header's bytes of those (§9), so the peek uses udp_mss
     * as the "max inner without reorder" budget. */
    size_t udp_mss = 0;
    if (conn->dgram_mss > 0)
        udp_mss = xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id,
                                            MQVPN_CTX_IP);

    size_t ptb_mtu = 0;
    mqvpn_rgate_verdict_t rv;
    if (conn->redundant_tx &&
        mqvpn_redundant_match(c->config.redundant_ports, c->config.n_redundant_ports, pkt,
                              len)) {
        /* Redundant packets go out RAW on every path: no reorder stamp, so no
         * reorder sequence is consumed or committed. With dedup they carry its
         * header, which takes its bytes out of the packet budget. */
        *redundant = 1;
        uint32_t budget = (uint32_t)udp_mss;
        if (cli_dedup_on(conn) && budget > 0)
            budget = budget > MQVPN_DEDUP_HDR_LEN ? budget - MQVPN_DEDUP_HDR_LEN : 1;
        rv = mqvpn_rgate_decide(NULL, 0, MQVPN_REORDER_OFF, pkt, len, client_now_us(c),
                                budget, peek, &ptb_mtu);
    } else {
        rv = mqvpn_rgate_decide(conn->reorder_tx, conn->peer_reorder_supported,
                                c->config.reorder.mode, pkt, len, client_now_us(c),
                                (uint32_t)udp_mss, peek, &ptb_mtu);
    }
    *do_stamp = (rv == MQVPN_RGATE_STAMP);
    if (rv == MQVPN_RGATE_DROP_REORDER_MTU || rv == MQVPN_RGATE_DROP_RAW_MTU) {
        cli_send_ptb(c, conn, ip_ver, ptb_mtu, pkt, len);
        return TUN_INGRESS_DROP;
    }

    return TUN_INGRESS_PROCEED;
}

/* One xquic datagram send. path_id UINT64_MAX = the ordinary scheduled send
 * (with the flow-hash hint), anything else pins the copy to that xquic path.
 * conn->test_send (tests only) replaces both. */
static xqc_int_t
tun_xqc_send(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *buf, size_t n,
             uint64_t *dgram_id, uint32_t flow_hash, uint64_t path_id)
{
    if (conn->test_send)
        return conn->test_send(conn->test_send_ud, path_id, buf, n, dgram_id);
    if (path_id != UINT64_MAX)
        return xqc_h3_ext_datagram_send_on_path(
            conn->h3_conn, (void *)buf, n, dgram_id,
            mqvpn_dgram_qos_level(c->config.scheduler), path_id);
    xqc_conn_set_dgram_flow_hash(xqc_h3_conn_get_xqc_conn(conn->h3_conn), flow_hash);
    return xqc_h3_ext_datagram_send(conn->h3_conn, (void *)buf, n, dgram_id,
                                    mqvpn_dgram_qos_level(c->config.scheduler));
}

/* A queued frame carrying the dedup header leaves the queue. While dedup is
 * on it takes its number now (written in place; cli_fq_send takes it once the
 * send is accepted), so a packet the queue dropped leaves no gap for the
 * receiver's window. Once dedup is off the frame is made a plain one, as
 * mqvpn_rgate_restamp does for reorder. Returns -1 for a packet the capacity
 * no longer holds: dropped with a Packet Too Big. */
static int
cli_fq_dedup_prepare(cli_conn_t *conn, uint8_t *frame, size_t off, size_t udp_mss,
                     uint8_t **out, size_t *len)
{
    mqvpn_client_t *c = conn->client;
    const size_t inner_len = *len - off - MQVPN_DEDUP_HDR_LEN;
    /* the header counts against the packet only while it is sent */
    size_t room = udp_mss;
    if (cli_dedup_on(conn))
        room = udp_mss > MQVPN_DEDUP_HDR_LEN ? udp_mss - MQVPN_DEDUP_HDR_LEN : 0;
    if (udp_mss > 0 && inner_len > room) {
        const uint8_t *inner = frame + off + MQVPN_DEDUP_HDR_LEN;
        cli_send_ptb(c, conn, inner[0] >> 4, room, inner, inner_len);
        return -1;
    }
    if (cli_dedup_on(conn)) {
        mqvpn_dedup_put_seq(frame + off, conn->dedup_next_seq);
    } else {
        mqvpn_dgram_strip_ext(frame, *len, off, MQVPN_DEDUP_HDR_LEN, out, len);
    }
    return 0;
}

static int
cli_fq_send(void *ctx, uint32_t flow_hash, size_t stamp_off, uint8_t *frame, size_t len)
{
    cli_conn_t *conn = ctx;
    mqvpn_client_t *c = conn->client;
    uint64_t dgram_id;
    uint8_t *out = frame;
    mqvpn_rgate_verdict_t rv = MQVPN_RGATE_RAW;
    mqvpn_reorder_tx_peek_t peek = {0};
    /* the Context ID byte before the header says which header it is */
    const int is_dedup = stamp_off && frame[stamp_off - 1] == MQVPN_CTX_DEDUP;
    if (stamp_off) {
        size_t udp_mss = 0;
        if (conn->dgram_mss > 0)
            udp_mss = xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id,
                                                MQVPN_CTX_IP);
        if (is_dedup) {
            if (cli_fq_dedup_prepare(conn, frame, stamp_off, udp_mss, &out, &len) < 0)
                return -1;
        } else {
            rv = mqvpn_rgate_restamp(conn->reorder_tx, conn->peer_reorder_supported,
                                     c->config.reorder.mode, frame, len, stamp_off,
                                     client_now_us(c), (uint32_t)udp_mss, &peek, &out,
                                     &len);
            if (rv != MQVPN_RGATE_STAMP && rv != MQVPN_RGATE_RAW) return -1;
        }
    }
    /* dedup header kept on the wire, not stripped to a plain frame */
    const int stamped = is_dedup && out == frame;
    xqc_int_t xret = tun_xqc_send(c, conn, out, len, &dgram_id, flow_hash, UINT64_MAX);
    if (xret == -XQC_EAGAIN) {
        if (out != frame) {
            if (is_dedup)
                mqvpn_dgram_unstrip_ext(frame, stamp_off, MQVPN_DEDUP_HDR_LEN,
                                        MQVPN_CTX_DEDUP);
            else
                mqvpn_rgate_unmove(frame, stamp_off);
        }
        return MQVPN_DGRAM_FQ_AGAIN;
    }
    if (xret < 0) {
        LOG_D(c, "queued datagram send failed: xret=%d", xret);
        return -1;
    }
    if (rv == MQVPN_RGATE_STAMP)
        mqvpn_reorder_tx_commit(conn->reorder_tx, &peek, client_now_us(c));
    if (stamped) conn->dedup_next_seq++;
    c->dgram_sent++;
    return 0;
}

static void
cli_fq_drain(mqvpn_client_t *c, cli_conn_t *conn)
{
    (void)c;
    if (!conn->dgram_fq || mqvpn_dgram_fq_empty(conn->dgram_fq)) return;
    mqvpn_dgram_fq_drain(conn->dgram_fq, cli_fq_send, conn);
}

/* Usable slots for a redundant copy; also keeps the tracker's slot bindings in
 * step (the FSM owns liveness, so this is the one place it is read). Returns
 * the count written to out[]. */
static int
redundant_usable_paths(mqvpn_client_t *c, cli_conn_t *conn, int *out)
{
    int n = 0;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (p->xquic_path_live && p->state == PATH_LC_ACTIVE) {
            mqvpn_redundant_tx_bind_path(conn->redundant_tx, i, p->xqc_path_id);
            out[n++] = i;
        } else {
            mqvpn_redundant_tx_detach_path(conn->redundant_tx, i);
        }
    }
    return n;
}

/* Send one framed redundant packet on every selected path. Returns 1 when at
 * least one copy was accepted (counted), -1 for backpressure (latched, only
 * without the datagram queue), 0 to fall back to the ordinary send. */
static int
tun_send_redundant(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *frame, size_t n)
{
    int usable[MQVPN_MAX_PATHS], sel[MQVPN_MAX_PATHS], paths[MQVPN_MAX_PATHS];
    uint64_t ids[MQVPN_MAX_PATHS];
    int nu = redundant_usable_paths(c, conn, usable);
    uint64_t now = client_now_us(c);
    /* overload mode: one ordinary send, still counted toward the stream rate */
    if (nu && mqvpn_redundant_tx_overload_bypass(conn->redundant_tx, now)) return 0;
    int k = nu ? mqvpn_redundant_tx_select(conn->redundant_tx, usable, nu, sel, now) : 0;
    if (nu && !k) { /* a usable path always yields a pick unless the tables are full */
        if (!conn->redundant_full_warned)
            LOG_W(c, "redundant mode: tracking table full; sending without redundancy");
        conn->redundant_full_warned = 1;
    } else if (k) {
        conn->redundant_full_warned = 0;
    }
    int accepted = 0, eagain = 0;
    for (int j = 0; j < k; j++) {
        uint64_t id = 0;
        xqc_int_t r =
            tun_xqc_send(c, conn, frame, n, &id, 0, c->paths[sel[j]].xqc_path_id);
        if (r >= 0) {
            ids[accepted] = id;
            paths[accepted++] = sel[j];
        } else if (r == -XQC_EAGAIN) {
            eagain++;
        }
    }
    mqvpn_redundant_tx_commit(conn->redundant_tx, ids, paths, accepted, now, n);
    if (accepted) {
        c->dgram_sent++;
        return 1;
    }
    /* With the datagram queue the ordinary send queues it; stopping the
     * TUN here would hold up every other flow. */
    if (eagain && !conn->dgram_fq) {
        conn->backpressure = 1; /* as the ordinary send: this packet is dropped */
        return -1;
    }
    return 0;
}

/* MASQUE framing + flow-hash hint + datagram send + reorder commit / dedup
 * number + backpressure latch. Returns the mqvpn error code. */
static int
tun_send_datagram(mqvpn_client_t *c, cli_conn_t *conn, const uint8_t *pkt, size_t len,
                  int do_stamp, mqvpn_reorder_tx_peek_t *peek, int redundant)
{
    /* On STAMP, the reorder header goes between the MASQUE header (Context ID
     * 2) and the inner IP packet; a redundant copy with dedup carries the
     * dedup header there instead (ID 4); otherwise the bare packet is framed
     * (ID 0). */
    if (do_stamp && len > PACKET_BUF_SIZE) return MQVPN_ERR_INVALID_ARG;

    /* MASQUE frame and send (one copy of pkt; see dgram_frame.h) */
    uint8_t stack_buf[MQVPN_DGRAM_STACK_BUF];
    uint8_t *frame_buf = stack_buf;
    /* A redundant copy carries the next dedup number in every send of this
     * frame (each path, the single fallback send), peeked here and taken once
     * a send is accepted. A frame that waits in the queue takes it at the
     * exit (cli_fq_send). */
    const int dedup = redundant && cli_dedup_on(conn);
    uint8_t dedup_hdr[MQVPN_DEDUP_HDR_LEN];
    uint64_t ctx = MQVPN_CTX_IP;
    const uint8_t *ext = NULL;
    size_t ext_len = 0;
    if (do_stamp) {
        ctx = MQVPN_CTX_REORDER;
        ext = peek->hdr;
        ext_len = MQVPN_REORDER_HDR_LEN;
    } else if (dedup) {
        mqvpn_dedup_put_seq(dedup_hdr, conn->dedup_next_seq);
        ctx = MQVPN_CTX_DEDUP;
        ext = dedup_hdr;
        ext_len = sizeof(dedup_hdr);
    }
    size_t cap = mqvpn_dgram_frame_cap(len, ext_len);
    if (cap > MASQUE_FRAME_BUF) cap = MASQUE_FRAME_BUF; /* larger never framed */
    if (cap > sizeof(stack_buf)) {
        frame_buf = malloc(cap);
        if (!frame_buf) return MQVPN_ERR_NO_MEMORY;
    } else {
        cap = sizeof(stack_buf);
    }
    size_t frame_written = 0;
    xqc_int_t xret = mqvpn_dgram_frame(frame_buf, cap, conn->masque_stream_id, ctx, ext,
                                       ext_len, pkt, len, &frame_written);
    if (xret != XQC_OK) {
        if (frame_buf != stack_buf) free(frame_buf);
        LOG_W(c, "masque frame failed: xret=%d", xret);
        return MQVPN_ERR_ENGINE;
    }

    /* behind packets already queued, a redundant copy would overtake them */
    if (redundant && !(conn->dgram_fq && !mqvpn_dgram_fq_empty(conn->dgram_fq))) {
        int rr = tun_send_redundant(c, conn, frame_buf, frame_written);
        if (rr != 0) {
            if (frame_buf != stack_buf) free(frame_buf);
            if (rr > 0 && dedup) conn->dedup_next_seq++;
            return rr > 0 ? MQVPN_OK : MQVPN_ERR_AGAIN;
        }
        /* nothing accepted and no backpressure: one ordinary, untracked send */
    }

    uint64_t dgram_id;
    uint32_t fh =
        flow_hash_pkt(pkt, (int)len, c->config.scheduler == MQVPN_SCHED_WLB_UDP_PIN);
    if (conn->dgram_fq && !mqvpn_dgram_fq_empty(conn->dgram_fq)) {
        xret = -XQC_EAGAIN; /* wait behind the packets already queued */
    } else {
        xret = tun_xqc_send(c, conn, frame_buf, frame_written, &dgram_id, fh, UINT64_MAX);
    }
    if (xret == -XQC_EAGAIN && conn->dgram_fq) {
        /* Queue it in its flow's FIFO instead of dropping it and pausing the
         * TUN, so a flow sending more than the paths carry only loses its
         * own packets. The key hashes every UDP flow apart, whatever the
         * scheduler (fh leaves UDP unpinned outside wlb_udp_pin). Its
         * reorder or dedup sequence number is taken when it leaves the queue
         * (cli_fq_send), so one dropped from the queue leaves no gap. */
        uint32_t key = flow_hash_pkt(pkt, (int)len, true);
        size_t stamp_off = ext_len ? frame_written - len - ext_len : 0;
        mqvpn_dgram_fq_enqueue(conn->dgram_fq, key, fh, stamp_off, frame_buf,
                               frame_written);
        if (frame_buf != stack_buf) free(frame_buf);
        uint64_t dropped = mqvpn_dgram_fq_dropped(conn->dgram_fq);
        if (dropped >= conn->dgram_fq_dropped_logged + 1024 ||
            (dropped && !conn->dgram_fq_dropped_logged)) {
            LOG_I(c,
                  "datagram queue full, dropped from the largest flow: dropped=%" PRIu64,
                  dropped);
            conn->dgram_fq_dropped_logged = dropped;
        }
        cli_fq_drain(c, conn);
        return MQVPN_OK;
    }
    if (frame_buf != stack_buf) free(frame_buf);

    if (xret == -XQC_EAGAIN) {
        /* Backpressure: xquic returns -XQC_EAGAIN before writing any datagram
         * frame (xqc_datagram.c bails ahead of xqc_write_datagram_frame_to_packet),
         * so nothing was sent — do NOT count it in dgram_sent. Note the
         * platform's MQVPN_ERR_AGAIN contract is "stop reading the TUN until
         * ready_for_tun"; this packet itself is dropped, not retried
         * (IP-layer loss under backpressure — inner transports retransmit),
         * which is exactly why counting it would inflate dgram_sent with
         * packets that never went out. Matches the server TX tail
         * (mqvpn_server.c), which counts on XQC_OK only. */
        conn->backpressure = 1;
        return MQVPN_ERR_AGAIN;
    }
    if (xret < 0) {
        LOG_W(c, "datagram send failed: xret=%d", xret);
        return MQVPN_ERR_ENGINE;
    }

    /* §10.3: only advance the send_flow sequence on a successful datagram. */
    if (do_stamp) mqvpn_reorder_tx_commit(conn->reorder_tx, peek, client_now_us(c));
    if (dedup) conn->dedup_next_seq++;

    c->dgram_sent++;
    return MQVPN_OK;
}

int
mqvpn_client_pmtud_enabled(const mqvpn_client_t *client)
{
    return client && client->config.pmtud ? 1 : 0;
}

int
mqvpn_client_on_tun_packet(mqvpn_client_t *c, const uint8_t *pkt, size_t len)
{
    if (!c || !pkt || len == 0) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    cli_conn_t *conn = c->conn;
    if (!conn || !conn->tunnel_ok) return MQVPN_ERR_INVALID_ARG;
    if (conn->backpressure) return MQVPN_ERR_AGAIN;

    uint8_t ip_ver = pkt[0] >> 4;
    /* Kept inline, NOT in tun_validate_src: this is the one validation
     * failure that returns MQVPN_ERR_INVALID_ARG instead of a silent drop,
     * and it guards the pkt[12..15] read inside the helper. */
    if (ip_ver == 4 && len < IPV4_MIN_HDR) return MQVPN_ERR_INVALID_ARG;

    if (tun_validate_src(c, conn, pkt, len, ip_ver) != TUN_INGRESS_PROCEED)
        return MQVPN_OK;

    int do_stamp = 0, redundant = 0;
    mqvpn_reorder_tx_peek_t peek = {0};
    if (tun_decide_lane(c, conn, pkt, len, ip_ver, &do_stamp, &peek, &redundant) !=
        TUN_INGRESS_PROCEED) {
        return MQVPN_OK;
    }

    return tun_send_datagram(c, conn, pkt, len, do_stamp, &peek, redundant);
}

int
mqvpn_client_on_socket_recv(mqvpn_client_t *c, mqvpn_path_handle_t path,
                            const uint8_t *pkt, size_t len, const struct sockaddr *peer,
                            socklen_t peer_len)
{
    if (!c || !pkt || len == 0 || len > 65536) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);
    if (!c->engine) return MQVPN_ERR_ENGINE;

    /* Local address for this path, if the platform supplied one. Length 0 is
     * how xquic is told "unknown" (it keeps conn->local_addrlen == 0 and
     * retries on the next packet); handing it sizeof(sockaddr_storage) with a
     * zeroed buffer would instead record a bogus all-zero local address. */
    struct sockaddr_storage local_addr;
    socklen_t local_len = 0;
    memset(&local_addr, 0, sizeof(local_addr));

    path_entry_t *pe = find_path_by_handle(c, path);
    if (pe) {
        pe->bytes_rx += len;
        c->bytes_rx += len;
        if (pe->local_addr_len > 0) {
            memcpy(&local_addr, &pe->local_addr, pe->local_addr_len);
            local_len = pe->local_addr_len;
        }
    }

    uint64_t recv_time = client_now_us(c);
    xqc_engine_packet_process(c->engine, pkt, len, (struct sockaddr *)&local_addr,
                              local_len, peer, peer_len, (xqc_usec_t)recv_time, NULL);

    return MQVPN_OK;
}

/* ─── Tick: path recovery ─── */

/* PR4 — drive retry timer for both CREATE_WAIT (never validated) and
 * DEGRADED (was validated). Spec §5.1 / §6.1: shared retry counter, shared
 * backoff, shared activation entrypoint. Dispatches PATH_EVENT_RETRY_TIMER;
 * path_on_retry_timer in path_state_machine.c handles the state-aware
 * retry_target dispatch + retry counter bookkeeping. */
static void
tick_drive_retry_timer(mqvpn_client_t *c, path_entry_t *p, int idx, uint64_t now)
{
    if (p->state != PATH_LC_DEGRADED && p->state != PATH_LC_CREATE_WAIT) return;
    if (p->recreate_after_us == 0 || now < p->recreate_after_us) return;

    uint64_t new_id = 0;
    activate_result_t r = activate_via_xquic_classify(c, p, 0, &new_id);
    LOG_I(c, "path[%d] retry: result=%s retries=%d/%d", idx,
          r == ACTIVATE_OK               ? "OK"
          : r == ACTIVATE_PERMANENT_FAIL ? "PERMANENT"
                                         : "TRANSIENT",
          p->recreate_retries, PATH_RECREATE_MAX_RETRIES);

    path_event_ctx_t ctx = {
        .result = r,
        .new_xqc_path_id = new_id,
        .now_us = now,
    };
    path_on_event(c, p, PATH_EVENT_RETRY_TIMER, &ctx);
    /* Note: the old code set p->path_stable_since_us to `now` after success
     * here, but that violated the VALIDATING invariant (path_stable_since_us
     * must be 0 in VALIDATING). The stability-timer anchor is now set on
     * VALIDATION_OK in path_on_validation_ok. */
}

/* Detect xquic-side path validation completion. xquic does not expose a
 * callback for "path validated" — server-side mqvpn already polls
 * paths_info[].path_state (derive_mp_state_label() in mqvpn_server.c); we
 * mirror that here for the client side. Called once per tick before the
 * per-slot loop so the xqc_conn_get_stats result is shared across all
 * VALIDATING slots.
 *
 * XQC_PATH_STATE_ACTIVE lives in the private xqc_multipath.h and is not
 * visible to library consumers, so this uses the MQVPN_XQC_PATH_STATE_ACTIVE
 * mirror; tests/test_xquic_abi_pin.c pins it (and the other path_state
 * values) to the real enum. */
static void
tick_check_all_validations(mqvpn_client_t *c, uint64_t now)
{
    /* multipath_ready guards against c->conn->cid being garbage before
     * cb_conn_create populates it, AND against cb_ready_to_create_path not
     * yet having created any paths (paths_info would be empty sentinels). */
    if (!c->multipath_ready || !c->conn) return;

    /* Quick scan: any VALIDATING slot at all? Avoid the get_stats call when
     * nothing to do (the common steady-state). */
    int any_validating = 0;
    for (int i = 0; i < c->n_paths; i++) {
        if (c->paths[i].state == PATH_LC_VALIDATING) {
            any_validating = 1;
            break;
        }
    }
    if (!any_validating) return;

    xqc_conn_stats_t st = xqc_conn_get_stats(c->engine, &c->conn->cid);

    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        if (p->state != PATH_LC_VALIDATING) continue;

        const xqc_path_metrics_t *pm = xqc_find_path_metrics(&st, p->xqc_path_id);
        if (!pm) continue;
        /* Skip paths not yet xquic-ACTIVE (still validating below). The
         * value is pinned to xquic's enum by tests/test_xquic_abi_pin.c. */
        if (pm->path_state != MQVPN_XQC_PATH_STATE_ACTIVE) continue;

        /* Backup paths created under backup_fec or failover are STANDBY
         * (spec §10.1.1); the scheduler is immutable per-connection and the
         * flag per path, so the result is stable for the lifetime of this
         * path. Dispatched via VALIDATION_OK; the handler sets
         * path_stable_since_us = now and transitions to the carried
         * target. */
        path_lifecycle_t target = client_path_is_backup(c, p, p->xqc_path_id == 0)
                                      ? PATH_LC_STANDBY
                                      : PATH_LC_ACTIVE;
        path_event_ctx_t v_ctx = {.validated_target = target, .now_us = now};
        path_on_event(c, p, PATH_EVENT_VALIDATION_OK, &v_ctx);
        LOG_I(c, "path[%d] activated: path_id=%" PRIu64 " iface=%s state=%s", i,
              p->xqc_path_id, p->name, path_lifecycle_name(target));
    }
    free(st.paths_info);
}

/* PR4 — tick_confirm_stable_path relocated to path_state_machine.c as
 * path_fsm_tick_confirm_stable() (§7.1 file-scope allow for path_stable_since_us
 * and recreate_retries direct writes). */

static void
tick_path_recovery(mqvpn_client_t *c)
{
    if (!c->multipath_ready || c->state != MQVPN_STATE_ESTABLISHED) return;

    uint64_t now = client_now_us(c);
    tick_check_all_validations(c, now);
    for (int i = 0; i < c->n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        client_path_residence_check(c, p, now);
        tick_drive_retry_timer(c, p, i, now);
        path_fsm_tick_confirm_stable(c, p, now);
    }
}

/* ─── Tick: reconnect ─── */

static void
tick_reconnect(mqvpn_client_t *c)
{
    if (c->state != MQVPN_STATE_RECONNECTING || c->reconnect_scheduled_us == 0) return;

    uint64_t t = client_now_us(c);
    if (t < c->reconnect_scheduled_us) return;

    c->reconnect_scheduled_us = 0;
    LOG_I(c, "attempting reconnection (attempt %d)...", c->reconnect_attempts);

    /* Same re-entrancy fence as mqvpn_client_connect(): the reset below
     * fires callbacks synchronously, and a callback calling
     * connect()/disconnect() mid-transaction must be refused. */
    c->in_connect = 1;

    /* Reset path state for a fresh connection attempt. */
    client_reset_paths_for_reconnect(c);

    int start_rc = cli_start_connection(c);
    /* Unsafe window over (see mqvpn_client_connect): callbacks below run
     * against committed state and may call lifecycle APIs again. */
    c->in_connect = 0;

    if (start_rc < 0) {
        int delay = client_arm_reconnect_timer(c);
        LOG_I(c, "reconnect failed, retrying in %ds (attempt %d)", delay,
              c->reconnect_attempts);
        if (c->cbs.reconnect_scheduled) c->cbs.reconnect_scheduled(delay, c->user_ctx);
    } else {
        client_set_state(c, MQVPN_STATE_CONNECTING);
        xqc_engine_main_logic(c->engine);
    }
}

/* ─── Tick: handshake stall watchdog ─── */

static void
tick_handshake_watchdog(mqvpn_client_t *c)
{
    if (c->shutting_down) return;
    if (!client_handshake_stalled(c, client_now_us(c))) return;

    const char *iface = "?";
    path_entry_t *pp = NULL;
    if (c->primary_path_idx >= 0 && c->primary_path_idx < c->n_paths) {
        pp = &c->paths[c->primary_path_idx];
        iface = pp->name;
    }
    /* A failure already reported for this connection (a rejected certificate
     * whose close still drains) is its cause: the stall is no timeout, and no
     * "no answer" on the path. */
    if (!(c->conn && c->conn->tunnel_notified)) {
        c->handshake_timed_out = 1;
        c->handshake_stalled_path = pp ? pp->handle : -1;
        /* a more specific cause (a failed send, a drop) says more */
        if (pp && pp->fail == MQVPN_PATH_FAIL_NONE) pp->fail = MQVPN_PATH_FAIL_NO_ANSWER;
    }
    LOG_W(c, "handshake stalled %dms on path[%d] (%s); aborting to rotate",
          HANDSHAKE_STALL_TIMEOUT_MS, c->primary_path_idx, iface);

    /* Clear immediately so xqc_engine_main_logic running below can fire
     * cb_h3_conn_close synchronously without the watchdog re-firing. */
    c->handshake_started_us = 0;

    if (c->engine && c->conn) {
        /* xqc_h3_conn_close marks the conn for close. Engine drains it on
         * the next main_logic call (already queued in mqvpn_client_tick after
         * this watchdog) and fires cb_h3_conn_close, which arms the reconnect
         * timer; tick_reconnect → client_reset_paths_for_reconnect rotates
         * primary_path_idx so the dead first path is skipped. */
        xqc_h3_conn_close(c->engine, &c->conn->cid);
    } else {
        /* No live conn (cli_start_connection failed earlier) — shortcut to
         * reconnect via the same code path. Rotation still happens in
         * client_reset_paths_for_reconnect. */
        client_arm_reconnect_timer(c);
        client_set_state(c, MQVPN_STATE_RECONNECTING);
    }
}

MQVPN_INTERNAL
int
mqvpn_client_handshake_timed_out(const mqvpn_client_t *c, mqvpn_path_handle_t *stalled)
{
    if (!c || !c->handshake_timed_out) return 0;
    if (stalled) *stalled = c->handshake_stalled_path;
    return 1;
}

MQVPN_INTERNAL
int
mqvpn_client_get_path_fail(const mqvpn_client_t *c, mqvpn_path_handle_t h,
                           mqvpn_path_fail_t *fail, mqvpn_platform_reason_t *reason,
                           mqvpn_path_status_t *status)
{
    if (!c || !fail || !reason || !status) return -1;
    for (int i = 0; i < c->n_paths; i++) {
        const path_entry_t *p = &c->paths[i];
        if (p->handle != h) continue;
        *fail = p->fail;
        *reason = p->drop_reason;
        *status = p->status;
        return 0;
    }
    return -1;
}

/* ─── Tick ─── */

/* mode as mqvpn_redundant_tx_update_mode returns it: >0 copies stop, <0 resume */
static void
client_report_redundant_mode(mqvpn_client_t *c, int mode)
{
    if (mode > 0)
        LOG_I(c, "redundant mode: no path can carry the stream alone; "
                 "sending without copies");
    else if (mode < 0)
        LOG_I(c, "redundant mode: sending copies on every path again");
    else
        return;
    if (c->cbs.redundant_copies) c->cbs.redundant_copies(mode > 0, c->user_ctx);
}

/* Test-only entry to the report above (tests/test_api.c); hidden from
 * libmqvpn.so's dynamic export table. */
MQVPN_INTERNAL
void
mqvpn_client_test_report_redundant_mode(mqvpn_client_t *c, int mode)
{
    client_report_redundant_mode(c, mode);
}

/* Redundant mode, every 100 ms: re-sync the tracker's slot bindings; while some
 * path is usable, feed it each usable path's minimum RTT (base of its queue) and
 * load, and update overload mode. An update that finds no packet counted for 1 s,
 * or no judgement for 1 s (a total outage skips the update), starts the judgement
 * afresh. */
static void
tick_redundant_refresh(mqvpn_client_t *c)
{
    cli_conn_t *conn = c->conn;
    if (!conn || !conn->redundant_tx) return;
    uint64_t now = client_now_us(c);
    if (conn->redundant_refresh_us && now - conn->redundant_refresh_us < 100000) return;
    conn->redundant_refresh_us = now ? now : 1;

    int usable[MQVPN_MAX_PATHS];
    int nu = redundant_usable_paths(c, conn, usable);
    if (nu == 0 || !c->engine || !c->multipath_ready) return;

    xqc_conn_stats_t st = xqc_conn_get_stats(c->engine, &conn->cid);
    for (int j = 0; j < nu; j++) {
        const xqc_path_metrics_t *pm =
            xqc_find_path_metrics(&st, c->paths[usable[j]].xqc_path_id);
        if (pm)
            mqvpn_redundant_tx_set_path_metrics(conn->redundant_tx, usable[j],
                                                pm->path_min_rtt, pm->path_est_bw,
                                                pm->path_bytes_in_flight);
    }
    free(st.paths_info);

    client_report_redundant_mode(
        c, mqvpn_redundant_tx_update_mode(conn->redundant_tx, usable, nu, now));
}

int
mqvpn_client_tick(mqvpn_client_t *c)
{
    if (!c) return MQVPN_ERR_INVALID_ARG;
    ASSERT_TICK_THREAD(c);

    tick_handshake_watchdog(c);
    /* normally drained from dgram_write_notify; this only keeps a queue that
     * missed one from waiting forever */
    if (c->conn) cli_fq_drain(c, c->conn);
    if (c->engine) xqc_engine_main_logic(c->engine);
    tick_path_recovery(c);
    tick_reconnect(c);

    tick_redundant_refresh(c);

    /* §5/§11.1: drive reorder RX gap timeouts + idle eviction. */
    if (c->conn && c->conn->reorder_rx)
        mqvpn_reorder_rx_tick(c->conn->reorder_rx, client_now_us(c));

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* H2: drive lwIP's manual timers (tcp_tmr cadence lives in the glue). */
    if (c->conn && c->conn->lwip_ctx) mqvpn_lwip_tick(c->conn->lwip_ctx);
    /* H2/Task 13: TCP-lane idle-timeout eviction sweep. Order relative to
     * mqvpn_lwip_tick above is irrelevant (both run every tick; neither
     * depends on the other having just run). */
    if (c->conn && c->conn->tcp_lane)
        mqvpn_tcp_lane_tick(c->conn->tcp_lane, client_now_us(c));
#endif

    return MQVPN_OK;
}

/* ─── Query functions ─── */

mqvpn_client_state_t
mqvpn_client_get_state(const mqvpn_client_t *c)
{
    if (!c) return MQVPN_STATE_CLOSED;
    return c->state;
}

int
mqvpn_client_get_stats(const mqvpn_client_t *c, mqvpn_stats_t *out)
{
    if (!c || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->bytes_tx = c->bytes_tx;
    out->bytes_rx = c->bytes_rx;
    out->dgram_sent = c->dgram_sent;
    out->dgram_recv = c->dgram_recv;
    out->dgram_lost = c->dgram_lost;
    out->dgram_acked = c->dgram_acked;
    out->pkts_lane_tcp = c->pkts_lane_tcp;
    out->pkts_lane_dgram = c->pkts_lane_dgram;
    out->pkts_lane_raw = c->pkts_lane_raw;
    out->pkts_lane_tcp_dropped = c->pkts_lane_tcp_dropped;
    /* tcp_flows_rejected's authoritative source is c->tcp_flows_rejected
     * (pre-lwIP SYN rejections, cap and alloc-failure alike) — see the
     * field comment on c->pkts_lane_tcp above for why this must not be
     * summed with the lane's internal flows_rejected_cap. */
    out->tcp_flows_rejected = c->tcp_flows_rejected;
    client_tx_totals(c, &out->udp_tx_sends, &out->udp_tx_datagrams);
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* tcp_flows_active/total and raw_markers_active are gauges/counters
     * the TCP-lane flow table already maintains (mqvpn_tcp_lane_get_stats)
     * — surface them verbatim rather than re-deriving. Stay 0 (memset
     * above) when hybrid is disabled or the lane never came up. */
    if (c->conn && c->conn->tcp_lane) {
        mqvpn_tcp_lane_stats_t lane_stats;
        mqvpn_tcp_lane_get_stats(c->conn->tcp_lane, &lane_stats);
        out->tcp_flows_active = lane_stats.flows_active;
        out->tcp_flows_total = lane_stats.flows_total;
        out->raw_markers_active = lane_stats.raw_markers_active;
    }
#endif

    /* Get connection-level SRTT from xquic (μs → ms) */
    if (c->engine && c->conn) {
        xqc_conn_stats_t xs = xqc_conn_get_stats(c->engine, &c->conn->cid);
        out->srtt_ms = (int)(xs.srtt / 1000);
        free(xs.paths_info);
    }
    return MQVPN_OK;
}

int
mqvpn_client_get_reorder_stats(const mqvpn_client_t *c, mqvpn_reorder_stats_t *out)
{
    if (!c || !out) return -1;
    if (c->conn && c->conn->reorder_rx) {
        mqvpn_reorder_rx_get_stats(c->conn->reorder_rx, out);
    } else {
        memset(out, 0, sizeof(*out));
    }
    return 0;
}

int
mqvpn_client_get_negotiated(const mqvpn_client_t *c, mqvpn_negotiated_t *out)
{
    if (!c || !out) return -1;
    memset(out, 0, sizeof(*out));
    /* both states come after the deciding 200 and after the lane is created */
    const cli_conn_t *conn = c->conn;
    if (!conn ||
        (c->state != MQVPN_STATE_TUNNEL_READY && c->state != MQVPN_STATE_ESTABLISHED))
        return 0;
    out->valid = 1;
    if (mqvpn_reorder_should_advertise(c->config.reorder.mode, conn->reorder_rx))
        out->reorder = conn->peer_reorder_supported ? MQVPN_NEG_ON : MQVPN_NEG_REFUSED;
#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    if (conn->tcp_lane)
        out->hybrid = conn->tcp_lane_refused ? MQVPN_NEG_REFUSED : MQVPN_NEG_ON;
#endif
    return 0;
}

int
mqvpn_client_get_paths(const mqvpn_client_t *c, mqvpn_path_info_t *out, int max_paths,
                       int *n_paths)
{
    if (!c || !out || !n_paths) return MQVPN_ERR_INVALID_ARG;

    /* Query xquic per-path metrics for SRTT */
    xqc_conn_stats_t xstats;
    memset(&xstats, 0, sizeof(xstats));
    if (c->engine && c->conn) xstats = xqc_conn_get_stats(c->engine, &c->conn->cid);

    int count = c->n_paths < max_paths ? c->n_paths : max_paths;
    for (int i = 0; i < count; i++) {
        const path_entry_t *p = &c->paths[i];
        out[i].struct_size = sizeof(out[i]);
        out[i].handle = p->handle;
        out[i].status = p->status;
        memcpy(out[i].name, p->name, sizeof(out[i].name));
        out[i].bytes_tx = p->bytes_tx;
        out[i].bytes_rx = p->bytes_rx;

        /* Map SRTT from xquic path metrics (us -> ms) */
        out[i].srtt_ms = 0;
        if (p->xquic_path_live) {
            const xqc_path_metrics_t *pm = xqc_find_path_metrics(&xstats, p->xqc_path_id);
            if (pm) out[i].srtt_ms = (int)(pm->path_srtt / 1000);
        }
    }
    *n_paths = count;
    free(xstats.paths_info);
    return MQVPN_OK;
}

int
mqvpn_client_get_path_stats(const mqvpn_client_t *c, mqvpn_client_path_stats_t *out,
                            size_t stride, int max_paths, int *n_paths)
{
    if (!c || !out || !n_paths || max_paths < 0) return MQVPN_ERR_INVALID_ARG;
    if (stride < offsetof(mqvpn_client_path_stats_t, stats)) return MQVPN_ERR_INVALID_ARG;

    xqc_conn_stats_t xstats;
    memset(&xstats, 0, sizeof(xstats));
    if (c->engine && c->conn) xstats = xqc_conn_get_stats(c->engine, &c->conn->cid);

    int count = c->n_paths < max_paths ? c->n_paths : max_paths;
    size_t copy = stride < sizeof(*out) ? stride : sizeof(*out);
    for (int i = 0; i < count; i++) {
        const path_entry_t *p = &c->paths[i];
        mqvpn_client_path_stats_t e;
        memset(&e, 0, sizeof(e));
        e.struct_size = sizeof(e);
        e.handle = p->handle;
        e.stats.struct_size = sizeof(e.stats);
        if (p->xquic_path_live) {
            const xqc_path_metrics_t *pm = xqc_find_path_metrics(&xstats, p->xqc_path_id);
            if (pm) mqvpn_path_stats_from_metrics(&e.stats, pm);
        }
        memcpy((uint8_t *)out + (size_t)i * stride, &e, copy);
    }
    *n_paths = count;
    free(xstats.paths_info);
    return MQVPN_OK;
}

int
mqvpn_client_get_interest(const mqvpn_client_t *c, mqvpn_interest_t *out)
{
    if (!c || !out) return MQVPN_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);

    int ms = (int)(c->next_wake_us / 1000);

    /* RECONNECTING / CONNECTING blocks below legitimately extend `ms`
     * when xquic hasn't requested a wake (`ms <= 0`): the tunnel is not
     * live in those states, there is no pacing to protect, and we MUST
     * wake at the reconnect / handshake-stall deadline or the FSM stalls.
     * The Recovery / Stability blocks further down are different — there
     * the tunnel is live and extending `ms` would starve BBR pacing. */

    /* During reconnect, wake up for the reconnect timer */
    if (c->state == MQVPN_STATE_RECONNECTING && c->reconnect_scheduled_us > 0) {
        uint64_t t = client_now_us(c);
        if (c->reconnect_scheduled_us > t) {
            int rms = (int)((c->reconnect_scheduled_us - t) / 1000);
            if (ms <= 0 || rms < ms) ms = rms;
        } else {
            ms = 1; /* reconnect is due */
        }
    }

    /* During CONNECTING, wake up no later than the handshake stall deadline
     * so tick_handshake_watchdog can fire even if no packets arrive (a dead
     * primary path produces zero recv events). */
    if (c->state == MQVPN_STATE_CONNECTING && c->handshake_started_us > 0) {
        uint64_t deadline =
            c->handshake_started_us + (uint64_t)HANDSHAKE_STALL_TIMEOUT_MS * 1000;
        uint64_t now_val = client_now_us(c);
        int hms = (deadline > now_val) ? (int)((deadline - now_val) / 1000) : 1;
        if (ms <= 0 || hms < ms) ms = hms;
    }

    /* Account for path recovery and stability timers */
    if (c->multipath_ready && c->state == MQVPN_STATE_ESTABLISHED) {
        uint64_t now_val = client_now_us(c);
        for (int i = 0; i < c->n_paths; i++) {
            const path_entry_t *p = &c->paths[i];
            /* Recovery timer — shorten `ms` only, never extend. Same shape as
             * Stability timer below. Unlike the RECONNECTING / CONNECTING
             * blocks above, the tunnel is live here and BBR pacing depends
             * on near-term ticks.
             *
             * recreate_after_us != 0 exactly in CREATE_WAIT (public PENDING)
             * and DEGRADED — both carry a retry deadline the tick must honor.
             * Gating on the public DEGRADED status alone left CREATE_WAIT
             * retries waiting for an unrelated timer. */
            if (p->recreate_after_us > 0) {
                if (p->recreate_after_us > now_val) {
                    int pms = (int)((p->recreate_after_us - now_val) / 1000);
                    if (ms > 0 && pms < ms) ms = pms;
                } else {
                    ms = 1;
                }
            }
            /* Stability timer — same shape as Recovery timer above. The
             * earlier `ms <= 0 || sms < ms` form was a latent bug: when
             * `path_stable_since_us` is set (PR3+ starts doing this on
             * VALIDATING -> ACTIVE), this block extended `ms` from 0 to
             * ~30000 (PATH_STABLE_THRESHOLD_US in ms), pinning the next
             * libevent tick 30 seconds out. Without periodic ticks, BBR
             * pacing stalled between I/O events, tanking multipath
             * throughput ~3-4x in the WLB aggregate bench. */
            if (p->path_stable_since_us > 0 && p->xquic_path_live) {
                uint64_t stable_at = p->path_stable_since_us + PATH_STABLE_THRESHOLD_US;
                if (stable_at > now_val) {
                    int sms = (int)((stable_at - now_val) / 1000);
                    if (ms > 0 && sms < ms) ms = sms;
                } else {
                    ms = 1;
                }
            }
        }
    }

#ifdef MQVPN_HYBRID_TCP_LANE_ENABLED
    /* H2: lwIP TCP-lane timer (retransmits, TIME-WAIT reaping). Shorten-only,
     * same shape as the Recovery / Stability blocks above: `ms <= 0` here
     * means xquic requested a SUB-MILLISECOND wake (next_wake_us/1000
     * truncates to 0), which the final `ms > 0 ? ms : 1` clamp below
     * services in 1ms — overwriting it with up to 250ms (TCP_TMR_INTERVAL)
     * would delay that imminent pacing wake, the exact BBR stall the
     * Stability comment above records. The lone-TCP-flow-while-xquic-quiet
     * case is covered by that same clamp (ms <= 0 always yields a 1ms
     * wake), so shorten-only is sufficient AND protects pacing. Returns -1
     * when no lwIP timer is pending, leaving `ms` untouched. */
    if (c->conn && c->conn->lwip_ctx) {
        int lwip_ms = mqvpn_lwip_next_timeout_ms(c->conn->lwip_ctx);
        if (lwip_ms >= 0 && ms > 0 && lwip_ms < ms) ms = lwip_ms;
    }
#endif

    /* Reorder gap deadline: shorten-only like the timers above. A flow stalled
     * behind a lost datagram sends nothing, so without this the timeout waits
     * for the next unrelated xquic wake (seconds on a quiet connection). */
    if (c->conn && c->conn->reorder_rx) {
        uint64_t deadline = mqvpn_reorder_rx_next_deadline_us(c->conn->reorder_rx);
        if (deadline != UINT64_MAX) {
            uint64_t t = client_now_us(c);
            /* Compared as uint64: MaxWaitMs has no upper bound, so the
             * remaining time may not fit an int. */
            uint64_t gms = deadline > t ? (deadline - t) / 1000 + 1 : 1;
            if (ms > 0 && gms < (uint64_t)ms) ms = (int)gms;
        }
    }

    out->next_timer_ms = ms > 0 ? ms : 1;
    out->tun_readable = (c->tun_active && !(c->conn && c->conn->backpressure)) ? 1 : 0;
    out->is_idle = (c->state != MQVPN_STATE_ESTABLISHED) ? 1 : 0;
    return MQVPN_OK;
}

/* ─── Server address setup (called by platform before connect) ─── */

int
mqvpn_client_set_server_addr(mqvpn_client_t *c, const struct sockaddr *addr,
                             socklen_t addrlen)
{
    if (!c || !addr) return MQVPN_ERR_INVALID_ARG;
    /* Reject an oversized addrlen instead of copying: this is an exported
     * FFI/JNI entry point, so a miscomputed socklen_t (or a corrupted
     * addrinfo ai_addrlen) larger than sockaddr_storage would otherwise
     * overrun c->server_addr into adjacent fields. Rejecting (rather than
     * clamping) also avoids memcpy over-reading the caller's real sockaddr
     * object, which is typically far smaller than the bogus length; every
     * legitimate sockaddr fits in sockaddr_storage, so an oversized length
     * is always a caller bug. Mirrors mqvpn_server_set_transport. A length
     * too short for any IP sockaddr is refused too, before sa_family or any
     * state is touched: the server address is always IPv4 or IPv6. */
    if (addrlen > sizeof(c->server_addr) || addrlen < sizeof(struct sockaddr_in))
        return MQVPN_ERR_INVALID_ARG;
    memcpy(&c->server_addr, addr, addrlen);
    c->server_addrlen = addrlen;

    /* The classifier keeps TCP to the dialed address on the RAW lane
     * (client_server_addr in classifier.h); learned here, from the address
     * the QUIC connection dials, so every platform and every re-resolve
     * that comes through this call keeps it current. */
    const uint8_t *bytes = NULL;
    uint8_t family = 0;
    if (addr->sa_family == AF_INET) {
        family = 4;
        bytes = (const uint8_t *)&((const struct sockaddr_in *)addr)->sin_addr;
    } else if (addrlen >= sizeof(struct sockaddr_in6) && addr->sa_family == AF_INET6) {
        family = 6;
        bytes = (const uint8_t *)&((const struct sockaddr_in6 *)addr)->sin6_addr;
    }
    mqvpn_dialed_server_learn(family, bytes, c->config.hybrid.client_server_addr);
    return MQVPN_OK;
}

/* ── Redundant-mode test hooks (declared in mqvpn_internal.h) ── */

MQVPN_INTERNAL
int
mqvpn_client_test_set_dedup(mqvpn_client_t *c, int peer)
{
    if (!c || !c->conn) return -1;
    c->conn->peer_dedup_supported = peer;
    cli_dedup_update(c->conn, cli_known_udp_mss(c->conn));
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_set_addr(mqvpn_client_t *c, int family)
{
    if (!c || !c->conn) return -1;
    if (family == 4) {
        static const uint8_t ip4[4] = {10, 0, 0, 2}; /* rt_udp_pkt's source */
        c->conn->addr_assigned = 1;
        memcpy(c->conn->assigned_ip, ip4, 4);
        c->conn->assigned_prefix = 24;
    } else {
        c->conn->addr6_assigned = 1;
        c->conn->assigned_ip6[0] = 0xfd;
        c->conn->assigned_ip6[15] = 2;
        c->conn->assigned_prefix6 = 128;
    }
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_drain(mqvpn_client_t *c, mqvpn_test_send_fn send, void *ud)
{
    if (!c || !c->conn) return -1;
    c->conn->test_send = send;
    c->conn->test_send_ud = ud;
    cli_fq_drain(c, c->conn);
    c->conn->test_send = NULL;
    c->conn->test_send_ud = NULL;
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_dedup_active(const mqvpn_client_t *c)
{
    return c && c->conn ? cli_dedup_on(c->conn) : -1;
}

MQVPN_INTERNAL
uint32_t
mqvpn_client_test_dedup_next_seq(const mqvpn_client_t *c)
{
    return c && c->conn ? c->conn->dedup_next_seq : 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_fixture(mqvpn_client_t *c, int n_paths, size_t dgram_mss,
                                    int reorder_peer)
{
    if (!c || !c->config.redundant || n_paths < 0 || n_paths > MQVPN_MAX_PATHS) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->redundant_tx = mqvpn_redundant_tx_new();
    if (!conn->redundant_tx) return -1;
    conn->tunnel_ok = 1;
    conn->dgram_mss = dgram_mss;
    conn->masque_stream_id = 4;
    if (reorder_peer) {
        conn->reorder_tx = mqvpn_reorder_tx_new(&c->config.reorder, 1);
        if (!conn->reorder_tx) return -1;
        conn->peer_reorder_supported = 1;
    }
    for (int i = 0; i < n_paths; i++) {
        path_entry_t *p = &c->paths[i];
        p->xquic_path_live = 1;             /* LINT-ALLOW: test wrapper seed */
        p->state = PATH_LC_ACTIVE;          /* LINT-ALLOW: test wrapper seed */
        p->xqc_path_id = 100 + (uint64_t)i; /* LINT-ALLOW: test wrapper seed */
    }
    if (c->n_paths < n_paths) c->n_paths = n_paths; /* LINT-ALLOW: test wrapper seed */
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_mss_updated(mqvpn_client_t *c, size_t dgram_mss, int reorder_peer)
{
    if (!c) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->masque_stream_id = 4;
    conn->peer_reorder_supported = reorder_peer;
    c->tun_active = 1;
    cb_dgram_mss_updated(NULL, dgram_mss, conn);
    return c->mtu;
}

MQVPN_INTERNAL
int
mqvpn_client_test_dgram_read(mqvpn_client_t *c, const uint8_t *data, size_t len,
                             int tun_active)
{
    if (!c) return -1;
    if (!c->conn && mqvpn_client_test_conn_alloc(c) != 0) return -1;
    cli_conn_t *conn = c->conn;
    conn->masque_stream_id = 4;
    c->tun_active = tun_active;
    cb_dgram_read(NULL, data, len, conn, 0);
    return 0;
}

MQVPN_INTERNAL
int
mqvpn_client_test_reorder_peek_hdr(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                                   uint8_t hdr_out[MQVPN_REORDER_HDR_LEN])
{
    cli_conn_t *conn = c ? c->conn : NULL;
    if (!conn || !conn->reorder_tx) return -1;
    size_t udp_mss =
        xqc_h3_ext_masque_udp_mss(conn->dgram_mss, conn->masque_stream_id, MQVPN_CTX_IP);
    mqvpn_reorder_tx_peek_t peek = {0};
    int act = (int)mqvpn_reorder_tx_peek(conn->reorder_tx, pkt, len, client_now_us(c),
                                         (uint32_t)udp_mss, &peek);
    if (act == MQVPN_REORDER_TX_STAMP) memcpy(hdr_out, peek.hdr, MQVPN_REORDER_HDR_LEN);
    return act;
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_send(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                                 mqvpn_test_send_fn send, void *ud)
{
    if (!c || !c->conn) return -1;
    c->conn->test_send = send;
    c->conn->test_send_ud = ud;
    int r = mqvpn_client_on_tun_packet(c, pkt, len);
    c->conn->test_send = NULL;
    c->conn->test_send_ud = NULL;
    return r;
}

MQVPN_INTERNAL
int
mqvpn_client_test_decide_lane(mqvpn_client_t *c, const uint8_t *pkt, size_t len,
                              int *do_stamp, int *redundant)
{
    mqvpn_reorder_tx_peek_t peek = {0};
    *do_stamp = 0;
    *redundant = 0;
    return (int)tun_decide_lane(c, c->conn, pkt, len, pkt[0] >> 4, do_stamp, &peek,
                                redundant);
}

MQVPN_INTERNAL
const mqvpn_hybrid_config_t *
mqvpn_client_test_hybrid_policy(const mqvpn_client_t *c)
{
    return &c->config.hybrid;
}

MQVPN_INTERNAL
void
mqvpn_client_test_dgram_notify(mqvpn_client_t *c, uint64_t dgram_id, int acked)
{
    cli_dgram_notify(c ? c->conn : NULL, dgram_id, acked);
}

MQVPN_INTERNAL
int
mqvpn_client_test_redundant_outstanding(mqvpn_client_t *c, int idx)
{
    if (!c || !c->conn || !c->conn->redundant_tx) return -1;
    return mqvpn_redundant_tx_outstanding(c->conn->redundant_tx, idx);
}

MQVPN_INTERNAL
struct mqvpn_redundant_tx_s *
mqvpn_client_test_redundant_tx(mqvpn_client_t *c)
{
    return (c && c->conn) ? c->conn->redundant_tx : NULL;
}

MQVPN_INTERNAL
void
mqvpn_client_test_set_slot(mqvpn_client_t *c, int idx, int live, uint64_t xqc_path_id)
{
    path_entry_t *p = &c->paths[idx];
    p->xquic_path_live = live ? 1 : 0; /* LINT-ALLOW: test wrapper seed */
    p->xqc_path_id = xqc_path_id;      /* LINT-ALLOW: test wrapper seed */
}
