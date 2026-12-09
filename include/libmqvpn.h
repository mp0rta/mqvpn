// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * libmqvpn — Multipath QUIC VPN library
 *
 * Public API header (single file).
 * Version: 0.23.0 (callback ABI version 3)
 *
 * Thread safety: All functions must be called from a single thread
 * (the "tick thread"). Debug builds assert this (ASSERT_TICK_THREAD inside the library).
 */

#ifndef LIBMQVPN_H
#define LIBMQVPN_H

#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <sys/socket.h> /* socklen_t, struct sockaddr */
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ─── Visibility ─── */

#ifdef _WIN32
#  define MQVPN_API __declspec(dllexport)
#else
#  define MQVPN_API __attribute__((visibility("default")))
#endif

/* ─── Version ─── */

#define MQVPN_VERSION_MAJOR 0
#define MQVPN_VERSION_MINOR 23
#define MQVPN_VERSION_PATCH 0

/* ─── ABI ─── */

#define MQVPN_CALLBACKS_ABI_VERSION 3

/* ─── Capacity constants ─── */

#define MQVPN_MAX_USERS 64
/* ABI-FROZEN — do not bump. MQVPN_MAX_PATHS is baked into the layout of
 * public structs (mqvpn_client_info_t embeds paths[MQVPN_MAX_PATHS] by
 * value), and the library fills that array bounded by ITS OWN compiled-in
 * value: a caller built against an older header linked to a newer .so
 * with a larger value would take an out-of-bounds write past its
 * caller-provided storage (stack or heap).
 * If more path headroom is ever needed, add a caller-bounded paginated
 * API instead (mqvpn_client_get_paths already takes max_paths and is the
 * model to follow). Enforced: tests/test_xquic_abi_pin.c pins this value
 * at compile time, so a bump cannot build without meeting this comment. */
#define MQVPN_MAX_PATHS            8
#define MQVPN_INIT_MAX_PATH_ID_MAX UINT64_C(128)

/* ─── Opaque handles ─── */

typedef struct mqvpn_client_s mqvpn_client_t;
typedef struct mqvpn_server_s mqvpn_server_t;
typedef struct mqvpn_config_s mqvpn_config_t;

typedef int64_t mqvpn_path_handle_t;

/* ─── Transport contract (ABI 3) ───
 *
 * The library owns none of the UDP sockets the tunnel runs over: every path
 * (client) and the shared listen socket (server) is reached through an ops
 * table the platform installs, and the platform creates and closes those
 * sockets. The one exception to this split is the server side of the hybrid
 * TCP lane, which opens and closes its relayed TCP connections itself (see
 * egress_fd_register). Bundled implementations: include/mqvpn_bind_posix.h
 * (Linux/macOS/iOS/Android) and, on Windows, mqvpn_bind_winsock.h. */

typedef struct {
    const uint8_t *data;
    size_t len;
} mqvpn_datagram_t;

enum {
    MQVPN_TX_WOULD_BLOCK = -1, /* zero datagrams accepted; transient */
    MQVPN_TX_FAILED = -2,      /* zero datagrams accepted; hard error */
};

/* Cumulative since ctx creation; never resets. FROZEN LAYOUT: embedded by
 * value in mqvpn_bind_posix_stats_t, so growing it is an ABI bump. */
typedef struct {
    uint64_t tx_sends;     /* transport sends that accepted >= 1 datagram */
    uint64_t tx_datagrams; /* datagrams accepted by the transport (bundled
                            * binds: handed to the OS). Bytes are NOT reported
                            * here — the core derives bytes_tx from the
                            * accepted prefix itself. */
} mqvpn_transport_stats_t;

/* Callback execution contract for both client and server transport ops:
 * libmqvpn invokes every callback synchronously on its single tick thread.
 * A callback MUST NOT re-enter libmqvpn or block that thread. A send that
 * cannot proceed immediately returns WOULD_BLOCK, or copies the datagram and
 * reports it accepted; get_stats/release/release_scope return promptly. */

/* Per-path transport ops (client). The library copies the recognised prefix
 * (min(struct_size, sizeof)) at add_path time; the caller's table may be
 * freed afterwards. `send` is required; the rest are optional (NULL). */
typedef struct {
    uint32_t struct_size;
    /* Precondition n >= 1; all datagrams go to `peer`.
     * Returns 1..n = contiguous prefix SYNCHRONOUSLY CONSUMED by the
     * transport (partial success is a positive count even if the remainder
     * would block), or MQVPN_TX_WOULD_BLOCK / MQVPN_TX_FAILED when nothing
     * was accepted. 0 is a contract violation (logged once, treated as
     * FAILED).
     * WOULD_BLOCK recovery: the library re-offers the datagram from its own
     * engine passes and timers (the next outbound write, inbound packets,
     * pacing, PTO; in the worst case the keepalive/idle timer), exactly as
     * it always handled a socket EAGAIN; ABI 3 has no "writable again"
     * notification. Two out-of-band sends cannot express "later" at all and
     * treat WOULD_BLOCK as a hard error: a server NAT-rebinding path
     * challenge (lost; the next packet from the new address retries) and a
     * server pre-accept send (requeued, not lost). A transport that can stay
     * blocked for long (relay, bounded queue) should therefore copy and
     * report the datagram accepted rather than return WOULD_BLOCK.
     * Buffer lifetime: `bufs`, every `bufs[i].data` and `peer` are valid
     * ONLY for the duration of the call. A transport that completes
     * asynchronously MUST copy the accepted prefix before returning. */
    int (*send)(void *ctx, const mqvpn_datagram_t *bufs, unsigned n,
                const struct sockaddr *peer, socklen_t peer_len);
    /* The library zero-initialises *out. MQVPN_OK = snapshot valid; any other
     * return = nothing consumed. A failure never blocks release(). */
    int (*get_stats)(void *ctx, mqvpn_transport_stats_t *out);
    /* ctx destructor. NULL = the ctx needs no finalisation (NULL / static /
     * externally owned). Must NOT close sockets — the platform owns them. */
    void (*release)(void *ctx);
} mqvpn_path_ops_t;

/* Server: one shared transport, sends tagged with a per-connection scope so
 * the implementation can keep per-destination sticky state (e.g. GSO
 * fallback) with a lifetime equal to the QUIC connection. Scope 0 =
 * transient (pre-accept / stateless reset): the transport MUST NOT create
 * persistent state for it and release_scope(0) is never called. Nonzero
 * scopes are issued monotonically, one per accepted connection, and never
 * reused within a server's lifetime (the counter refuses new connections
 * rather than wrap). */
typedef uint64_t mqvpn_server_tx_scope_t;

typedef struct {
    uint32_t struct_size;
    /* Same send contract as mqvpn_path_ops_t::send above, scope aside:
     * precondition n >= 1, return the contiguous prefix synchronously
     * consumed (1..n) or MQVPN_TX_WOULD_BLOCK / MQVPN_TX_FAILED when
     * nothing was accepted, 0 is a contract violation, WOULD_BLOCK is
     * recovered by the library re-offering the datagram, and `bufs`,
     * every `bufs[i].data` and `peer` are valid ONLY for the call. */
    int (*send)(void *ctx, mqvpn_server_tx_scope_t scope, const mqvpn_datagram_t *bufs,
                unsigned n, const struct sockaddr *peer,
                socklen_t peer_len); /* required */
    /* Called exactly once for every nonzero scope the library issued, during
     * that connection's teardown — including a scope `send` was never called
     * with, because the scope is issued when the connection is accepted.
     * Never called with scope 0. */
    void (*release_scope)(void *ctx, mqvpn_server_tx_scope_t scope); /* optional */
    int (*get_stats)(void *ctx, mqvpn_transport_stats_t *out);       /* optional */
    void (*release)(void *ctx);                                      /* optional */
} mqvpn_server_transport_ops_t;

/* ─── Error codes ─── */

typedef enum {
    MQVPN_OK = 0,
    MQVPN_ERR_INVALID_ARG = -1,
    MQVPN_ERR_NO_MEMORY = -2,
    MQVPN_ERR_ENGINE = -3,         /* xquic engine error */
    MQVPN_ERR_TLS = -4,            /* TLS handshake failure */
    MQVPN_ERR_AUTH = -5,           /* PSK auth failure (403) */
    MQVPN_ERR_PROTOCOL = -6,       /* MASQUE not supported */
    MQVPN_ERR_POOL_FULL = -7,      /* server: IP pool exhausted */
    MQVPN_ERR_MAX_CLIENTS = -8,    /* server: max clients reached */
    MQVPN_ERR_AGAIN = -9,          /* back-pressure */
    MQVPN_ERR_CLOSED = -10,        /* connection closed */
    MQVPN_ERR_ABI_MISMATCH = -11,  /* callback ABI version mismatch */
    MQVPN_ERR_TIMEOUT = -12,       /* connection timeout */
    MQVPN_ERR_INVALID_STATE = -13, /* operation not valid in current state */
} mqvpn_error_t;

/* ─── Enumerations ─── */

#ifndef MQVPN_LOG_LEVEL_DEFINED
#  define MQVPN_LOG_LEVEL_DEFINED
typedef enum {
    MQVPN_LOG_DEBUG = 0,
    MQVPN_LOG_INFO = 1,
    MQVPN_LOG_WARN = 2,
    MQVPN_LOG_ERROR = 3,
} mqvpn_log_level_t;
#endif

typedef enum {
    MQVPN_MODE_CLIENT = 0,
    MQVPN_MODE_SERVER = 1,
} mqvpn_mode_t;

typedef enum {
    MQVPN_SCHED_MINRTT = 0,
    MQVPN_SCHED_WLB = 1,
    MQVPN_SCHED_BACKUP_FEC =
        2, /* FEC repair on standby path. Requires XQC_ENABLE_FEC build. */
    MQVPN_SCHED_WLB_UDP_PIN = 3, /* WLB + 5-tuple pin for UDP flows. */
    MQVPN_SCHED_FAILOVER = 4,    /* Backup paths idle until the others fail. */
} mqvpn_scheduler_t;

typedef enum {
    MQVPN_REINJ_OFF = 0,
    MQVPN_REINJ_DEADLINE = 1, /* stream lane: lateness + LOW-class duplication */
    MQVPN_REINJ_IDLE = 2,     /* stream lane: duplicate unacked when send queue idle */
    /* 3 was MQVPN_REINJ_DGRAM (removed); do not reuse */
} mqvpn_reinjection_t;

/* Flow-aware reorder-only datagram delivery (see reorder design spec).
 * AUTO is deferred to a later phase and will be appended as = 2. */
typedef enum {
    MQVPN_REORDER_OFF = 0,
    MQVPN_REORDER_ON = 1,
} mqvpn_reorder_mode_t;

/* Per-rule reorder profile (§16.1). Values 0/1/2 are ABI-fixed; presets are
 * appended (cellular_bond/fiber_lte) so the enum is no longer 3-valued. */
typedef enum {
    MQVPN_RPROF_QUIC_BULK = 0,     /* back-compat alias of CELLULAR_BOND preset */
    MQVPN_RPROF_LOW_LATENCY = 1,   /* reserved; no preset in v1 (inert) */
    MQVPN_RPROF_DEFAULT_UDP = 2,   /* matched but no reorder (OFF class) */
    MQVPN_RPROF_CELLULAR_BOND = 3, /* preset: wait=50ms cap=1024 */
    MQVPN_RPROF_FIBER_LTE = 4,     /* preset: wait=50ms cap=2048 */
} mqvpn_reorder_profile_t;

typedef enum {
    MQVPN_CC_BBR2 = 0, /* default */
    MQVPN_CC_BBR = 1,
    MQVPN_CC_CUBIC = 2,
    MQVPN_CC_NONE = 3, /* unlimited / no congestion control */
} mqvpn_cc_t;

typedef enum {
    MQVPN_STATE_IDLE = 0,
    MQVPN_STATE_CONNECTING = 1,
    MQVPN_STATE_AUTHENTICATING = 2,
    MQVPN_STATE_TUNNEL_READY = 3,
    MQVPN_STATE_ESTABLISHED = 4,
    MQVPN_STATE_RECONNECTING = 5,
    MQVPN_STATE_CLOSED = 6,
    MQVPN_STATE__COUNT = 7,
} mqvpn_client_state_t;

/* State name as the CLI logs it ("IDLE" ... "CLOSED"); "?" for other values. */
MQVPN_API const char *mqvpn_client_state_string(mqvpn_client_state_t state);

/*
 * Path lifecycle:
 *   transport_attached = platform provides I/O for this slot
 *   xquic_path_live   = xquic has a live QUIC path on this slot
 *
 *   PENDING   → no validated xquic path yet: waiting to be tried, validating
 *               (xquic_path_live==1), or waiting for a retry after a failed
 *               attempt. add_path() does not wait for validation: it returns
 *               with the path PENDING (CLOSED on a permanent create failure).
 *   ACTIVE    → validated and usable. Entered only from PENDING, once
 *               validation completes asynchronously.
 *   STANDBY   → validated backup path: under MQVPN_SCHED_FAILOVER and
 *               MQVPN_SCHED_BACKUP_FEC, a backup path (MQVPN_PATH_FLAG_BACKUP)
 *               lands here instead of ACTIVE.
 *   DEGRADED  → xquic closed a validated path (xquic_path_live==0); the
 *               transport is still attached and the library retries it.
 *   CLOSED    → one of:
 *               - retries exhausted, or a permanent create failure: the
 *                 transport is still attached (transport_attached==1), so
 *                 mqvpn_client_reactivate_path() can revive it;
 *               - after drop_path() or remove_path(): transport_attached==0,
 *                 no retry, no reactivation. The platform must stop its I/O,
 *                 close the socket and call
 *                 mqvpn_client_on_platform_path_released(); add_path() cannot
 *                 reuse the slot before that;
 *               - released and cleaned up: add_path() may reuse the slot.
 *
 * One library timer retries failed PENDING attempts and DEGRADED paths,
 * backing off 5s→60s; a successful retry is PENDING again until validated.
 * After 6 failures the path is CLOSED (the count resets after 30s in
 * ACTIVE/STANDBY, and on reconnect).
 */
typedef enum {
    MQVPN_PATH_PENDING = 0,
    MQVPN_PATH_ACTIVE = 1,
    MQVPN_PATH_DEGRADED = 2,
    MQVPN_PATH_STANDBY = 3,
    MQVPN_PATH_CLOSED = 4,
} mqvpn_path_status_t;

MQVPN_API const char *mqvpn_path_status_string(mqvpn_path_status_t status);

/*
 * Outcome of the synchronous half of mqvpn_client_add_path().
 *
 * After add_path, the slot has been registered and (if multipath is
 * already negotiated) activation has been attempted in the same call. The
 * outcome reports what that synchronous attempt produced:
 *
 *   OK              — handle stored. Either activation succeeded (xqc path
 *                     created; PATH_CHALLENGE validation will complete async
 *                     and the slot will land in ACTIVE/STANDBY when xquic
 *                     reports XQC_PATH_STATE_ACTIVE), OR multipath wasn't
 *                     ready yet, or xquic had no path ID for a new path yet
 *                     (-XQC_EMP_NO_AVAIL_PATH_ID: the server has not yet
 *                     acknowledged our CIDs for the next path ID, or granted
 *                     more path IDs), and activation will fire from
 *                     cb_ready_to_create_path once xquic has one.
 *                     In every case the caller keeps the transport (the ctx
 *                     stays installed; the library releases it via
 *                     mqvpn_client_on_platform_path_released() or destroy()).
 *
 *   TRANSIENT_FAIL  — xqc_conn_create_path returned another recoverable
 *                     error (e.g. -XQC_CLOSING while the connection
 *                     closes). The library's tick recovery
 *                     loop will retry with exponential backoff. A handle
 *                     was allocated, so the library owns the ctx: a
 *                     platform that rolls back here must do it with
 *                     remove_path() + on_platform_path_released(), never
 *                     by freeing transport_ctx itself.
 *
 *   PERMANENT_FAIL  — xqc_conn_create_path returned -XQC_EMP_CREATE_PATH
 *                     (path-id cap hit or OOM). "Permanent" describes that
 *                     xquic return, not the slot: the slot is left in
 *                     CLOSED_RECOVERABLE, so mqvpn_client_reactivate_path()
 *                     accepts it and can succeed once the cause clears —
 *                     under draft-21 the peer raises MAX_PATH_ID
 *                     dynamically, so no reconnect may be needed. A Level-2
 *                     reconnect, which resets the path_id namespace, is the
 *                     fallback for when it does not.
 *
 * mqvpn_client_add_path()'s `outcome` parameter is optional. Passing NULL
 * leaves only the handle-layer result: the handle is still returned, but
 * TRANSIENT_FAIL / PERMANENT_FAIL stay invisible until the caller polls
 * status via mqvpn_client_get_paths to discover them. A non-NULL outcome
 * exists because that poll loses information:
 * PR3's PATH_LC_VALIDATING and PATH_LC_CREATE_WAIT both project to
 * MQVPN_PATH_PENDING, so status alone cannot tell sync success from
 * sync transient failure. Platform recovery (RTM_NEWLINK after a
 * carrier-loss drop_path) needs this distinction to avoid rolling back
 * a successful activation and burning xqc path_id budget — see
 * netmon_try_readd_removed_path() (src/platform/posix/netmon_common.c).
 */
typedef enum {
    MQVPN_ADD_PATH_OK = 0,
    MQVPN_ADD_PATH_TRANSIENT_FAIL = 1,
    MQVPN_ADD_PATH_PERMANENT_FAIL = 2,
} mqvpn_add_path_outcome_t;

/*
 * Optional info accompanying a platform path event notification.
 *
 * Fields:
 *   iface  - interface name (NUL-terminated, may be empty if N/A).
 *            Diagnostic only - library does not parse this.
 *   reason - platform-specific reason code. Linux emits RTM_DELLINK
 *            (interface gone), CARRIER_LOST (cable unplugged / peer down),
 *            ADMIN_DOWN (ip link set down) and ADDR_REMOVED (last usable
 *            source address removed while the link stayed up — nmcli
 *            disconnect / DHCP lease loss).
 *            Library does not branch on this - log only.
 *            More values added when concrete emitter ships (iOS variants
 *            etc) - ABI-additive.
 *
 * Future: `platform_net_id` (Android Network handle) is intentionally NOT
 * included now. Android path management uses existing
 * `mqvpn_client_add_path` / `mqvpn_client_remove_path` per spec sec 3.4 /
 * sec 10.2, so this struct's caller is currently Linux-only.
 *
 * Caller may pass NULL info to mqvpn_client_on_platform_path_dropped() for
 * "drop with no diagnostic context" (legacy mqvpn_client_drop_path()
 * semantic). */
typedef enum {
    MQVPN_PLATFORM_REASON_UNKNOWN = 0,
    MQVPN_PLATFORM_REASON_RTM_DELLINK = 1,  /* interface removed */
    MQVPN_PLATFORM_REASON_CARRIER_LOST = 2, /* IFF_UP set, operstate DOWN */
    MQVPN_PLATFORM_REASON_ADMIN_DOWN = 3,   /* IFF_UP cleared (ip link set down) */
    MQVPN_PLATFORM_REASON_ADDR_REMOVED = 4, /* no usable source address left
                                             * (RTM_DELADDR, link stays up) */
    /* extend ABI-additively when concrete emitter ships (iOS variants etc) */
} mqvpn_platform_reason_t;

typedef struct {
    char iface[16]; /* iface name, "" if N/A */
    mqvpn_platform_reason_t reason;
} mqvpn_platform_path_event_info_t;

/* ─── Data structures ─── */

typedef struct {
    uint32_t struct_size;
    uint8_t assigned_ip[4]; /* IPv4 tunnel IP (network order) */
    uint8_t assigned_prefix;
    uint8_t server_ip[4]; /* server tunnel IP */
    uint8_t server_prefix;
    int mtu;
    uint8_t assigned_ip6[16]; /* IPv6 tunnel IP (all-zero = none) */
    /* Prefix to configure on the TUN for assigned_ip6. Client: derived locally
     * (a well-formed wire prefix is widened to at most /112 so the tunnel
     * subnet stays on-link; a malformed prefix > 128 passes through unchanged)
     * — not the wire ADDRESS_ASSIGN prefix, which is this client's own /128.
     * Server: the pool prefix, both for its own TUN (tunnel_config_ready) and
     * in on_client_connected. */
    uint8_t assigned_prefix6;
    int has_v6; /* 1 = IPv6 assigned */
    /* Server's effective scheduler for this connection — appended under ABI 3.
     * Client only (the server leaves both 0). has_server_scheduler = 0: the
     * server did not report one (older server). Read only when struct_size
     * covers these fields. */
    int has_server_scheduler;
    int server_scheduler; /* mqvpn_scheduler_t */
} mqvpn_tunnel_info_t;

typedef struct {
    uint32_t struct_size;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t dgram_sent;
    uint64_t dgram_recv;
    uint64_t dgram_lost;
    uint64_t dgram_acked;
    int srtt_ms;
    /* Hybrid-mode per-lane counters (0 unless hybrid classifier active).
     * tcp/dgram/raw partition every classified packet exactly once. */
    uint64_t pkts_lane_tcp;   /* packets actually handed to the TCP lane (lwIP) */
    uint64_t pkts_lane_dgram; /* packets sent via the datagram lane */
    uint64_t pkts_lane_raw;   /* packets sent via the raw lane, incl. TCP
                               * candidates that fell back to RAW (sticky-RAW,
                               * cap-rejected, non-SYN unknown, lane-less build) */
    /* tcp_flows_active: currently open TCP-lane flows. Client: the TCP-lane
     * flow table's live count. Server: the whole-server count of open
     * egress TCP flows (mqvpn_server_get_stats). */
    uint64_t tcp_flows_active;
    /* tcp_flows_total: cumulative TCP-lane flows opened (never decrements).
     * Client: SYNs the flow table admitted. Server: egress flows admitted. */
    uint64_t tcp_flows_total;
    /* tcp_flows_rejected: cumulative flows refused by a cap. Client: SYNs
     * rejected pre-lwIP (flow-table cap or alloc failure). Server: cap-503s
     * (global fd-budget + per-session tcp_max_flows; ACL 403s / 5xx syscall
     * failures are not counted). */
    uint64_t tcp_flows_rejected;
    /* pkts_lane_tcp_dropped: client-only — TCP-lane packets lwIP refused
     * (e.g. no matching pcb). Always 0 server-side. */
    uint64_t pkts_lane_tcp_dropped;
    /* raw_markers_active: client-only gauge — sticky-RAW markers currently
     * held in the TCP-lane flow table (5-tuples pinned to RAW under
     * tcp=auto). Always 0 server-side. */
    uint64_t raw_markers_active;
    /* Outer-UDP transmit offload counters, the live counterpart of the
     * "udp-tx: " teardown log line. udp_tx_datagrams / udp_tx_sends is the
     * achieved batching factor: 1.0 means every datagram cost its own send
     * syscall — the state the one-shot "udp-gso: GSO enabled" marker cannot
     * distinguish, because that marker only reports the kernel capability
     * probe. Fed by every outer-UDP send path, so the ratio stays meaningful
     * with UdpGso=false and on platforms without the batched callback, where
     * it is exactly 1.0 by construction.
     *
     * There is deliberately no receive-side pair here: RX offload (UDP GRO)
     * is set up and un-coalesced by the bundled transport (mqvpn_bind_posix)
     * — inside this library's .so, but outside the sans-I/O core, which only
     * ever sees one datagram at a time because every receive arrives through
     * mqvpn_client_on_socket_recv() / mqvpn_server_on_socket_recv(). The
     * platform harvests those counters from the bind, and the server's
     * control API reports them from there (see ctrl_socket_create). */
    uint64_t udp_tx_sends;
    uint64_t udp_tx_datagrams;
} mqvpn_stats_t;

typedef struct {
    uint32_t struct_size;
    mqvpn_path_handle_t handle;
    mqvpn_path_status_t status;
    char name[16]; /* interface name */
    int srtt_ms;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
} mqvpn_path_info_t;

typedef struct {
    uint32_t struct_size;
    uint64_t path_id;
    uint64_t srtt_us;
    uint64_t min_rtt_us;
    uint64_t cwnd;
    uint64_t bytes_in_flight;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t pkt_sent;
    uint64_t pkt_recv;
    uint64_t pkt_lost;
    uint8_t state;
} mqvpn_path_stats_t;

typedef struct {
    uint32_t struct_size;
    char username[64];
    char endpoint[64];
    uint64_t connected_at_us;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    mqvpn_path_stats_t paths[MQVPN_MAX_PATHS];
    int n_paths;
} mqvpn_client_info_t;

typedef struct {
    uint32_t struct_size;
    int next_timer_ms; /* ms until next tick() needed */
    int tun_readable;  /* 1 = accept on_tun_packet */
    int is_idle;       /* 1 = no active streams */
} mqvpn_interest_t;

typedef struct {
    uint32_t struct_size;
    char iface[16];          /* interface name (optional) */
    uint8_t local_addr[128]; /* sockaddr storage */
    uint32_t local_addr_len;
    int64_t platform_net_id; /* Android: Network handle */
    uint32_t flags;          /* MQVPN_PATH_FLAG_* */
} mqvpn_path_desc_t;

/* mqvpn_path_desc_t.flags: a backup path. Under MQVPN_SCHED_FAILOVER and
 * MQVPN_SCHED_BACKUP_FEC it runs STANDBY: failover sends no data on it while
 * a path without the flag works. Under failover only flagged paths are
 * STANDBY. Under backup_fec, once any path is added with the flag, only
 * flagged paths are; with the flag on no path, every path but the one the
 * connection starts on is. */
#define MQVPN_PATH_FLAG_BACKUP (1u << 0)

/* ─── Callback function types ─── */

typedef void (*mqvpn_tun_output_fn)(const uint8_t *pkt, size_t len, void *user_ctx);

typedef void (*mqvpn_tunnel_config_ready_fn)(const mqvpn_tunnel_info_t *info,
                                             void *user_ctx);

/* May be invoked synchronously from inside the TLS handshake (certificate
 * rejected by the platform verifier) on the thread that drives tick(); the
 * handler must not re-enter libmqvpn. */
typedef void (*mqvpn_tunnel_closed_fn)(mqvpn_error_t reason, void *user_ctx);

typedef void (*mqvpn_ready_for_tun_fn)(void *user_ctx);

typedef void (*mqvpn_state_changed_fn)(mqvpn_client_state_t old_state,
                                       mqvpn_client_state_t new_state, void *user_ctx);

/* Path lifecycle observer.
 *
 * Fires on every state transition: PENDING → ACTIVE, ACTIVE → DEGRADED,
 * DEGRADED → CLOSED, etc. Observers should treat this as the authoritative
 * source of truth for a handle's lifecycle.
 *
 * RE-ENTRANCY CONTRACT: this callback MAY be invoked synchronously from
 * inside `mqvpn_client_add_path()`, `mqvpn_client_remove_path()`,
 * `mqvpn_client_drop_path()` and `mqvpn_client_reactivate_path()` —
 * i.e. the event can fire BEFORE the call returns, and for `add_path`
 * even before the caller receives the handle. Callers that store
 * handle → observer mappings must therefore either (a) ignore events
 * for handles they have not yet recorded (works for `add_path`),
 * or (b) snapshot status via `mqvpn_client_get_paths()` after the call
 * returns (works for all four entry points). */
typedef void (*mqvpn_path_event_fn)(mqvpn_path_handle_t path, mqvpn_path_status_t status,
                                    void *user_ctx);

typedef void (*mqvpn_mtu_updated_fn)(int mtu, void *user_ctx);

typedef void (*mqvpn_log_fn)(mqvpn_log_level_t level, const char *msg, void *user_ctx);

/* ─── Client callback table ─── */

typedef struct {
    uint32_t abi_version; /* MQVPN_CALLBACKS_ABI_VERSION */
    uint32_t struct_size;

    /* REQUIRED */
    mqvpn_tun_output_fn tun_output;
    mqvpn_tunnel_config_ready_fn tunnel_config_ready;

    /* RECOMMENDED */
    mqvpn_tunnel_closed_fn tunnel_closed;
    mqvpn_ready_for_tun_fn ready_for_tun;

    /* OPTIONAL */
    mqvpn_state_changed_fn state_changed;
    mqvpn_path_event_fn path_event;
    mqvpn_mtu_updated_fn mtu_updated;
    mqvpn_log_fn log;

    /* Reconnect control — appended under ABI 2 (additive struct_size
     * growth; older callers with a shorter struct leave this NULL). */
    void (*reconnect_scheduled)(int delay_sec, void *user_ctx);

    /* Redundant mode — appended under ABI 3 (additive struct_size growth;
     * OPTIONAL). paused = 1 when no path can carry the stream alone and
     * copies stop; 0 when copies resume. Called on the tick thread. No call
     * with 0 is made when a connection ends while paused; each new
     * connection starts unpaused, so a consumer clears its own paused state
     * when the connection ends. */
    void (*redundant_copies)(int paused, void *user_ctx);
} mqvpn_client_callbacks_t;

#define MQVPN_CLIENT_CALLBACKS_INIT                      \
    {                                                    \
        .abi_version = MQVPN_CALLBACKS_ABI_VERSION,      \
        .struct_size = sizeof(mqvpn_client_callbacks_t), \
    }

_Static_assert(offsetof(mqvpn_client_callbacks_t, abi_version) == 0,
               "abi_version must be at offset 0");

/* ─── Server callback table ─── */

typedef struct {
    uint32_t abi_version;
    uint32_t struct_size;

    mqvpn_tun_output_fn tun_output;                   /* REQUIRED */
    mqvpn_tunnel_config_ready_fn tunnel_config_ready; /* REQUIRED */

    mqvpn_log_fn log;
    void (*on_client_connected)(const mqvpn_tunnel_info_t *info, uint32_t session_id,
                                void *user_ctx);
    void (*on_client_disconnected)(uint32_t session_id, mqvpn_error_t reason,
                                   void *user_ctx);

    /* Hybrid TCP lane egress fd interest — appended under ABI 2 (additive
     * struct_size growth; OPTIONAL — NULL disables
     * tcp_egress; connect-tcp-style requests get 503 if unset). The core
     * (src/hybrid/tcp_egress.c) owns every egress fd's socket()/connect()/
     * send()/recv()/close() syscalls directly — a deliberate exception to
     * the ABI 3 transport-ops split: the client's UDP paths and the
     * server's UDP socket now go through mqvpn_path_ops_t /
     * mqvpn_server_transport_ops_t instead. These two
     * callbacks only ask the platform to (un)register interest in an
     * ALREADY-OPEN fd with its reactor. want_read/want_write may be
     * updated on an already-registered fd (egress_fd_register is called
     * again with new flags, not just once at creation) — on Linux this
     * means replacing the libevent event, not mutating one in place. */
    void (*egress_fd_register)(int fd, int want_read, int want_write, void *fd_ctx,
                               void *user_ctx);
    void (*egress_fd_unregister)(int fd, void *user_ctx);

    /* The server's own addresses, for the connect-tcp egress ACL — appended
     * under ABI 3 (additive struct_size growth; OPTIONAL). Called once per
     * connect-tcp request for each destination it reaches: the target, and
     * the IPv4 address inside a NAT64 64:ff9b::/96 or 6to4 2002::/16 target.
     * dst is an AF_INET or AF_INET6 sockaddr with port 0. Return 1 if
     * packets to dst would be delivered to this host, 0 if not, < 0 if that
     * cannot be told. A local destination is refused like the built-in
     * private ranges unless EgressAllow covers it, and < 0 counts as local
     * (fail closed). NULL disables the check: a platform that leaves it NULL
     * lets clients reach services on the server host through its own
     * addresses. Runs on the tick thread, so it must answer without waiting;
     * the Linux platform asks the kernel with one RTM_GETROUTE. */
    int (*egress_dst_is_local)(const struct sockaddr *dst, socklen_t dst_len,
                               void *user_ctx);
} mqvpn_server_callbacks_t;

#define MQVPN_SERVER_CALLBACKS_INIT                      \
    {                                                    \
        .abi_version = MQVPN_CALLBACKS_ABI_VERSION,      \
        .struct_size = sizeof(mqvpn_server_callbacks_t), \
    }

_Static_assert(offsetof(mqvpn_server_callbacks_t, abi_version) == 0,
               "abi_version must be at offset 0");

/* ─── Configuration API ─── */

MQVPN_API mqvpn_config_t *mqvpn_config_new(void);
MQVPN_API void mqvpn_config_free(mqvpn_config_t *cfg);

MQVPN_API int mqvpn_config_set_server(mqvpn_config_t *cfg, const char *host, int port);
MQVPN_API int mqvpn_config_set_tls_server_name(mqvpn_config_t *cfg, const char *name);
MQVPN_API int mqvpn_config_set_auth_key(mqvpn_config_t *cfg, const char *key);
MQVPN_API int mqvpn_config_add_user(mqvpn_config_t *cfg, const char *username,
                                    const char *key);
/* Like mqvpn_config_add_user, with an optional fixed tunnel IPv4 ("a.b.c.d") for the
 * user. ip == NULL keeps an existing user's address (a new user gets none). An invalid
 * address, 0.0.0.0, one already held by another user, an address for the name
 * "(global)" (the identity of global-key logins), or a name of 64 bytes or more
 * returns MQVPN_ERR_INVALID_ARG and changes nothing. */
MQVPN_API int mqvpn_config_add_user_ip(mqvpn_config_t *cfg, const char *username,
                                       const char *key, const char *ip);
MQVPN_API int mqvpn_config_remove_user(mqvpn_config_t *cfg, const char *username);
MQVPN_API int mqvpn_config_load_json(mqvpn_config_t *cfg, const char *json_text);
MQVPN_API int mqvpn_config_set_insecure(mqvpn_config_t *cfg, int insecure);
MQVPN_API int mqvpn_config_set_scheduler(mqvpn_config_t *cfg, mqvpn_scheduler_t sched);
/* Server only: when non-zero, a client that asks for a scheduler gets it for its
 * own connection's download direction. Default 0 (off). */
MQVPN_API int mqvpn_config_set_allow_client_scheduler(mqvpn_config_t *cfg, int enabled);
/* Client only: when non-zero, ask the server to use this config's scheduler for the
 * download direction too. Needs a server with the knob above on. Default 0 (off). */
MQVPN_API int mqvpn_config_set_request_server_scheduler(mqvpn_config_t *cfg, int enabled);
MQVPN_API int mqvpn_config_set_cc(mqvpn_config_t *cfg, mqvpn_cc_t cc);

/* A parsed mqvpn://HOST[:PORT]?key=<auth key>[&pin=<pin>] connection link. */
typedef struct mqvpn_link_s {
    uint32_t struct_size; /* caller sets sizeof(mqvpn_link_t) before the call */
    char host[256];       /* IPv4, IPv6 without brackets, or hostname */
    int port;             /* 443 when the link has none */
    char auth_key[256];   /* percent-decoded */
    char pin[44];         /* "" when the link has no pin */
} mqvpn_link_t;

/* Parse only; touches no config. Form: mqvpn://HOST[:PORT]?key=...&pin=...
 * (an IPv6 host is written in brackets in the link and returned without them).
 * key is required, pin optional. Values are percent-decoded once; outside an
 * escape only A-Z a-z 0-9 - . _ ~ may appear. key and pin are the only
 * parameters, matched exactly in lower case: any other name (PIN, xpin, an
 * empty one, ...) is rejected. Strict: anything ambiguous or malformed is an
 * error. On error returns MQVPN_ERR_INVALID_ARG and leaves *out unchanged. */
MQVPN_API int mqvpn_link_parse(const char *link, mqvpn_link_t *out);

/* Reinjection (speculative multipath duplication of unacked data). OFF by
 * default. The deadline-mode params are validated as a group: srtt_factor_pct
 * in [100,1000] (percent, e.g. 110 = 1.10x srtt), hard_deadline_ms and
 * deadline_lower_bound_ms in [1,60000]. Values are only consulted when mode
 * is MQVPN_REINJ_DEADLINE — see mqvpn_conn_settings.c. */
MQVPN_API int mqvpn_config_set_reinjection(mqvpn_config_t *cfg, mqvpn_reinjection_t mode);
MQVPN_API int mqvpn_config_set_reinjection_deadline_params(mqvpn_config_t *cfg,
                                                           int srtt_factor_pct,
                                                           int hard_deadline_ms,
                                                           int deadline_lower_bound_ms);

/* Redundant mode (client only): send each uplink UDP packet on every usable
 * path. An empty port list (n_ports == 0) duplicates all UDP; otherwise only
 * the listed destination ports. Returns MQVPN_ERR_INVALID_ARG for a NULL cfg,
 * n_ports > MQVPN_REDUNDANT_MAX_PORTS, ports == NULL with n_ports > 0, or a 0
 * port; duplicates are removed after the count check. */
#define MQVPN_REDUNDANT_MAX_PORTS 16
MQVPN_API int mqvpn_config_set_redundant(mqvpn_config_t *cfg, int enabled,
                                         const uint16_t *ports, size_t n_ports);

/* Duplicate removal for redundant mode (client and server; default on): the
 * server forwards only the first copy of each packet. Returns
 * MQVPN_ERR_INVALID_ARG for a NULL cfg. */
MQVPN_API int mqvpn_config_set_redundant_dedup(mqvpn_config_t *cfg, int enabled);
MQVPN_API int mqvpn_config_set_log_level(mqvpn_config_t *cfg, mqvpn_log_level_t level);
MQVPN_API int mqvpn_config_set_multipath(mqvpn_config_t *cfg, int enable);
MQVPN_API int mqvpn_config_set_reconnect(mqvpn_config_t *cfg, int enable,
                                         int interval_sec);
MQVPN_API int mqvpn_config_set_killswitch_hint(mqvpn_config_t *cfg, int enable);

/* draft-21 §4.6: set the initial Maximum Path Identifier advertised in TP.
 * 0 = use xquic default (XQC_DEFAULT_INIT_MAX_PATH_ID = 8). Valid explicit
 * values are 1..MQVPN_INIT_MAX_PATH_ID_MAX (128): xquic provisions
 * connection ID sets for every path ID up to it at handshake, at a cost
 * that grows with the square of the value. Set lower (e.g. 2) to
 * deterministically trigger G-P16 PATHS_BLOCKED. */
MQVPN_API int mqvpn_config_set_init_max_path_id(mqvpn_config_t *cfg, uint64_t v);

/* [Multipath] Bbr2FastConvergence. Non-zero (default) enables xquic's BBRv2
 * fast-convergence extension: in PROBE_BW cruise and down the max-bandwidth
 * filter also advances whenever a round's smoothed RTT exceeds the previous
 * round's by a quarter, probing is gated on an extra RTT-check round, and
 * the wall-clock wait between bandwidth probes is not applied. 0 gives
 * standard BBRv2 behaviour for all three. Ignored unless the congestion
 * controller is BBR2. */
MQVPN_API int mqvpn_config_set_bbr2_fast_convergence(mqvpn_config_t *cfg, int on);

/* [Multipath] Bbr2RttvarCompensation. Non-zero (default) enables xquic's
 * BBRv2 extension that adds congestion-window headroom for the windowed RTT
 * variation. 0 gives standard BBRv2 cwnd sizing. Ignored unless the
 * congestion controller is BBR2. */
MQVPN_API int mqvpn_config_set_bbr2_rttvar_compensation(mqvpn_config_t *cfg, int on);

/* Range of the two MTU settings below; 0 is also accepted. */
#define MQVPN_MTU_MIN 1280
#define MQVPN_MTU_MAX 9000
/* TUN MTU cap: 0 = auto (MSS-derived), MQVPN_MTU_MIN..MAX = upper bound. */
MQVPN_API int mqvpn_config_set_tun_mtu(mqvpn_config_t *cfg, int mtu);
/* Underlay path MTU the outer QUIC packets are sized for: 0 = default
 * (1400-byte packets, TUN MTU ~1382), MQVPN_MTU_MIN..MAX = largest IP packet
 * the path carries. Packets are capped at xquic's limit (TUN MTU 1418).
 * IPv6 requires capacity for 1280 inner bytes, including room for reorder:
 * insufficient capacity fails server_start or notifies client tunnel_closed
 * with MQVPN_ERR_INVALID_ARG when IPv6 is assigned. */
MQVPN_API int mqvpn_config_set_path_mtu(mqvpn_config_t *cfg, int mtu);

/* Discover the path MTU (both ends must enable it): packets start at a size
 * any path carries and grow while larger probes are acknowledged, up to the
 * PathMTU size (or the default cap). Default 0 (off).
 * The UDP sockets must send with DF set, so that a probe that does not fit
 * is lost rather than fragmented: the bundled binds and platform layers do
 * it (mqvpn_bind_posix_opts_t / mqvpn_bind_winsock_opts_t dont_fragment); a
 * caller with its own transport must set DF on its sockets itself. */
MQVPN_API int mqvpn_config_set_pmtud(mqvpn_config_t *cfg, int enable);

/* ─── Flow-aware reorder shim config (§16.1) ───
 *
 * These mirror the reorder design spec's builder surface. Values are validated
 * (cross-side invariants like cap-power-of-two and ingress < egress) when the
 * config is applied by the library, not by the setters. Calling none of these
 * leaves the shim disabled (mode OFF, the default). */
MQVPN_API int mqvpn_config_set_reorder_enabled(mqvpn_config_t *cfg,
                                               mqvpn_reorder_mode_t mode);
MQVPN_API int mqvpn_config_set_reorder_wait(mqvpn_config_t *cfg, uint32_t max_wait_ms);
MQVPN_API int mqvpn_config_set_reorder_cap(mqvpn_config_t *cfg, uint32_t cap_packets,
                                           uint64_t max_bytes_per_flow);
MQVPN_API int mqvpn_config_set_reorder_classify(mqvpn_config_t *cfg, uint16_t window,
                                                uint16_t max_large,
                                                uint32_t small_threshold);
MQVPN_API int mqvpn_config_set_reorder_reset(mqvpn_config_t *cfg, uint32_t mark_packets,
                                             uint32_t idle_grace_ms);
MQVPN_API int mqvpn_config_set_reorder_limits(mqvpn_config_t *cfg, uint32_t max_flows,
                                              uint64_t global_max_bytes,
                                              uint32_t ingress_idle_sec,
                                              uint32_t egress_idle_sec);
/* Append one port/protocol → profile rule. Rules are matched in insertion
 * order. Returns MQVPN_ERR_INVALID_ARG if more than the fixed rule cap are
 * added or the profile enum is out of range. */
MQVPN_API int mqvpn_config_add_reorder_rule(mqvpn_config_t *cfg, uint8_t proto,
                                            uint16_t port,
                                            mqvpn_reorder_profile_t profile);

/* ─── Hybrid-mode config (H1) ───
 *
 * Hybrid mode classifies inner TUN packets into per-lane transports (TCP
 * stream lane / datagram lane / raw CONNECT-IP lane). Disabled by default.
 * The TCP mode enum stays internal; the setter takes a plain int:
 * 0 = stream (always use the TCP stream lane), 1 = raw (never), 2 = auto
 * (per-flow decision at SYN time, the default). */
MQVPN_API int mqvpn_config_set_hybrid_enabled(mqvpn_config_t *cfg, int enabled);
/* mode: 0=stream 1=raw 2=auto. Other values → MQVPN_ERR_INVALID_ARG. */
MQVPN_API int mqvpn_config_set_hybrid_tcp_mode(mqvpn_config_t *cfg, int mode);
/* Limits for the future tcp_lane. tcp_max_flows must be > 0 (defaults:
 * 256 flows, 300 s idle timeout). On the CLIENT the effective cap is
 * additionally clamped at lane creation to half the lwIP pcb pool of the
 * build profile (default 512/2 = 256; mobile 128/2 = 64) — above that,
 * pcb exhaustion would hang new connections before the cap's documented
 * reject-with-RST behavior could apply. */
MQVPN_API int mqvpn_config_set_hybrid_limits(mqvpn_config_t *cfg, uint32_t tcp_max_flows,
                                             uint32_t tcp_idle_timeout_sec);
/* Server-side egress connect() timeout for the connect-tcp lane, in
 * seconds (default 10). sec must be > 0. */
MQVPN_API int mqvpn_config_set_hybrid_connect_timeout(mqvpn_config_t *cfg, uint32_t sec);
/* Server-wide cap on concurrent egress TCP fds the connect-tcp lane will
 * ever open (default MQVPN_TCP_MAX_GLOBAL_FLOWS_DEFAULT = 4096), narrowed
 * further at startup by available rlimit headroom — see
 * mqvpn_server_egress_fd_budget(). Distinct from
 * mqvpn_config_set_hybrid_limits()'s tcp_max_flows, which caps concurrent
 * flows per H3 connection, not server-wide. max_flows must be > 0. */
MQVPN_API int mqvpn_config_set_hybrid_max_global_flows(mqvpn_config_t *cfg,
                                                       uint32_t max_flows);
/* Egress ACL for the connect-tcp lane's destination check (server-side
 * only; harmless but unused on clients). `allow` punches holes through the
 * mandatory default-deny (loopback/RFC1918/link-local/CGNAT/multicast/
 * broadcast/the server's own tunnel subnet); `deny` adds extra blocks
 * evaluated after the default-deny set. Each entry is a strict "a.b.c.d/n"
 * IPv4 CIDR string (n = 0..32, no bare-address form). Unlike the INI/JSON
 * file-config loaders (which skip malformed entries with a warning), this
 * setter validates the WHOLE call atomically: any malformed entry rejects
 * the entire call with MQVPN_ERR_INVALID_ARG and leaves cfg unmodified.
 * n_allow/n_deny may be 0 with allow/deny NULL; either list capped at
 * MQVPN_EGRESS_ACL_MAX entries (src/hybrid/classifier.h). Caution:
 * "0.0.0.0/0" in the allow list disables the built-in protections
 * (loopback/RFC1918/...); enumerate specific ranges instead. */
MQVPN_API int mqvpn_config_set_hybrid_egress_acl(mqvpn_config_t *cfg, const char **allow,
                                                 int n_allow, const char **deny,
                                                 int n_deny);

/* Conn-level receive-rate cap in bytes/sec (0 = library default, no cap).
 * Sizes the aggregate QUIC transport receive window from rate x srtt.
 * The window starts at rate x 60 ms (at least 63000 bytes), follows the
 * largest measured srtt (across paths) upward, is capped at 16 MiB and never shrinks.
 * Each hybrid TCP-lane flow is also limited to about a quarter of this rate, so one
 * stalled flow holds at most a quarter of the window. CLIENT-ONLY: the server
 * connection-settings path ignores it — a server-side cap would throttle every client's
 * uplink.
 *
 * Values above MQVPN_RECV_RATE_LIMIT_MAX are rejected
 * (MQVPN_ERR_INVALID_ARG): the transport computes the window as
 * rate x srtt(us) in uint64, so an unbounded rate overflows the product
 * and pins the window at the MINIMUM — the opposite of the caller's
 * intent. 10^10 B/s (10 GB/s, 80 Gbit/s) keeps that product in range for
 * any srtt below ~1800 s while sitting far above any real link rate;
 * "no cap" is expressed as 0, not a huge value. The srtt precondition is
 * structural, not probabilistic: an RTT sample needs its packet still
 * tracked as unacked at ACK time, and both loss detection (a few srtt)
 * and mqvpn's 120 s idle timeout (mqvpn_conn_settings.c) retire packets
 * or the connection itself orders of magnitude before 1800 s. */
#define MQVPN_RECV_RATE_LIMIT_MAX 10000000000ULL
MQVPN_API int mqvpn_config_set_recv_rate_limit(mqvpn_config_t *cfg,
                                               uint64_t bytes_per_sec);

/* Linux TX UDP GSO / batched send. 1 (default) = engage when the kernel
 * supports it (silent sendmmsg fallback otherwise); 0 = per-packet send
 * path, byte-identical to pre-GSO behavior. Engages on Linux-kernel
 * platforms including Android; no effect on Windows/macOS/iOS. Any nonzero
 * value is stored as 1. */
MQVPN_API int mqvpn_config_set_udp_gso(mqvpn_config_t *cfg, int enabled);

/* Clock injection (Android: CLOCK_BOOTTIME, testing: mock clock). xquic's
 * clock is process-wide: while a client or a server of the process runs,
 * mqvpn_client_new() fails for a client on another clock, and
 * mqvpn_server_new() (always on the library's clock) fails next to a client
 * with an injected one. */
typedef uint64_t (*mqvpn_clock_fn)(void *ctx);
MQVPN_API int mqvpn_config_set_clock(mqvpn_config_t *cfg, mqvpn_clock_fn clock_fn,
                                     void *clock_ctx);

/* Client only. Platform certificate verifier. 0 = trusted, nonzero = reject.
 * certs[0] is the leaf; every entry is DER, in the order the server
 * presented them. hostname is the name the chain must match: the TLS server
 * name, or the server host when none is set; hostname may be an IP literal
 * when the server is configured by address. Called synchronously on every
 * full TLS handshake, on the thread that drives tick(); it must not re-enter
 * libmqvpn. A resumed TLS 1.3 session would reuse the original decision
 * without calling it again (the client does not feed session tickets back
 * today, so every handshake is a full one). When set and no pin is set, the
 * verifier is the sole judge of chain and hostname — the library's root store
 * is not consulted. When unset, the library verifies against its default root
 * paths (by default /etc/ssl/cert.pem and /etc/ssl/certs from the
 * build-time OPENSSLDIR, overridable with SSL_CERT_FILE / SSL_CERT_DIR; on
 * macOS that is the system-provided bundle, not the Keychain). Platforms
 * without an OS bundle at those paths (Windows, Android) must install a
 * verifier or set SSL_CERT_FILE; without one, every CA-signed chain is
 * rejected there. A rejected certificate is reported once, as
 * tunnel_closed(MQVPN_ERR_TLS), whether a verifier or the library (unknown
 * issuer, self-signed, expired, hostname mismatch) rejected it, and the
 * client then goes to CLOSED even with reconnect enabled. insecure=1
 * checks nothing, so it never reports MQVPN_ERR_TLS, and
 * takes precedence over a verifier (a WARN is logged at client creation).
 * Passing fn=NULL restores library-side verification when no pin is set
 * (ctx is ignored). ctx
 * must stay valid until the client is destroyed (the config is copied at
 * client creation). When a server pin is set (mqvpn_config_set_server_pin),
 * the verifier is not called: the pin is the sole judge (hostname, expiry and
 * issuer are not looked at). The pin is checked on every full handshake;
 * whoever adds session resumption must not skip the check on a pinned
 * connection. */
typedef int (*mqvpn_cert_verify_fn)(const uint8_t *const certs[], const size_t cert_len[],
                                    size_t n_certs, const char *hostname, void *ctx);
MQVPN_API int mqvpn_config_set_cert_verifier(mqvpn_config_t *cfg, mqvpn_cert_verify_fn fn,
                                             void *ctx);

/* Client only. Pin the server by its public key: pin is the 43-character
 * base64url SHA-256 of the server leaf certificate's SubjectPublicKeyInfo.
 * NULL or "" clears it. A malformed pin returns MQVPN_ERR_INVALID_ARG and
 * changes nothing: the caller MUST check the result and not create a client,
 * or the connection is unpinned. Precedence: insecure > pin > verifier > root
 * store. See mqvpn_config_set_cert_verifier for what a pin replaces. */
MQVPN_API int mqvpn_config_set_server_pin(mqvpn_config_t *cfg, const char *pin);

/* Server-only config */
MQVPN_API int mqvpn_config_set_listen(mqvpn_config_t *cfg, const char *addr, int port);
MQVPN_API int mqvpn_config_set_subnet(mqvpn_config_t *cfg, const char *cidr);
MQVPN_API int mqvpn_config_set_subnet6(mqvpn_config_t *cfg, const char *cidr6);
MQVPN_API int mqvpn_config_set_tls_cert(mqvpn_config_t *cfg, const char *cert,
                                        const char *key);
/* max is 1..254, the size of the server's address pool; any other value returns
 * MQVPN_ERR_INVALID_ARG and changes nothing. */
MQVPN_API int mqvpn_config_set_max_clients(mqvpn_config_t *cfg, int max);

/* ─── Client API ─── */

MQVPN_API mqvpn_client_t *mqvpn_client_new(const mqvpn_config_t *cfg,
                                           const mqvpn_client_callbacks_t *cbs,
                                           void *user_ctx);

/* Destroy the client. May still fire callbacks (state_changed,
 * tunnel_closed — never reconnect_scheduled) from inside the call: with the
 * batched send path engaged it first flushes datagrams already accepted by
 * mqvpn_client_on_tun_packet, and that engine pass can close the
 * connection. Callback-owned resources — and the transport_ctx of every path
 * not yet released (still attached, or dropped/removed but not yet reported
 * via mqvpn_client_on_platform_path_released()), released via ops.release()
 * as part of this call — must therefore stay valid until this returns, and
 * nothing — including those callbacks — may use the handle afterwards. */
MQVPN_API void mqvpn_client_destroy(mqvpn_client_t *client);

/* Start (or, from RECONNECTING, immediately restart) the connection.
 * Calling from RECONNECTING runs the same pre-start path reset as the
 * internal retry and replaces the pending automatic attempt; on failure the
 * automatic retry is re-armed. RE-ENTRANCY: the call fires callbacks
 * synchronously (path_event during the pre-start reset;
 * reconnect_scheduled on a failed start; state_changed on success).
 * connect()/disconnect() called from a callback while the reset/bootstrap
 * section is still in progress return MQVPN_ERR_INVALID_ARG; callbacks
 * fired after the outcome is committed (reconnect_scheduled,
 * state_changed) may call them normally — e.g. cancelling further retries
 * via disconnect() from reconnect_scheduled is supported. */
MQVPN_API int mqvpn_client_connect(mqvpn_client_t *client);
/* 1 when the client's config enables PMTUD: a platform that opens its own
 * path sockets sets DF on them (mqvpn_bind_posix_opts_t.dont_fragment). */
MQVPN_API int mqvpn_client_pmtud_enabled(const mqvpn_client_t *client);
MQVPN_API int mqvpn_client_disconnect(mqvpn_client_t *client);

/*
 * Register a path whose I/O is provided by `ops` + `transport_ctx`.
 *
 * desc (nullable): read field by field under its own `struct_size`, so a
 *   caller built against an older header is safe. `local_addr_len` must not
 *   exceed `local_addr` or the library's `sockaddr_storage`; an oversized
 *   length is rejected before any slot is touched.
 * ops: copied (min(ops->struct_size, sizeof)); `send` required.
 * transport_ctx: opaque payload handed to every ops call. NULL is legal.
 *   On SUCCESS the library owns finalisation: ops.release(ctx) is called
 *   exactly once, on mqvpn_client_on_platform_path_released() or on
 *   mqvpn_client_destroy(). On FAILURE (-1) ownership stays with the caller
 *   and release is never called.
 * outcome (nullable): written only when a handle was allocated; reports the
 *   synchronous activation attempt (see mqvpn_add_path_outcome_t).
 *
 * Returns the handle (>= 0), or -1 on invalid arguments (client/ops NULL,
 * struct_size not covering `send`, send NULL, oversized desc->local_addr_len)
 * or a full slot table. Only slots whose previous transport has been fully
 * released are reused; a dropped-but-not-yet-released slot is never recycled.
 *
 * RE-ENTRANCY: path_event may fire before this returns (see
 * mqvpn_path_event_fn). Thread safety: tick thread only.
 */
MQVPN_API mqvpn_path_handle_t mqvpn_client_add_path(mqvpn_client_t *client,
                                                    const mqvpn_path_desc_t *desc,
                                                    const mqvpn_path_ops_t *ops,
                                                    void *transport_ctx,
                                                    mqvpn_add_path_outcome_t *outcome);

/*
 * Remove a path at the application's initiative: an orderly removal, e.g.
 * rolling back a failed activation, or losing a network on a platform that
 * re-creates paths under a new identity instead of reactivating them. The
 * slot ends up exactly as after drop_path(), only the recorded reason
 * differs: a non-blocking PATH_ABANDON is emitted if the path has a live
 * xquic path, and the slot moves to CLOSED_DROPPED with its transport
 * detached (no retry, no reactivate_path()). The platform still owns the
 * socket: it must stop its I/O, close the socket and call
 * mqvpn_client_on_platform_path_released() before the slot can reach
 * CLOSED_FREE and be reused by add_path(). Returns MQVPN_OK, or
 * MQVPN_ERR_INVALID_ARG for a bad client or handle.
 */
MQVPN_API int mqvpn_client_remove_path(mqvpn_client_t *client, mqvpn_path_handle_t path);

/*
 * Drop a path slot on platform-detected removal (carrier loss, RTM_DELLINK,
 * address loss). Moves the slot to the CLOSED_DROPPED cleanup state and emits
 * a non-blocking PATH_ABANDON so xquic releases the dead path's CID/path_id
 * slot for reuse (draft-21); this does not stall surviving paths. The
 * transport is assumed already dead. The platform must then stop its
 * I/O (unregister the reactor, close the native socket) and call
 * mqvpn_client_on_platform_path_released() to let the lazy cleanup reach
 * CLOSED_FREE, after which the slot is reusable by add_path().
 */
MQVPN_API int mqvpn_client_drop_path(mqvpn_client_t *client, mqvpn_path_handle_t path);

/*
 * Platform reports that a path is no longer reachable via its current transport
 * (carrier loss, RTM_DELLINK, an adapter going down, etc).
 *
 * Library transitions the slot to PATH_CLOSED_DROPPED (via EVENT_PLATFORM_DROP).
 * The platform must stop its I/O, close the native socket and call
 * mqvpn_client_on_platform_path_released() to drive the lazy
 * CLOSED_DROPPED -> CLOSED_FREE cleanup.
 *
 * info may be NULL - in that case behaves identically to
 * mqvpn_client_drop_path() with no diagnostic context.
 *
 * Returns MQVPN_OK on success, MQVPN_ERR_INVALID_ARG on bad client/handle. */
MQVPN_API int
mqvpn_client_on_platform_path_dropped(mqvpn_client_t *client, mqvpn_path_handle_t handle,
                                      const mqvpn_platform_path_event_info_t *info);

/*
 * Platform has stopped all I/O for the path (reactor unregistered, reader
 * stopped, native socket closed). The library harvests ops.get_stats, calls
 * ops.release(ctx) exactly once and re-evaluates the CLOSED_DROPPED →
 * CLOSED_FREE gate.
 *
 * Accepted only after drop_path()/remove_path() (slot in CLOSED_DROPPED):
 *   unknown or recycled handle           → MQVPN_ERR_INVALID_ARG
 *   CLOSED_DROPPED, not yet released     → OK (finalises the ctx)
 *   already released / CLOSED_FREE       → OK, no-op (late duplicate)
 *   any other lifecycle state            → MQVPN_ERR_INVALID_STATE, ctx untouched
 * Never call this after mqvpn_client_destroy(): destroy finalises every ctx
 * not yet released itself — including one whose path was dropped or removed
 * but not yet reported here — so the platform must not release it again.
 * Thread safety: tick thread only.
 */
MQVPN_API int mqvpn_client_on_platform_path_released(mqvpn_client_t *client,
                                                     mqvpn_path_handle_t path);

/*
 * Re-activate a path using its existing transport.
 * Called by the platform layer when it detects the path is viable again
 * (e.g., netlink link/address events on Linux and a PF_ROUTE socket on
 * macOS, each backed by a 3 s timer; a 3 s poll on Windows, which has no
 * change notification wired).
 *
 * NOT applicable to platforms whose APIs invalidate path identity on loss
 * and deliver a fresh handle on recovery (Android ConnectivityManager Network,
 * iOS NEPacketTunnelProvider where socket-to-interface bindings are invalidated
 * when the underlying interface re-attaches, e.g. cellular handoff). Those
 * platforms should call remove_path() instead, then — once the old socket is
 * closed — mqvpn_client_on_platform_path_released(), then add_path() with a
 * fresh transport.
 *
 * Preconditions: the connection is established with multipath; the path
 * has no live xquic path and its transport is still attached (never after
 * drop_path()/remove_path()); and it is DEGRADED, CLOSED, or PENDING while it
 * waits for a retry (internally CREATE_WAIT).
 * On success: xquic creates a new path (validation is async). The library
 * recovery timer is cancelled. Retry counter resets after 30s stability.
 *
 * Returns MQVPN_OK, MQVPN_ERR_INVALID_ARG, MQVPN_ERR_INVALID_STATE, or
 * MQVPN_ERR_ENGINE. MQVPN_ERR_ENGINE means xquic refused the new path; when
 * it refused only because it has no path ID for it yet, the library creates
 * the path once xquic has one, without a second call.
 * Thread safety: must be called from the tick thread (same as all other APIs).
 */
MQVPN_API int mqvpn_client_reactivate_path(mqvpn_client_t *client,
                                           mqvpn_path_handle_t path);

MQVPN_API int mqvpn_client_set_tun_active(mqvpn_client_t *client, int active, int tun_fd);

/* Feed data from platform into the engine.
 *
 * MQVPN_OK means accepted, not sent: when the batched send path is engaged
 * (Linux, UdpGso enabled — the default), the datagram may sit in the send
 * queue until the caller's next mqvpn_client_tick(), which is what lets a
 * run of packets leave as one sendmmsg/GSO batch. Feed-then-tick promptly;
 * a consumer that ticks on a coarse timer adds up to one tick period of
 * latency to every packet accepted here. (Before the deferred flush every
 * call flushed synchronously, so this obligation is new as of UdpGso
 * batching — same contract as mqvpn_server_on_egress_fd_ready.)
 *
 * MQVPN_ERR_AGAIN is backpressure: the packet is dropped, not queued, and
 * the client keeps refusing packets with MQVPN_ERR_AGAIN until it can send
 * again. Stop reading the TUN until mqvpn_client_get_interest() reports
 * tun_readable; ready_for_tun (when set) is only a hint that it changed. */
MQVPN_API int mqvpn_client_on_tun_packet(mqvpn_client_t *client, const uint8_t *pkt,
                                         size_t len);

MQVPN_API int mqvpn_client_on_socket_recv(mqvpn_client_t *client,
                                          mqvpn_path_handle_t path, const uint8_t *pkt,
                                          size_t len, const struct sockaddr *peer,
                                          socklen_t peer_len);

/* Drive the engine — must be called periodically */
MQVPN_API int mqvpn_client_tick(mqvpn_client_t *client);

/* Query state */
MQVPN_API mqvpn_client_state_t mqvpn_client_get_state(const mqvpn_client_t *client);

MQVPN_API int mqvpn_client_get_stats(const mqvpn_client_t *client, mqvpn_stats_t *out);

/* Lists every path slot the client has used, in slot order, CLOSED ones
 * included, each with the handle of its current incarnation; writes at most
 * max_paths entries and sets *n_paths to the number written. A handle names
 * one incarnation only: add_path() may recycle a fully released slot for a
 * new path under a new handle (see mqvpn_client_add_path), after which the
 * old handle is simply absent from the list. */
MQVPN_API int mqvpn_client_get_paths(const mqvpn_client_t *client, mqvpn_path_info_t *out,
                                     int max_paths, int *n_paths);

typedef struct {
    uint32_t struct_size;
    mqvpn_path_handle_t handle; /* equals the handle mqvpn_client_get_paths() reports */
    /* stats stays the last member (it grows by appending): new per-path fields go
     * into mqvpn_path_stats_t, not here. */
    mqvpn_path_stats_t
        stats; /* all zero (struct_size aside) while xquic has no live path */
} mqvpn_client_path_stats_t;

/* Per-path xquic metrics for the slots mqvpn_client_get_paths() lists, in the
 * same order and count. stride is the caller's element size, normally
 * sizeof(mqvpn_client_path_stats_t): each element gets min(stride, library
 * sizeof) bytes and the next starts stride bytes on. A stride too small to
 * hold the handle is MQVPN_ERR_INVALID_ARG. */
MQVPN_API int mqvpn_client_get_path_stats(const mqvpn_client_t *client,
                                          mqvpn_client_path_stats_t *out, size_t stride,
                                          int max_paths, int *n_paths);

MQVPN_API int mqvpn_client_get_interest(const mqvpn_client_t *client,
                                        mqvpn_interest_t *out);

/* Set resolved server address (must be called before connect). It is also
 * the address the hybrid classifier keeps on the raw lane (TCP to it never
 * enters the TCP lane), and calling this again replaces it for both. An
 * addrlen shorter than a sockaddr_in or longer than a sockaddr_storage
 * returns MQVPN_ERR_INVALID_ARG and changes nothing. */
MQVPN_API int mqvpn_client_set_server_addr(mqvpn_client_t *client,
                                           const struct sockaddr *addr,
                                           socklen_t addrlen);

/* ─── Server API ─── */

MQVPN_API mqvpn_server_t *mqvpn_server_new(const mqvpn_config_t *cfg,
                                           const mqvpn_server_callbacks_t *cbs,
                                           void *user_ctx);

/* Destroy the server. Same callback contract as mqvpn_client_destroy: the
 * deferred-flush pass and engine teardown can still invoke callbacks
 * (tun_output, egress fd unregister, log), so callback-owned resources —
 * the TUN, the installed transport (and the socket it borrows), the
 * egress registry — must stay valid until this returns. */
MQVPN_API void mqvpn_server_destroy(mqvpn_server_t *server);

/*
 * Install the server's shared transport. Accepted exactly once, before
 * mqvpn_server_start(); a second call, or a call while the server is running,
 * returns
 * MQVPN_ERR_INVALID_STATE and leaves both the installed and the offered ctx
 * untouched (the offered ctx stays caller-owned). On MQVPN_OK the library
 * owns finalisation: ops.release(ctx) runs inside mqvpn_server_destroy()
 * after every connection's release_scope. Starting without a transport is
 * legal but irreversible: mqvpn_server_start() also closes the install
 * window, so every send fails with a hard error for the rest of the
 * server's life.
 * Returns MQVPN_ERR_INVALID_ARG (server/ops NULL, struct_size not covering
 * `send`, send NULL, or a non-NULL local_addr whose local_addrlen exceeds
 * the library's sockaddr_storage) without touching the offered ctx. The
 * arguments are checked before the once-only / state check, so a malformed
 * table is MQVPN_ERR_INVALID_ARG even on a second call.
 * local_addr (nullable) is the bound address reported to xquic;
 * local_addrlen is ignored when it is NULL.
 */
MQVPN_API int mqvpn_server_set_transport(mqvpn_server_t *server,
                                         const mqvpn_server_transport_ops_t *ops,
                                         void *transport_ctx,
                                         const struct sockaddr *local_addr,
                                         socklen_t local_addrlen);
MQVPN_API int mqvpn_server_start(mqvpn_server_t *server);
MQVPN_API int mqvpn_server_stop(mqvpn_server_t *server);

MQVPN_API int mqvpn_server_on_socket_recv(mqvpn_server_t *server, const uint8_t *pkt,
                                          size_t len, const struct sockaddr *peer,
                                          socklen_t peer_len);

/* Platform calls this when a previously-registered egress fd (via
 * egress_fd_register) becomes readable and/or writable. fd_ctx is the
 * opaque pointer the core passed to egress_fd_register for that fd.
 *
 * The caller MUST run mqvpn_server_tick() after servicing an event-loop
 * iteration's egress readiness — the same obligation the TUN and UDP receive
 * entry points carry. This call relays bytes into the QUIC connection's send
 * queue; it does not by itself put them on the wire. (Before UDP send
 * batching was wired up it happened to transmit synchronously, so a caller
 * that ticked only occasionally still made progress by accident; that is no
 * longer true.) A caller that ticks on a coarse timer instead will relay one
 * chunk per tick period, and a half-close whose FIN was queued here will not
 * reach the peer until that tick. */
MQVPN_API void mqvpn_server_on_egress_fd_ready(mqvpn_server_t *server, int fd,
                                               void *fd_ctx, int readable, int writable);

/* Upper bound on concurrent egress TCP fds the server will ever open
 * (min(rlimit_nofile - reserve, configured cap)). Computed once at
 * mqvpn_server_new and frozen for the server's lifetime: platforms size
 * their fd->event registries from this, and the server's own admission cap
 * uses the same snapshot, so the two bounds cannot drift (a runtime
 * setrlimit changes neither). Returns 0 on NULL server; a value <= 0 means
 * "treat tcp_egress as disabled — do not allocate a registry". */
MQVPN_API int mqvpn_server_egress_fd_budget(mqvpn_server_t *server);

/* Feed data from platform into the engine. Same accepted-not-sent contract
 * as mqvpn_client_on_tun_packet: with the batched send path engaged the
 * datagram may wait for the caller's next mqvpn_server_tick() — feed, then
 * tick promptly. Unlike the client, it never returns MQVPN_ERR_AGAIN for
 * backpressure: the TUN is shared by every client, so a packet xquic cannot
 * take for its client right now is dropped and the TUN keeps being read. */
MQVPN_API int mqvpn_server_on_tun_packet(mqvpn_server_t *server, const uint8_t *pkt,
                                         size_t len);

MQVPN_API int mqvpn_server_tick(mqvpn_server_t *server);

MQVPN_API int mqvpn_server_get_stats(const mqvpn_server_t *server, mqvpn_stats_t *out);

MQVPN_API int mqvpn_server_get_interest(const mqvpn_server_t *server,
                                        mqvpn_interest_t *out);

MQVPN_API int mqvpn_server_get_n_clients(const mqvpn_server_t *server);

MQVPN_API int mqvpn_server_add_user(mqvpn_server_t *server, const char *username,
                                    const char *key);

/* Like mqvpn_server_add_user, with an optional fixed tunnel IPv4 for the user; ip as in
 * mqvpn_config_add_user_ip, and it must also be a client address of the server's pool
 * (else MQVPN_ERR_INVALID_ARG, nothing changed). ip == NULL on an existing user changes
 * only the key. When the user's address changes, its live sessions are closed so they
 * reconnect, and a session of another user holding the new address is closed too. */
MQVPN_API int mqvpn_server_add_user_ip(mqvpn_server_t *server, const char *username,
                                       const char *key, const char *ip);

/* Remove a user and close its sessions. A server that has held a credential
 * (a global key or a user) keeps requiring one: after the last user of a
 * server without a global key is removed, every client is refused until a
 * user is added again. */
MQVPN_API int mqvpn_server_remove_user(mqvpn_server_t *server, const char *username);

/* Fill names[0..max-1] with current user names. Returns the count. */
MQVPN_API int mqvpn_server_list_users(const mqvpn_server_t *server, char names[][64],
                                      int max);

/* Fill out[0..max-1] with per-client info including per-path stats. */
MQVPN_API int mqvpn_server_get_client_info(const mqvpn_server_t *server,
                                           mqvpn_client_info_t *out, int max_clients,
                                           int *n_clients);

/* ─── Utility API ─── */

MQVPN_API int mqvpn_generate_key(char *out, size_t out_len);
MQVPN_API const char *mqvpn_error_string(mqvpn_error_t err);
MQVPN_API const char *mqvpn_version_string(void);

#ifdef __cplusplus
}
#endif

#endif /* LIBMQVPN_H */
