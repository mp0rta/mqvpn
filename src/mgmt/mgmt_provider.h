// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MGMT_PROVIDER_H
#define MGMT_PROVIDER_H

/* What the management protocol core reads from the client. The platform layer
 * implements the ops; src/mgmt/ never calls a libmqvpn function. libmqvpn.h is
 * included for types only. Ops run on the event loop thread and must not block. */

#include "libmqvpn.h"
#include "reorder.h"

#include <stddef.h>
#include <stdint.h>

#define MGMT_PROV_OK 0
#define MGMT_PROV_UNAVAILABLE \
    1 /* exists but cannot be read now (no client yet, stopped) */
#define MGMT_PROV_UNSUPPORTED 2 /* not on this platform / build */

typedef enum {
    MGMT_FIELD_UNSUPPORTED = 0,
    MGMT_FIELD_UNAVAILABLE,
    MGMT_FIELD_SET
} mgmt_field_state_t;
typedef struct {
    mgmt_field_state_t state;
    int value;
} mgmt_bool_field_t;

typedef struct mgmt_path_error {
    int code; /* CMP error code, 0 = none */
    char message[96];
} mgmt_path_error_t;

#define MGMT_IFACE_UTF8_MAX 1024
typedef struct {
    mqvpn_path_handle_t handle;
    /* Valid UTF-8, "" = unknown; the JSON key is "interface". The member is not
     * named interface: windows.h defines that as a macro for struct. */
    char iface[MGMT_IFACE_UTF8_MAX];
    char local_address[64]; /* "a.b.c.d:port" or "[v6addr]:port", "" = unknown */
    mgmt_path_error_t last_error;
} mgmt_path_snapshot_t;

typedef struct {
    int64_t pid;
    /* now_ms is the wall clock (UTC epoch ms) and labels the snapshot. The
     * uptimes are durations on a monotonic clock, so a wall-clock change never
     * moves them. The two instants are wall-clock times that the provider
     * keeps unchanged from read to read for one session / one retry wait, and
     * follows a real change of the wall clock; 0 = unset / not connected. */
    uint64_t now_ms;
    uint64_t process_uptime_ms, session_uptime_ms;
    uint64_t connected_at_ms;
    uint32_t reconnect_count;
    uint64_t session_generation;
    int32_t last_error_code;   /* CMP error code, 0 = none */
    char last_error[128];      /* display message, "" = none */
    uint64_t next_retry_at_ms; /* 0 = none scheduled */
    char scheduler_requested[24];
    char scheduler_applied[24]; /* "" = server did not say */
    char congestion_control[16];
    char server_host[256];
    int server_port;
    char server_resolved[64];           /* "" = not resolved */
    char tun_name[MGMT_IFACE_UTF8_MAX]; /* UTF-8, "" = unknown */
    int tun_up;
    int tun_mtu;
    char tun_ipv4[64]; /* "" = none */
    char tun_ipv6[64]; /* "" = none */
    mgmt_bool_field_t routes_managed, routes_applied;
    mgmt_bool_field_t dns_managed, dns_applied;
    mgmt_bool_field_t killswitch_enabled, killswitch_active;
    mgmt_bool_field_t redundant_paused; /* UNAVAILABLE (null) outside redundant mode */
    /* "on" / "refused" / "off"; "" = unknown (tunnel not ready, no client) -> null */
    char negotiated_reorder[8];
    char negotiated_hybrid[8];
    mgmt_path_snapshot_t paths[MQVPN_MAX_PATHS];
    int n_paths;
} mgmt_snapshot_t; /* in-tree only: no struct_size */

typedef struct { /* integers, two percentiles, then the bucket counts */
    uint64_t delivered, too_late_drop, duplicate_drop, per_flow_limit_drop, pool_drop,
        reset_discard, gap, gap_filled, gap_timeout, gap_overflow, gap_demote, gap_reset,
        ack_demote, window_slide, residence_max_us;
    double buffered_p50_ms, buffered_p99_ms; /* 0 when nothing was buffered */
    uint64_t residence_bucket[MQVPN_REORDER_LAT_BUCKETS];
} mgmt_reorder_stats_t;

/* Every op returns MGMT_PROV_*. The caller zero-fills *out before each op, so a
 * field the provider leaves alone reads as ""/0/MGMT_FIELD_UNSUPPORTED; every
 * string the provider does write must be NUL-terminated. */
typedef struct mgmt_provider {
    void *ctx;
    int (*snapshot)(void *ctx, mgmt_snapshot_t *out); /* must always succeed */
    int (*client_state)(void *ctx, mqvpn_client_state_t *out);
    int (*stats)(void *ctx, mqvpn_stats_t *out);
    int (*paths)(void *ctx, mqvpn_path_info_t *out, int max, int *n);
    int (*path_stats)(void *ctx, mqvpn_client_path_stats_t *out, size_t stride, int max,
                      int *n);
    int (*reorder_stats)(void *ctx, mgmt_reorder_stats_t *out);
} mgmt_provider_t;

/* Session control. Every op runs on the event loop thread and returns at
 * once: it validates and schedules. Nothing observable happens (no state
 * change, no event) before flush() runs. connect and reconnect return the
 * number of the start they scheduled in *generation, written only when the op
 * returns 0. All five ops are required (non-NULL). */
typedef struct mgmt_control {
    void *ctx;
    /* cfg_json: a JSON object as NUL-terminated text, or NULL = the startup
     * config. 0 = accepted, else a CMP_E_* code with err filled (may be ""). */
    int (*connect)(void *ctx, const char *cfg_json, uint64_t *generation, char *err,
                   size_t errlen);
    int (*disconnect)(void *ctx); /* 0 always: no session is not an error */
    int (*reconnect)(void *ctx, uint64_t *generation); /* 0, or CMP_E_NOT_CONNECTED */
    /* Runs the scheduled work now; a no-op when none is scheduled. */
    void (*flush)(void *ctx);
    int (*pending)(void *ctx); /* 1 while scheduled work waits for flush(), else 0 */
} mgmt_control_t;

#endif /* MGMT_PROVIDER_H */
