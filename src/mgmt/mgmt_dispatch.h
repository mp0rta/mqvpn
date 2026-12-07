// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MGMT_DISPATCH_H
#define MGMT_DISPATCH_H

#include "mgmt_provider.h"
#include "mgmt_rpc.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum { MGMT_ROLE_USER = 0, MGMT_ROLE_ADMIN = 1 } mgmt_role_t;
const char *mgmt_role_name(mgmt_role_t r); /* "user" / "admin" */

typedef struct mgmt_method mgmt_method_t;

/* Shared by every connection of one endpoint; must outlive the endpoint. */
typedef struct mgmt_core {
    const char *endpoint_version;
    const struct mgmt_provider *provider; /* NULL = system.* only */
    struct mgmt_events *events;           /* NULL = events.list UNAVAILABLE */
    const struct mgmt_control *control;   /* NULL = no session methods */
    const mgmt_method_t *methods;
    size_t n_methods;     /* methods NULL = the built-in table */
    char instance_id[33]; /* 32 hex digits, "" = not set: the member is omitted */
} mgmt_core_t;

typedef struct mgmt_stream mgmt_stream_t;

typedef struct {
    mgmt_role_t role;      /* stamped by the listener */
    int handshake_done;    /* 1 after a successful system.hello */
    mgmt_stream_t *stream; /* owned by the core's event log; NULL = none */
    /* set by the connection layer; may be NULL. Runs inside mgmt_events_emit: it may
     * only arm a write on its own connection, never close or destroy any. */
    void (*wake)(void *arg);
    void *wake_arg;
} mgmt_conn_state_t;

typedef struct {
    mgmt_core_t *core;
    mgmt_conn_state_t *conn;
    yyjson_val *params;  /* object, or NULL when absent (yyjson getters accept NULL) */
    yyjson_mut_doc *doc; /* build result / err_data here */
    const char *err_msg; /* NULL = default message; may point at errbuf */
    yyjson_mut_val *err_data; /* NULL ok; merged into error.data */
    char errbuf[128];
} mgmt_call_t;

/* 0 = ok (*result set); non-zero = error code (err_msg / err_data optional). */
typedef int (*mgmt_handler_fn)(mgmt_call_t *c, yyjson_mut_val **result);

struct mgmt_method {
    const char *name;
    const char *capability; /* NULL = contributes no capability (system.*) */
    int requires_handshake;
    mgmt_role_t min_role;
    mgmt_handler_fn fn;
    int needs_control; /* offered only when core->control is set */
    int mutating;      /* changes the client's state */
};

/* The one check of whether this endpoint offers m. 0 = not offered by this endpoint. */
int mgmt_method_usable(const mgmt_core_t *core, const mgmt_method_t *m);

/* Union of the capabilities of the table's usable rows (no duplicates, table order) as
 * an array in doc. NULL = failure. */
yyjson_mut_val *mgmt_capabilities(yyjson_mut_doc *doc, const mgmt_core_t *core,
                                  const mgmt_method_t *t, size_t n);

/* Read params[key] as an integer. 0 = ok (*out set; untouched when absent and
 * required == 0). Non-zero = CMP_E_INVALID_PARAMS with c->err_data set to
 * {"details":{"param":key}}. */
int mgmt_param_i64(mgmt_call_t *c, const char *key, int required, int64_t *out);

/* Same for an unsigned integer (a negative number or a string is invalid). */
int mgmt_param_u64(mgmt_call_t *c, const char *key, int required, uint64_t *out);
/* Set c->err_data to {"details":{"param":key}}; returns CMP_E_INVALID_PARAMS. */
int mgmt_param_invalid(mgmt_call_t *c, const char *key);

/* system.* handlers (referenced by the method table in mgmt_methods.c) */
int mgmt_sys_hello(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_sys_version(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_sys_capabilities(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_sys_ping(mgmt_call_t *c, yyjson_mut_val **result);

/* session.* handlers: forward to core->control */
int mgmt_session_connect(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_session_disconnect(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_session_reconnect(mgmt_call_t *c, yyjson_mut_val **result);

/* domain handlers and the helpers they share */
int mgmt_status_get(mgmt_call_t *c, yyjson_mut_val **result);
/* Provider and libmqvpn strings go into JSON only through these: yyjson refuses to write
 * invalid UTF-8, which would fail the whole reply. */
bool mgmt_utf8_valid(const char *s);
/* Invalid UTF-8 is added as "". */
bool mgmt_add_str(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key, const char *s);
/* "" or invalid UTF-8 is added as null. */
bool mgmt_add_str_or_null(yyjson_mut_doc *d, yyjson_mut_val *o, const char *key,
                          const char *s);
/* Add the six traffic counters to object o. false = out of memory. */
bool mgmt_add_traffic(yyjson_mut_doc *d, yyjson_mut_val *o, const mqvpn_stats_t *st);

typedef struct {
    int configured, active, standby;
} mgmt_path_counts_t;
/* The paths, path_stats and snapshot.paths ops joined by handle into a JSON array.
 * 0 = ok, else CMP_E_* (CMP_E_UNAVAILABLE when the paths op is not OK). The _counted
 * form also returns the per-state counts from the same read; counts may be NULL. */
int mgmt_paths_build(mgmt_call_t *c, const mgmt_snapshot_t *snap, yyjson_mut_val **arr);
int mgmt_paths_build_counted(mgmt_call_t *c, const mgmt_snapshot_t *snap,
                             yyjson_mut_val **arr, mgmt_path_counts_t *counts);
int mgmt_path_list(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_path_get(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_stats_get(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_stats_hybrid(mgmt_call_t *c, yyjson_mut_val **result);
int mgmt_stats_reorder(mgmt_call_t *c, yyjson_mut_val **result);
/* Schema names of a session state (NULL = out of range) and a path state. */
const char *mgmt_session_state_name(mqvpn_client_state_t s);
const char *mgmt_path_state_name(mqvpn_path_status_t s);
/* ms since the epoch -> "2026-10-23T13:14:18.421Z"; len >= 32. */
void mgmt_fmt_utc_ms(uint64_t ms, char *buf, size_t len);

/* Handle one request line (no LF). 0 = *out holds one reply line (malloc'd,
 * LF-terminated); 1 = notification, no reply (*out untouched); -1 = even the
 * INTERNAL_ERROR line could not be allocated. *err_code = the reply's error code (0 for a
 * result). Never crashes. Runs core->control's flush first, whatever the line holds, so
 * a reply is queued on the caller's connection before the work its request scheduled
 * runs: on one connection it precedes every event the request causes, but it is not
 * guaranteed to arrive before the start. The _ex table, when not NULL, is used instead of
 * the core's. */
int mgmt_dispatch_line(mgmt_core_t *core, mgmt_conn_state_t *conn, const char *line,
                       size_t len, mgmt_line_t *out, int *err_code);
int mgmt_dispatch_line_ex(const mgmt_method_t *table, size_t n_methods, mgmt_core_t *core,
                          mgmt_conn_state_t *conn, const char *line, size_t len,
                          mgmt_line_t *out, int *err_code);
const mgmt_method_t *mgmt_method_table(size_t *n); /* built-in table (mgmt_methods.c) */
/* The core's table, or the built-in one when core->methods is NULL. */
const mgmt_method_t *mgmt_core_methods(const mgmt_core_t *core, size_t *n);

#endif /* MGMT_DISPATCH_H */
