// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MGMT_EVENTS_H
#define MGMT_EVENTS_H

#include "cmp_proto.h"
#include "mgmt_dispatch.h"

/* No clocks, no I/O: the caller passes the wall time. */
#define MGMT_EVENTS_RING    1024
#define MGMT_EVENT_TYPE_MAX 48
#define MGMT_EVENT_MSG_MAX  96

typedef enum { MGMT_SEV_INFO = 0, MGMT_SEV_WARNING, MGMT_SEV_ERROR } mgmt_severity_t;
typedef struct mgmt_events mgmt_events_t;

#define MGMT_STREAM_MAX_EVENTS 256
#define MGMT_STREAM_MAX_BYTES  CMP_MAX_RESPONSE_LINE

mgmt_events_t *mgmt_events_new(void); /* NULL = out of memory */
/* Frees the remaining streams but cannot clear conn->stream: free the endpoint first. */
void mgmt_events_free(mgmt_events_t *ev);
/* The session generation every later record carries (a new log starts at 0). ev == NULL
 * does nothing. */
void mgmt_events_set_generation(mgmt_events_t *ev, uint64_t g);

/* Append one record. data: an object in data_doc, or NULL for {}. ev == NULL does
 * nothing. Returns the sequence (from 1), or 0 when the record could not be built
 * (invalid UTF-8 or over-long type/message, out of memory): nothing is stored. */
uint64_t mgmt_events_emit(mgmt_events_t *ev, uint64_t wall_ms, mgmt_severity_t sev,
                          const char *type, const char *message, yyjson_mut_doc *data_doc,
                          yyjson_mut_val *data);

/* 1 = type matches pattern: equal, or pattern is "*", or pattern ends in ".*" and
 * type starts with the part before the "*". */
int mgmt_event_type_matches(const char *pattern, const char *type);

int mgmt_events_list(mgmt_call_t *c, yyjson_mut_val **result);      /* events.list */
int mgmt_events_subscribe(mgmt_call_t *c, yyjson_mut_val **result); /* events.subscribe */
int mgmt_stream_cancel(mgmt_call_t *c, yyjson_mut_val **result);    /* stream.cancel */

/* Next line for this connection (malloc'd, LF-terminated; the caller frees it), or 0
 * when nothing is queued. A pending stream.overflow comes first. */
int mgmt_stream_pop(mgmt_conn_state_t *conn, mgmt_line_t *out);
/* The connection is going away: drops its stream. Safe with no stream. */
void mgmt_conn_closed(mgmt_core_t *core, mgmt_conn_state_t *conn);

#endif /* MGMT_EVENTS_H */
