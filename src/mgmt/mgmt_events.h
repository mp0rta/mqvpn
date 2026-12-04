// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MGMT_EVENTS_H
#define MGMT_EVENTS_H

#include "mgmt_dispatch.h"

/* No clocks, no I/O: the caller passes the wall time. */
#define MGMT_EVENTS_RING    1024
#define MGMT_EVENT_TYPE_MAX 48
#define MGMT_EVENT_MSG_MAX  96

typedef enum { MGMT_SEV_INFO = 0, MGMT_SEV_WARNING, MGMT_SEV_ERROR } mgmt_severity_t;
typedef struct mgmt_events mgmt_events_t;

mgmt_events_t *mgmt_events_new(void); /* NULL = out of memory */
void mgmt_events_free(mgmt_events_t *ev);

/* Append one record. data: an object in data_doc, or NULL for {}. ev == NULL does
 * nothing. Returns the sequence (from 1), or 0 when the record could not be built
 * (invalid UTF-8 or over-long type/message, out of memory): nothing is stored. */
uint64_t mgmt_events_emit(mgmt_events_t *ev, uint64_t wall_ms, mgmt_severity_t sev,
                          const char *type, const char *message, yyjson_mut_doc *data_doc,
                          yyjson_mut_val *data);

/* 1 = type matches pattern: equal, or pattern is "*", or pattern ends in ".*" and
 * type starts with the part before the "*". */
int mgmt_event_type_matches(const char *pattern, const char *type);

int mgmt_events_list(mgmt_call_t *c, yyjson_mut_val **result); /* events.list */

#endif /* MGMT_EVENTS_H */
