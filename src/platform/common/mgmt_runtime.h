// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_runtime.h — start/stop glue for the client management endpoint,
 * shared by the desktop platforms.
 */
#ifndef MQVPN_MGMT_RUNTIME_H
#define MQVPN_MGMT_RUNTIME_H

#include "cmp_endpoint.h"
#include "mgmt_conn.h"
#include "mgmt_dispatch.h"
#include "mgmt_listen.h"

struct event_base;
struct mqvpn_client_cfg_s;

typedef struct {
    mgmt_listen_t *listener;
    mgmt_endpoint_t *endpoint;
    mgmt_core_t core; /* the endpoint keeps a pointer to it */
    char path[CMP_ENDPOINT_MAX];
} mgmt_runtime_t;

/*
 * cfg->client_mgmt_enabled == 0: does nothing and returns 1. Otherwise
 * resolves the path, parses the mode, opens the listener and the endpoint.
 * A failure logs "mgmt ipc disabled: <reason>" once, undoes what was created
 * and returns -1; the caller carries on without the endpoint. 0 = listening.
 * Only the client_mgmt_* fields of cfg are read, during the call. provider
 * and events may be NULL; both are kept by pointer and must outlive
 * mgmt_runtime_stop() (free the event log after it).
 * Zero-initialise rt first.
 */
int mgmt_runtime_start(mgmt_runtime_t *rt, struct event_base *eb,
                       const struct mqvpn_client_cfg_s *cfg,
                       const mgmt_provider_t *provider, struct mgmt_events *events);

/* Endpoint first (connections), then the listener (fd, unlink, lock). No-op
 * when not started. */
void mgmt_runtime_stop(mgmt_runtime_t *rt);

#endif /* MQVPN_MGMT_RUNTIME_H */
