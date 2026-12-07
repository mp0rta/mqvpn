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

#include <stdint.h>

struct event_base;
struct mgmt_events;
struct mqvpn_client_cfg_s;

typedef struct {
    mgmt_listen_t *listener;
    mgmt_endpoint_t *endpoint;
    mgmt_core_t core;           /* the endpoint keeps a pointer to it */
    struct mgmt_events *events; /* owned; NULL = events are not recorded */
    char path[CMP_ENDPOINT_MAX];
} mgmt_runtime_t;

typedef struct {
    const struct mqvpn_client_cfg_s *cfg; /* client_mgmt_* are read during start */
    const mgmt_provider_t *provider;
    const mgmt_control_t *control; /* NULL = no session methods; kept like provider */
} mgmt_runtime_opts_t; /* new inputs are added as fields here, not as parameters */

/* Process start: creates the event log when the endpoint is enabled and
 * records client.started. Returns the log (NULL = events are not recorded).
 * Zero-initialise rt first. */
struct mgmt_events *mgmt_runtime_init(mgmt_runtime_t *rt,
                                      const struct mqvpn_client_cfg_s *cfg,
                                      uint64_t wall_ms);

/*
 * opts->cfg->client_mgmt_enabled == 0: does nothing and returns 1. Otherwise
 * chooses the process's random instance_id, resolves the path, parses the
 * mode, opens the listener and the endpoint.
 * A failure logs "mgmt ipc disabled: <reason>" once, undoes what was created
 * and returns -1; the caller carries on without the endpoint. 0 = listening.
 * Only the client_mgmt_* fields of cfg are read, during the call. The
 * provider may be NULL; it is kept by pointer and must outlive
 * mgmt_runtime_stop(). Call mgmt_runtime_init() first.
 */
int mgmt_runtime_start(mgmt_runtime_t *rt, struct event_base *eb,
                       const mgmt_runtime_opts_t *opts);

/* Endpoint, then listener, then the event log: the order the connections need.
 * Safe when not started. */
void mgmt_runtime_stop(mgmt_runtime_t *rt);

#endif /* MQVPN_MGMT_RUNTIME_H */
