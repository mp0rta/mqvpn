// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_runtime.h"
#include "mgmt_events.h"
#include "log.h"
#include "vpn_client.h"

#include <event2/util.h>
#include <stdio.h>
#include <string.h>

struct mgmt_events *
mgmt_runtime_init(mgmt_runtime_t *rt, const mqvpn_client_cfg_t *cfg, uint64_t wall_ms)
{
    if (!cfg->client_mgmt_enabled) return NULL;
    rt->events = mgmt_events_new(); /* NULL: events.* answer UNAVAILABLE */
    mgmt_events_emit(rt->events, wall_ms, MGMT_SEV_INFO, "client.started",
                     "Client started", NULL, NULL);
    return rt->events;
}

int
mgmt_runtime_start(mgmt_runtime_t *rt, struct event_base *eb,
                   const mgmt_runtime_opts_t *opts)
{
    const mqvpn_client_cfg_t *cfg = opts->cfg;
    char err[256] = {0};
    mgmt_conn_limits_t limits;
    mgmt_listen_opts_t lo;

    if (!cfg->client_mgmt_enabled) return 1;

    if (evutil_secure_rng_init() != 0) {
        LOG_ERR("mgmt ipc disabled: no secure random source for the instance id");
        return -1;
    }
    unsigned char id[16];
    evutil_secure_rng_get_bytes(id, sizeof(id));
    for (size_t i = 0; i < sizeof(id); i++)
        snprintf(rt->core.instance_id + 2 * i, 3, "%02x", id[i]);

    if (cmp_endpoint_resolve(cfg->client_mgmt_endpoint, rt->path, sizeof(rt->path)) !=
        0) {
        LOG_ERR("mgmt ipc disabled: endpoint path is invalid or too long");
        return -1;
    }

    lo.path = rt->path;
    lo.mode = cfg->client_mgmt_socket_mode;
    lo.group = cfg->client_mgmt_socket_group;
    rt->listener = mgmt_listen_open(&lo, err, sizeof(err));
    if (!rt->listener) {
        LOG_ERR("mgmt ipc disabled: %s", err);
        return -1;
    }

    rt->core.endpoint_version = mqvpn_version_string();
    rt->core.provider = opts->provider;
    rt->core.control = opts->control;
    rt->core.events = rt->events;
    mgmt_conn_limits_default(&limits);
    rt->endpoint = mgmt_endpoint_new(eb, &rt->core, &limits);
    if (!rt->endpoint ||
        !mgmt_endpoint_add_listener(rt->endpoint, mgmt_listen_fd(rt->listener),
                                    MGMT_ROLE_USER, rt->path)) {
        LOG_ERR("mgmt ipc disabled: out of memory");
        mgmt_endpoint_free(rt->endpoint);
        rt->endpoint = NULL;
        mgmt_listen_close(rt->listener);
        rt->listener = NULL;
        return -1;
    }

    LOG_INF("mgmt ipc listening on %s (role %s)", rt->path,
            mgmt_role_name(MGMT_ROLE_USER));
    return 0;
}

void
mgmt_runtime_stop(mgmt_runtime_t *rt)
{
    if (rt->listener) {
        mgmt_endpoint_free(rt->endpoint);
        rt->endpoint = NULL;
        mgmt_listen_close(rt->listener);
        rt->listener = NULL;
        LOG_INF("mgmt ipc stopped");
    }
    mgmt_events_free(rt->events); /* after the endpoint: its connections hold streams */
    rt->events = NULL;
}
