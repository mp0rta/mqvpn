// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "mgmt_events.h"

#include <string.h>

/* The one method table. A capability is advertised iff some row names it. */
static const mgmt_method_t k_table[] = {
    {.name = "system.hello",
     .capability = NULL,
     .requires_handshake = 0,
     .min_role = MGMT_ROLE_USER,
     .fn = mgmt_sys_hello},
    {.name = "system.version",
     .capability = NULL,
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_sys_version},
    {.name = "system.capabilities",
     .capability = NULL,
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_sys_capabilities},
    {.name = "system.ping",
     .capability = NULL,
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_sys_ping},
    {.name = "status.get",
     .capability = "status",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_status_get},
    {.name = "path.list",
     .capability = "paths",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_path_list},
    {.name = "path.get",
     .capability = "paths",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_path_get},
    {.name = "stats.get",
     .capability = "stats",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_stats_get},
    {.name = "stats.hybrid",
     .capability = "stats",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_stats_hybrid},
    {.name = "stats.reorder",
     .capability = "stats",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_stats_reorder},
    {.name = "events.list",
     .capability = "events",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_events_list},
    {.name = "events.subscribe",
     .capability = "events",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_events_subscribe},
    {.name = "stream.cancel",
     .capability = "events",
     .requires_handshake = 1,
     .min_role = MGMT_ROLE_ADMIN,
     .fn = mgmt_stream_cancel},
};

const mgmt_method_t *
mgmt_method_table(size_t *n)
{
    *n = sizeof(k_table) / sizeof(k_table[0]);
    return k_table;
}

yyjson_mut_val *
mgmt_capabilities(yyjson_mut_doc *doc, const mgmt_method_t *t, size_t n)
{
    yyjson_mut_val *a = yyjson_mut_arr(doc);
    if (!a) return NULL;
    for (size_t i = 0; i < n; i++) {
        int seen = 0;
        if (!t[i].capability) continue;
        for (size_t j = 0; j < i && !seen; j++)
            seen = t[j].capability && strcmp(t[j].capability, t[i].capability) == 0;
        if (!seen && !yyjson_mut_arr_add_strcpy(doc, a, t[i].capability)) return NULL;
    }
    return a;
}
