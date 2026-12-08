// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"

#include <stdio.h>
#include <string.h>

/* One consistent read of the paths and path_stats ops. */
typedef struct {
    mqvpn_path_info_t pi[MQVPN_MAX_PATHS];
    mqvpn_client_path_stats_t ps[MQVPN_MAX_PATHS];
    int n_pi, n_ps;
} path_read_t;

static int
path_read(const mgmt_provider_t *p, path_read_t *r)
{
    memset(r, 0, sizeof(*r));
    if (!p || !p->paths) return CMP_E_UNAVAILABLE;
    for (int i = 0; i < MQVPN_MAX_PATHS; i++) {
        r->pi[i].struct_size = sizeof(r->pi[i]);
        r->ps[i].struct_size = sizeof(r->ps[i]);
    }
    if (p->paths(p->ctx, r->pi, MQVPN_MAX_PATHS, &r->n_pi) != MGMT_PROV_OK ||
        r->n_pi < 0 || r->n_pi > MQVPN_MAX_PATHS) {
        r->n_pi = 0;
        return CMP_E_UNAVAILABLE;
    }
    /* stats are optional: a path without a row reads as zeros */
    if (p->path_stats &&
        p->path_stats(p->ctx, r->ps, sizeof(r->ps[0]), MQVPN_MAX_PATHS, &r->n_ps) ==
            MGMT_PROV_OK &&
        r->n_ps >= 0 && r->n_ps <= MQVPN_MAX_PATHS)
        return 0;
    r->n_ps = 0;
    return 0;
}

const char *
mgmt_path_state_name(mqvpn_path_status_t s)
{
    switch (s) {
    case MQVPN_PATH_PENDING: return "adding";
    case MQVPN_PATH_ACTIVE: return "active";
    case MQVPN_PATH_DEGRADED: return "degraded";
    case MQVPN_PATH_STANDBY: return "standby";
    case MQVPN_PATH_CLOSED: return "closed";
    default: return "unknown";
    }
}

static const mqvpn_client_path_stats_t *
find_stats(const path_read_t *r, mqvpn_path_handle_t h)
{
    for (int i = 0; i < r->n_ps; i++)
        if (r->ps[i].handle == h) return &r->ps[i];
    return NULL;
}

static const mgmt_path_snapshot_t *
find_snap(const mgmt_snapshot_t *sn, mqvpn_path_handle_t h)
{
    for (int i = 0; i < sn->n_paths && i < MQVPN_MAX_PATHS; i++)
        if (sn->paths[i].handle == h) return &sn->paths[i];
    return NULL;
}

#define OK_OR_NULL(x)          \
    do {                       \
        if (!(x)) return NULL; \
    } while (0)

static yyjson_mut_val *
path_object(yyjson_mut_doc *d, const mqvpn_path_info_t *pi,
            const mqvpn_client_path_stats_t *ps, const mgmt_snapshot_t *sn)
{
    static const mqvpn_client_path_stats_t zero;
    const mqvpn_path_stats_t *st = &(ps ? ps : &zero)->stats;
    const mgmt_path_snapshot_t *sp = find_snap(sn, pi->handle);
    yyjson_mut_val *o = yyjson_mut_obj(d);
    OK_OR_NULL(o);
    OK_OR_NULL(yyjson_mut_obj_add_sint(d, o, "handle", pi->handle) &&
               yyjson_mut_obj_add_uint(d, o, "path_id", st->path_id));
    /* pi->name is a fixed char[16]: bound the read in case it is not terminated */
    char name[sizeof(pi->name) + 1];
    memcpy(name, pi->name, sizeof(pi->name));
    name[sizeof(pi->name)] = '\0';
    OK_OR_NULL(
        mgmt_add_str(d, o, "interface",
                     sp && *sp->iface && mgmt_utf8_valid(sp->iface) ? sp->iface : name));
    OK_OR_NULL(yyjson_mut_obj_add_str(d, o, "state", mgmt_path_state_name(pi->status)));
    OK_OR_NULL(mgmt_add_str_or_null(d, o, "local_address", sp ? sp->local_address : ""));
    if (*sn->server_resolved && mgmt_utf8_valid(sn->server_resolved)) {
        char ra[96];
        snprintf(ra, sizeof(ra), strchr(sn->server_resolved, ':') ? "[%s]:%d" : "%s:%d",
                 sn->server_resolved, sn->server_port);
        OK_OR_NULL(yyjson_mut_obj_add_strcpy(d, o, "remote_address", ra));
    } else {
        OK_OR_NULL(yyjson_mut_obj_add_null(d, o, "remote_address"));
    }
    OK_OR_NULL(
        yyjson_mut_obj_add_real(d, o, "srtt_ms", (double)st->srtt_us / 1000.0) &&
        yyjson_mut_obj_add_real(d, o, "min_rtt_ms", (double)st->min_rtt_us / 1000.0) &&
        yyjson_mut_obj_add_uint(d, o, "cwnd_bytes", st->cwnd) &&
        yyjson_mut_obj_add_uint(d, o, "bytes_in_flight", st->bytes_in_flight) &&
        yyjson_mut_obj_add_uint(d, o, "rx_bytes", st->bytes_rx) &&
        yyjson_mut_obj_add_uint(d, o, "tx_bytes", st->bytes_tx) &&
        yyjson_mut_obj_add_uint(d, o, "pkt_sent", st->pkt_sent) &&
        yyjson_mut_obj_add_uint(d, o, "pkt_recv", st->pkt_recv) &&
        yyjson_mut_obj_add_uint(d, o, "pkt_lost", st->pkt_lost));
    if (!sp || !sp->last_error.code) {
        OK_OR_NULL(yyjson_mut_obj_add_null(d, o, "last_error"));
    } else {
        yyjson_mut_val *le = yyjson_mut_obj_add_obj(d, o, "last_error");
        OK_OR_NULL(le && yyjson_mut_obj_add_sint(d, le, "code", sp->last_error.code) &&
                   mgmt_add_str(d, le, "message", sp->last_error.message));
    }
    return o;
}

int
mgmt_paths_build_counted(mgmt_call_t *c, const mgmt_snapshot_t *snap,
                         yyjson_mut_val **arr, mgmt_path_counts_t *counts)
{
    path_read_t r; /* ~1.2 KiB */
    int rc = path_read(c->core->provider, &r);
    if (rc) return rc;
    yyjson_mut_val *a = yyjson_mut_arr(c->doc);
    if (!a) return CMP_E_INTERNAL_ERROR;
    mgmt_path_counts_t n = {r.n_pi, 0, 0};
    for (int i = 0; i < r.n_pi; i++) {
        yyjson_mut_val *o =
            path_object(c->doc, &r.pi[i], find_stats(&r, r.pi[i].handle), snap);
        if (!o || !yyjson_mut_arr_add_val(a, o)) return CMP_E_INTERNAL_ERROR;
        n.active += r.pi[i].status == MQVPN_PATH_ACTIVE;
        n.standby += r.pi[i].status == MQVPN_PATH_STANDBY;
    }
    *arr = a;
    if (counts) *counts = n;
    return 0;
}

int
mgmt_paths_build(mgmt_call_t *c, const mgmt_snapshot_t *snap, yyjson_mut_val **arr)
{
    return mgmt_paths_build_counted(c, snap, arr, NULL);
}

/* The snapshot only adds interface and local address; a failed read leaves it empty. */
static void
snapshot_or_empty(const mgmt_provider_t *p, mgmt_snapshot_t *sn)
{
    memset(sn, 0, sizeof(*sn));
    if (!p->snapshot || p->snapshot(p->ctx, sn) != MGMT_PROV_OK)
        memset(sn, 0, sizeof(*sn));
}

int
mgmt_path_list(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_provider_t *p = c->core->provider;
    if (!p) return CMP_E_UNAVAILABLE;
    mgmt_snapshot_t sn; /* ~9 KiB */
    snapshot_or_empty(p, &sn);
    yyjson_mut_val *arr, *r = yyjson_mut_obj(c->doc);
    int rc = mgmt_paths_build(c, &sn, &arr);
    if (rc) return rc;
    if (!r || !yyjson_mut_obj_add_val(c->doc, r, "paths", arr))
        return CMP_E_INTERNAL_ERROR;
    *result = r;
    return 0;
}

int
mgmt_path_get(mgmt_call_t *c, yyjson_mut_val **result)
{
    int64_t h = 0;
    int rc = mgmt_param_i64(c, "handle", 1, &h);
    if (rc) return rc;
    const mgmt_provider_t *p = c->core->provider;
    path_read_t r;
    rc = path_read(p, &r);
    if (rc) return rc;
    for (int i = 0; i < r.n_pi; i++) {
        if (r.pi[i].handle != h) continue;
        mgmt_snapshot_t sn; /* ~9 KiB */
        snapshot_or_empty(p, &sn);
        *result = path_object(c->doc, &r.pi[i], find_stats(&r, h), &sn);
        return *result ? 0 : CMP_E_INTERNAL_ERROR;
    }
    snprintf(c->errbuf, sizeof(c->errbuf), "path %lld not found", (long long)h);
    c->err_msg = c->errbuf;
    return CMP_E_PATH_NOT_FOUND;
}
