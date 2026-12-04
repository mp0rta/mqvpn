// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MGMT_FAKE_PROVIDER_H
#define MGMT_FAKE_PROVIDER_H

/* A provider whose every op returns what the test put in the struct. Static
 * functions only, so any number of test files can include it. */

#include "mgmt_provider.h"

#include <string.h>

typedef struct {
    int rc_snapshot, rc_state, rc_stats, rc_paths, rc_path_stats, rc_reorder;
    mgmt_snapshot_t snap;
    mqvpn_client_state_t state;
    mqvpn_stats_t stats;
    mqvpn_path_info_t paths[MQVPN_MAX_PATHS];
    mqvpn_client_path_stats_t path_stats[MQVPN_MAX_PATHS];
    int n_paths;
    mgmt_reorder_stats_t reorder;
    mgmt_provider_t prov;
} mgmt_fake_t;

static int
mgmt_fake_snapshot(void *ctx, mgmt_snapshot_t *out)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_snapshot == MGMT_PROV_OK) *out = f->snap;
    return f->rc_snapshot;
}

static int
mgmt_fake_client_state(void *ctx, mqvpn_client_state_t *out)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_state == MGMT_PROV_OK) *out = f->state;
    return f->rc_state;
}

static int
mgmt_fake_stats(void *ctx, mqvpn_stats_t *out)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_stats == MGMT_PROV_OK) *out = f->stats;
    return f->rc_stats;
}

static int
mgmt_fake_paths(void *ctx, mqvpn_path_info_t *out, int max, int *n)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_paths != MGMT_PROV_OK) return f->rc_paths;
    *n = f->n_paths < max ? f->n_paths : max;
    memcpy(out, f->paths, (size_t)*n * sizeof(*out));
    return MGMT_PROV_OK;
}

static int
mgmt_fake_path_stats(void *ctx, mqvpn_client_path_stats_t *out, size_t stride, int max,
                     int *n)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_path_stats != MGMT_PROV_OK) return f->rc_path_stats;
    *n = f->n_paths < max ? f->n_paths : max;
    for (int i = 0; i < *n; i++) {
        size_t len =
            stride < sizeof(f->path_stats[i]) ? stride : sizeof(f->path_stats[i]);
        memcpy((char *)out + (size_t)i * stride, &f->path_stats[i], len);
    }
    return MGMT_PROV_OK;
}

static int
mgmt_fake_reorder(void *ctx, mgmt_reorder_stats_t *out)
{
    mgmt_fake_t *f = ctx;
    if (f->rc_reorder == MGMT_PROV_OK) *out = f->reorder;
    return f->rc_reorder;
}

static const mgmt_provider_t *
mgmt_fake_provider(mgmt_fake_t *f)
{
    f->prov.ctx = f;
    f->prov.snapshot = mgmt_fake_snapshot;
    f->prov.client_state = mgmt_fake_client_state;
    f->prov.stats = mgmt_fake_stats;
    f->prov.paths = mgmt_fake_paths;
    f->prov.path_stats = mgmt_fake_path_stats;
    f->prov.reorder_stats = mgmt_fake_reorder;
    return &f->prov;
}

#endif /* MGMT_FAKE_PROVIDER_H */
