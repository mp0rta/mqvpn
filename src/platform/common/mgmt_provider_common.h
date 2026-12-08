// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_provider_common.h — the parts of the management endpoint's view of a
 * desktop client that do not depend on the OS. Each OS provider wraps these
 * and adds the pid, tun, route, DNS, kill switch and path parts.
 */
#ifndef MQVPN_MGMT_PROVIDER_COMMON_H
#define MQVPN_MGMT_PROVIDER_COMMON_H

#include "mgmt_provider.h"
#include "mgmt_obs.h"
#include "mqvpn_internal.h"
#include "vpn_client.h"

#include <stddef.h>
#include <stdint.h>

/* The provider ops that only need the client; OS-independent. client may be
 * NULL (returns MGMT_PROV_UNAVAILABLE). */
int mgmt_prov_client_state(mqvpn_client_t *client, mqvpn_client_state_t *out);
int mgmt_prov_stats(mqvpn_client_t *client, mqvpn_stats_t *out);
int mgmt_prov_paths(mqvpn_client_t *client, mqvpn_path_info_t *out, int max, int *n);
int mgmt_prov_path_stats(mqvpn_client_t *client, mqvpn_client_path_stats_t *out,
                         size_t stride, int max, int *n);
int mgmt_prov_reorder_stats(mqvpn_client_t *client, mgmt_reorder_stats_t *out);
/* The session, scheduler and server part of a snapshot, from obs and cfg. */
void mgmt_prov_fill_session(mgmt_snapshot_t *out, mgmt_obs_t *obs,
                            const mqvpn_client_cfg_t *cfg, uint64_t mono_ms,
                            uint64_t wall_ms);
void mgmt_prov_set_flag(mgmt_bool_field_t *f, int v);
/* "on" / "refused" / "off", "" when !valid (status.get reports null). */
const char *mgmt_prov_neg_name(int valid, mqvpn_neg_t v);
/* The negotiated part of a snapshot; client may be NULL (both stay ""). */
void mgmt_prov_fill_negotiated(mqvpn_client_t *client, mgmt_snapshot_t *out);

#endif /* MQVPN_MGMT_PROVIDER_COMMON_H */
