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
#include "mqvpn_internal.h" /* mqvpn_path_fail_t */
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
/* NULL when the attempt did not time out, else the session message (client
 * may be NULL): mgmt_prov_timeout_text of the path the handshake ran on.
 * Only reads the client, so tunnel_closed may call it. */
const char *mgmt_prov_timeout_message(const mqvpn_client_t *client);
/* A path's last_error for a cause: code 0 and "" for NONE, else 1004 or 1016
 * with the message for it. */
void mgmt_prov_path_error_from(mqvpn_path_fail_t fail, mqvpn_platform_reason_t reason,
                               mgmt_path_error_t *out);
/* The session message of a handshake that timed out on a path with this
 * cause: names a SEND or DROPPED cause, else says no answer came. */
const char *mgmt_prov_timeout_text(mqvpn_path_fail_t fail,
                                   mqvpn_platform_reason_t reason);
/* The last_error of path h (code 0 when client is NULL or h is unknown) and,
 * when status is not NULL, its current status (left alone when unknown).
 * Only reads the client, so a callback may call it. */
void mgmt_prov_path_error(const mqvpn_client_t *client, mqvpn_path_handle_t h,
                          mgmt_path_error_t *out, mqvpn_path_status_t *status);
/* The session, scheduler and server part of a snapshot, from obs and cfg. */
void mgmt_prov_fill_session(mgmt_snapshot_t *out, mgmt_obs_t *obs,
                            const mqvpn_client_cfg_t *cfg, uint64_t mono_ms,
                            uint64_t wall_ms);
void mgmt_prov_set_flag(mgmt_bool_field_t *f, int v);

#endif /* MQVPN_MGMT_PROVIDER_COMMON_H */
