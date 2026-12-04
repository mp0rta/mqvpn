// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_obs.h — what the management endpoint reports about the session and
 * cannot read back from libmqvpn: when it connected, how often it
 * reconnected, the last error, the retry deadline. Fed from the platform's
 * existing callbacks; times are passed in so it can be tested.
 */
#ifndef MQVPN_MGMT_OBS_H
#define MQVPN_MGMT_OBS_H

#include "libmqvpn.h"

#include <stdint.h>

typedef struct {
    uint64_t started_at_ms, connected_at_ms, next_retry_at_ms;
    uint32_t reconnect_count;
    int established_once;
    int32_t last_error_code; /* mqvpn_error_t, 0 = none */
    int has_server_scheduler, server_scheduler;
} mgmt_obs_t;

void mgmt_obs_on_state(mgmt_obs_t *o, mqvpn_client_state_t old_s,
                       mqvpn_client_state_t new_s, uint64_t now_ms);
void mgmt_obs_on_closed(mgmt_obs_t *o, mqvpn_error_t reason);
void mgmt_obs_on_reconnect_scheduled(mgmt_obs_t *o, int delay_sec, uint64_t now_ms);
void mgmt_obs_on_tunnel_info(mgmt_obs_t *o, const mqvpn_tunnel_info_t *info);

/* UTC epoch milliseconds. */
uint64_t mgmt_obs_now_ms(void);

#endif /* MQVPN_MGMT_OBS_H */
