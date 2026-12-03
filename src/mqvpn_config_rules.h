// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_config_rules.h — the one definition of each config value range and
 * of each default the config file and the library share.
 *
 * The library (src/mqvpn_config.c) is the authority, since Android and iOS
 * reach it only through mqvpn_config_new() and the setters. The config file
 * table (src/config.c), the CLI flags (src/main.c) and the core use the same
 * predicates and defaults; each layer keeps its own reaction to a rejected
 * value. A range that is a single upper bound uses its libmqvpn.h constant
 * directly (MQVPN_INIT_MAX_PATH_ID_MAX, MQVPN_RECV_RATE_LIMIT_MAX).
 *
 * Header-only and xquic-free, like mqvpn_sched_names.h: src/config.c is also
 * linked without the library (test_config, mqvpn-nat-config).
 * tests/test_config_parity.c checks that the layers accept the same values
 * and start from the same defaults.
 */
#ifndef MQVPN_CONFIG_RULES_H
#define MQVPN_CONFIG_RULES_H

#include "libmqvpn.h"
#include "addr_pool.h" /* MQVPN_ADDR_POOL_MAX */

/* Defaults set by mqvpn_config_new() and by the config file's
 * mqvpn_config_defaults(). The library keeps the three reinjection deadline
 * values at 0 and applies their defaults when it builds the connection
 * settings (mqvpn_conn_settings.c). The [Reorder] and [Hybrid] blocks have
 * their own default functions (reorder.h, hybrid/classifier.h). */
#define MQVPN_SCHEDULER_DEFAULT                     MQVPN_SCHED_WLB
#define MQVPN_CC_DEFAULT                            MQVPN_CC_BBR2
#define MQVPN_REINJECTION_DEFAULT                   MQVPN_REINJ_OFF
#define MQVPN_REINJ_SRTT_FACTOR_PCT_DEFAULT         110
#define MQVPN_REINJ_HARD_DEADLINE_MS_DEFAULT        500
#define MQVPN_REINJ_DEADLINE_LOWER_BOUND_MS_DEFAULT 20
#define MQVPN_MAX_CLIENTS_DEFAULT                   64
#define MQVPN_RECONNECT_DEFAULT                     1
#define MQVPN_RECONNECT_INTERVAL_SEC_DEFAULT        5
#define MQVPN_BBR2_FAST_CONVERGENCE_DEFAULT         1
#define MQVPN_BBR2_RTTVAR_COMPENSATION_DEFAULT      1
#define MQVPN_UDP_GSO_DEFAULT                       1

/* The predicates take long so the CLI can check strtol()'s result before
 * narrowing it to int. */

static inline int
mqvpn_mtu_ok(long v)
{
    return v == 0 || (v >= MQVPN_MTU_MIN && v <= MQVPN_MTU_MAX);
}

static inline int
mqvpn_max_clients_ok(long v)
{
    return v >= 1 && v <= MQVPN_ADDR_POOL_MAX;
}

static inline int
mqvpn_reconnect_interval_ok(long v)
{
    return v > 0;
}

static inline int
mqvpn_reinj_srtt_factor_pct_ok(long v)
{
    return v >= 100 && v <= 1000;
}

static inline int
mqvpn_reinj_deadline_ms_ok(long v)
{
    return v >= 1 && v <= 60000;
}

#endif /* MQVPN_CONFIG_RULES_H */
