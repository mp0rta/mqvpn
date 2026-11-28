// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mqvpn_config_rules.h — the one definition of each config value range.
 *
 * The library setters (src/mqvpn_config.c) are the authority, since Android
 * and iOS reach the library only through them. The config file table
 * (src/config.c), the CLI flags (src/main.c) and the core call the same
 * predicates; each layer keeps its own reaction to a rejected value. A range
 * that is a single upper bound uses its libmqvpn.h constant directly
 * (MQVPN_INIT_MAX_PATH_ID_MAX, MQVPN_RECV_RATE_LIMIT_MAX).
 *
 * Header-only and xquic-free, like mqvpn_sched_names.h: src/config.c is also
 * linked without the library (test_config, mqvpn-nat-config).
 * tests/test_config_parity.c checks that the layers accept the same values.
 */
#ifndef MQVPN_CONFIG_RULES_H
#define MQVPN_CONFIG_RULES_H

#include "libmqvpn.h"
#include "addr_pool.h" /* MQVPN_ADDR_POOL_MAX */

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
