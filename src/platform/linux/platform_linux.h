// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * platform_linux.h — Linux platform layer for libmqvpn
 *
 * Provides libevent-based tick() driver, TUN/routing/killswitch/DNS management.
 * This is the glue between the sans-I/O libmqvpn and the Linux CLI binary.
 */

#ifndef MQVPN_PLATFORM_LINUX_H
#define MQVPN_PLATFORM_LINUX_H

#include "vpn_client.h"
#include "vpn_server.h"

/*
 * Run the VPN client using the libmqvpn API + Linux platform layer.
 * Blocks until a stop signal (SIGINT, SIGTERM or SIGHUP). Returns 0 on clean exit.
 */
int linux_platform_run_client(const mqvpn_client_cfg_t *cfg,
                              const mqvpn_client_cfg_source_t *src);

/*
 * Run the VPN server using the libmqvpn API + Linux platform layer.
 * Blocks until a stop signal (SIGINT, SIGTERM or SIGHUP). Returns 0 on clean exit.
 */
int linux_platform_run_server(const mqvpn_server_cfg_t *cfg);

#endif /* MQVPN_PLATFORM_LINUX_H */
