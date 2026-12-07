// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * platform_windows.h — Windows platform layer for libmqvpn
 *
 * Provides libevent-based tick() driver, Wintun TUN, IPHLPAPI routing,
 * WFP killswitch, and DNS management.
 */

#ifndef MQVPN_PLATFORM_WINDOWS_H
#define MQVPN_PLATFORM_WINDOWS_H

#include "vpn_client.h"
#include "vpn_server.h"

/*
 * Run the VPN client using the libmqvpn API + Windows platform layer.
 * Blocks until shutdown (Ctrl+C). Returns 0 on clean exit.
 */
int win_platform_run_client(const mqvpn_client_cfg_t *cfg,
                            const mqvpn_client_cfg_source_t *src);

/*
 * Run the VPN client as the Windows service "mqvpn": connects to the service
 * control manager (StartServiceCtrlDispatcherW) and runs the client as
 * win_platform_run_client() does, reporting RUNNING when the event loop is
 * about to run. Blocks until the service stops. Returns the client's exit
 * code, or 1 when not started by the service control manager.
 */
int win_platform_run_service(const mqvpn_client_cfg_t *cfg,
                             const mqvpn_client_cfg_source_t *src);

/*
 * The service's default log file, %ProgramData%\mqvpn\logs\client.log, in
 * the ANSI code page (what fopen takes). Creates %ProgramData%\mqvpn and its
 * logs directory with the management socket directory's DACL, or checks it.
 * 0, or -1 with the reason in err.
 */
int win_service_log_path(char *out, size_t out_len, char *err, size_t errlen);

/*
 * Run the VPN server using the libmqvpn API + Windows platform layer.
 * Blocks until shutdown (Ctrl+C). Returns 0 on clean exit.
 */
int win_platform_run_server(const mqvpn_server_cfg_t *cfg);

#endif /* MQVPN_PLATFORM_WINDOWS_H */
