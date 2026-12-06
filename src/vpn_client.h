// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#ifndef MQVPN_VPN_CLIENT_H
#define MQVPN_VPN_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "libmqvpn.h"          /* for MQVPN_MAX_PATHS */
#include "reorder.h"           /* mqvpn_reorder_config_t (INI [Reorder] bridge) */
#include "hybrid/classifier.h" /* mqvpn_hybrid_config_t (INI [Hybrid] bridge) */

#define MQVPN_MAX_PATH_IFACES 8
_Static_assert(MQVPN_MAX_PATH_IFACES == MQVPN_MAX_PATHS,
               "CLI path cap must equal library cap (libmqvpn.h)");

typedef struct mqvpn_client_cfg_s {
    const char *server_addr;     /* server address (e.g. "1.2.3.4") */
    int server_port;             /* server port (e.g. 443) */
    const char *tls_server_name; /* SNI / cert verify name (NULL = use server_addr) */
    const char *tun_name;        /* TUN device name */
    int insecure;                /* skip TLS cert verification */
    const char *server_pin;      /* server public-key pin (NULL = no pin) */
    int log_level;               /* mqvpn_log_level_t */
    const char *path_ifaces[MQVPN_MAX_PATH_IFACES]; /* network interfaces for multipath */
    int path_backup[MQVPN_MAX_PATH_IFACES];         /* 1 = backup path */
    int n_paths;                  /* number of path interfaces (0 = single-path) */
    int request_server_scheduler; /* 1=ask the server to use our scheduler (default 0) */
    int scheduler;        /* mqvpn_scheduler_t; 0=minrtt, 1=wlb (default), 4=failover */
    const char *auth_key; /* PSK for server authentication (NULL = no auth) */
    const char *dns_servers[4]; /* DNS servers to configure (NULL = no DNS override) */
    int n_dns;                  /* number of DNS servers */
    int reconnect;              /* 1=auto-reconnect on disconnect (default 1) */
    int reconnect_interval;     /* base reconnect interval in seconds (default 5) */
    int kill_switch;            /* 1=block traffic outside tunnel (default 0) */
    int manage_routes; /* 1=manage host routes (default 1), 0=skip routing setup */
    uint64_t init_max_path_id;         /* draft-21 §4.6 TP cap, 0=use xquic default 8 */
    int bbr2_fast_convergence;         /* [Multipath] Bbr2FastConvergence; default 1 */
    int bbr2_rttvar_compensation;      /* [Multipath] Bbr2RttvarCompensation; default 1 */
    int tun_mtu;                       /* 0=auto (MSS-derived), >0=cap (floor 1280) */
    int path_mtu;                      /* 0=default packet size, >0=underlay MTU */
    int pmtud;                         /* 1=discover the path MTU, path_mtu is the cap */
    int cc;                            /* mqvpn_cc_t: congestion control algorithm */
    int reinjection;                   /* mqvpn_reinjection_t; 0=off (default) */
    int reinj_srtt_factor_pct;         /* deadline mode; percent, e.g. 110 = 1.10x srtt */
    int reinj_hard_deadline_ms;        /* deadline mode */
    int reinj_deadline_lower_bound_ms; /* deadline mode */
    int redundant;                     /* send UDP on every path */
    int redundant_dedup;               /* drop duplicate copies */
    uint16_t redundant_ports[MQVPN_REDUNDANT_MAX_PORTS]; /* empty = all UDP */
    int n_redundant_ports;
    mqvpn_reorder_config_t
        reorder;                  /* INI [Reorder]/[ReorderRule] (mode OFF by default) */
    mqvpn_hybrid_config_t hybrid; /* INI [Hybrid] (disabled by default) */
    uint64_t recv_rate_limit;     /* [Advanced] RecvRateLimit, bytes/sec; 0 = off */
    int udp_gso;                  /* [Advanced] UdpGso; default 1 */
    int udp_gro;                  /* [Advanced] UdpGro; default 1 */
    int tun_offload;              /* [Advanced] TunOffload; default 1 */
    int tun_gro;                  /* [Advanced] TunGro; default 1 */
    int client_mgmt_enabled;      /* [ClientManagement] Enabled; default 0 */
    int client_mgmt_persistent;   /* [ClientManagement] Persistent; default 0 */
    const char *client_mgmt_endpoint;     /* "" = OS default path */
    int client_mgmt_socket_mode;          /* permission bits of the socket */
    const char *client_mgmt_socket_group; /* "" = the client's own group */
} mqvpn_client_cfg_t;

/* Where a session's settings come from, given to the client platform by the
 * CLI. from_json builds the settings of one session from a client config
 * object (the keys of a client JSON config file); the result is complete:
 * defaults plus the object, nothing from the command line or the startup
 * file except the client_mgmt_* and log_level values of `startup`. 0 = ok
 * (*out, released with release()); -1 = invalid, err says why (one line).
 * The result borrows client_mgmt_endpoint and client_mgmt_socket_group from
 * `startup`, which must outlive it. */
typedef struct {
    int (*from_json)(const char *json_text, const mqvpn_client_cfg_t *startup,
                     mqvpn_client_cfg_t **out, char *err, size_t errlen);
    void (*release)(mqvpn_client_cfg_t *cfg);
} mqvpn_client_cfg_source_t;

/* CLI → library config bridge (src/platform/client_config_bridge.c): forwards
 * every platform-independent field of `cfg` into `lib_cfg`. Shared by the
 * Linux/Windows/Darwin run loops so a new knob cannot be forwarded on one
 * platform and silently dropped on another (InitMaxPathId was, on Windows).
 * Platform-only knobs (Linux: UdpGso) stay at the call sites.
 * Returns MQVPN_OK, or the error of the first setter the library refused
 * (a malformed cfg->server_pin, for one), after logging which setting it
 * was; the caller must then not start the client. */
int mqvpn_platform_apply_client_config(mqvpn_config_t *lib_cfg,
                                       const mqvpn_client_cfg_t *cfg);

#endif /* MQVPN_VPN_CLIENT_H */
