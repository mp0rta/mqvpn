// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * config.h — INI-style configuration file parser for mqvpn
 *
 * Sections: [Interface], [Server], [TLS], [Auth], [Multipath]
 * Mode is inferred from keys:
 *   [Interface] Listen → server mode
 *   [Server] Address   → client mode
 */
#ifndef MQVPN_CONFIG_H
#define MQVPN_CONFIG_H

#include <stddef.h> /* size_t */

#include "libmqvpn.h"          /* for MQVPN_MAX_PATHS, MQVPN_MAX_USERS */
#include "mqvpn_pin.h"         /* MQVPN_PIN_STR_LEN */
#include "reorder.h"           /* for embedded mqvpn_reorder_config_t (§16.1 INI) */
#include "hybrid/classifier.h" /* for embedded mqvpn_hybrid_config_t ([Hybrid]) */

#define MQVPN_CONFIG_MAX_PATHS 8
#define MQVPN_CONFIG_MAX_DNS   4
#define MQVPN_CONFIG_MAX_USERS 64
/* A Windows adapter alias is at most 256 UTF-16 units, at most 768 UTF-8
 * bytes. Other platforms cut to IFNAMSIZ at their own boundary. */
#define MQVPN_CONFIG_IFNAME_MAX 1024
_Static_assert(MQVPN_CONFIG_MAX_PATHS == MQVPN_MAX_PATHS,
               "Config path cap must equal library cap (libmqvpn.h)");
_Static_assert(MQVPN_CONFIG_MAX_USERS == MQVPN_MAX_USERS,
               "Config user cap must equal library cap (libmqvpn.h)");

typedef struct mqvpn_file_config_s {
    /* [Interface] — common */
    char tun_name[MQVPN_CONFIG_IFNAME_MAX];
    char log_level[16];

    /* [Interface] — server */
    char listen[280]; /* "bind:port" */
    char subnet[32];
    char subnet6[64]; /* IPv6 tunnel subnet CIDR (e.g. "fd00:abcd::/112") */

    /* [Interface] — client */
    char dns_servers[MQVPN_CONFIG_MAX_DNS][64];
    int n_dns;

    /* [Server] — client */
    char server_addr[280]; /* "host:port" */
    char tls_server_name[256];
    int insecure;
    char server_pin[MQVPN_PIN_STR_LEN + 1]; /* "" = no pin */

    /* [Auth] — client */
    char auth_key[256];

    /* [TLS] — server */
    char cert_file[256];
    char key_file[256];

    /* [Auth] — server */
    char server_auth_key[256];
    char user_names[MQVPN_CONFIG_MAX_USERS][64];
    char user_keys[MQVPN_CONFIG_MAX_USERS][256];
    char user_ips[MQVPN_CONFIG_MAX_USERS][16]; /* "" = from the pool */
    int n_users;
    int max_clients;

    /* [Control] — server */
    char control_listen[280]; /* "addr:port" — empty string when control API disabled */

    /* [ClientManagement] — client; Enabled defaults to off */
    int client_mgmt_enabled;
    int client_mgmt_persistent; /* stay resident without a session; needs Enabled */
    char client_mgmt_endpoint[280];
    int client_mgmt_socket_mode;       /* permission bits; default 0660 */
    char client_mgmt_socket_group[33]; /* 32-char group name + NUL */

    /* [Multipath] */
    char paths[MQVPN_CONFIG_MAX_PATHS][MQVPN_CONFIG_IFNAME_MAX];
    int path_backup[MQVPN_CONFIG_MAX_PATHS]; /* 1 = BackupPath / backup_paths */
    int n_paths;
    char scheduler[16];
    int allow_client_scheduler;   /* server */
    int request_server_scheduler; /* client */
    char cc[16]; /* congestion control: bbr2 (default), bbr, cubic, none */

    char reinjection[16];                    /* "off" | "deadline" | "idle" */
    int reinjection_srtt_factor_pct;         /* deadline mode only; [100,1000] */
    int reinjection_hard_deadline_ms;        /* deadline mode only; [1,60000] */
    int reinjection_deadline_lower_bound_ms; /* deadline mode only; [1,60000] */
    int redundant;                           /* client: send UDP on every path */
    int redundant_dedup;                     /* both: drop duplicate copies (default 1) */
    char redundant_ports[256];               /* "4200,9000"; empty = all UDP */
    int redundant_ports_err;                 /* 1 = RedundantPorts invalid */

    /* draft-21 §4.6 initial Maximum Path Identifier TP, 0 = use xquic default 8 */
    unsigned long long init_max_path_id;

    /* [Multipath] Bbr2FastConvergence / Bbr2RttvarCompensation — xquic's two
     * BBRv2 extensions that mqvpn has always enabled. 1 (default) = enabled,
     * unchanged; 0 = standard BBRv2 behaviour for that aspect. Ignored
     * unless CC is bbr2. */
    int bbr2_fast_convergence;
    int bbr2_rttvar_compensation;

    /* [Interface] — client reconnection */
    int reconnect;          /* 1=auto-reconnect (default), 0=exit on disconnect */
    int reconnect_interval; /* base interval in seconds (default 5) */
    int kill_switch;        /* 1=block traffic outside tunnel, 0=off (default) */
    int manage_routes; /* 1=manage host routes (default), 0=skip routing table setup */

    int tun_mtu;  /* [Interface] MTU — 0=auto, >0=cap (floor 1280) */
    int path_mtu; /* [Interface] PathMTU — 0=default packet size */
    int pmtud;    /* [Interface] PMTUD — discover the path MTU, PathMTU is the cap */

    /* [Reorder] / repeated [ReorderRule] — flow-aware reorder shim (§16.1).
     * Seeded with mqvpn_reorder_config_default() in mqvpn_config_defaults(). */
    mqvpn_reorder_config_t reorder;

    /* [Hybrid] — hybrid-mode ingress classifier policy (H1).
     * Seeded with mqvpn_hybrid_config_default() in mqvpn_config_defaults(). */
    mqvpn_hybrid_config_t hybrid;

    /* [Advanced] — cross-cutting QUIC transport knobs. recv_rate_limit:
     * conn-level receive-rate cap in bytes/sec, 0 = library default (off).
     * CLIENT-ONLY by policy — see mqvpn_conn_settings.c. */
    uint64_t recv_rate_limit;

    /* [Advanced] UdpGso — Linux TX UDP GSO/batched send; 1 (default) =
     * engage when the kernel supports it, 0 = per-packet send path. Applies
     * to both client and server (unlike recv_rate_limit). */
    int udp_gso;

    /* [Advanced] UdpGro — Linux RX UDP GRO (kernel-coalesced receive);
     * 1 (default) = set SOL_UDP/UDP_GRO on every path/listen socket when the
     * kernel supports it, 0 = one datagram per recvmsg. Applies to both
     * client and server. Platform-side only: unlike udp_gso it never crosses
     * the library ABI. */
    int udp_gro;

    /* [Advanced] TunOffload — Linux TUN with the virtio header and TSO/USO
     * reads; 1 (default) = use it when the kernel accepts it, 0 = plain TUN.
     * TunGro — coalesce TCP and UDP written to that TUN; no effect when
     * tun_offload is 0. Both apply to client and server and stay
     * platform-side. */
    int tun_offload;
    int tun_gro;

    /* Inferred mode: 1=server, 0=client */
    int is_server;
} mqvpn_file_config_t;

/* Fill cfg with default values */
void mqvpn_config_defaults(mqvpn_file_config_t *cfg);

/* Parse INI file at path into cfg. Returns 0 on success, -1 on error. */
int mqvpn_config_load(mqvpn_file_config_t *cfg, const char *path);

/* Parse JSON text into CLI cfg. Returns 0 on success, -1 on error. */
int mqvpn_config_load_json_filecfg(mqvpn_file_config_t *cfg, const char *json_text);

/* 1 if Windows can take name as the TUN name: netsh gets it inside double
 * quotes, so a name with '"' is refused. */
int mqvpn_config_win_tun_name_ok(const char *name);

/* 1 if addr is an IPv4 or IPv6 address. DNS servers reach root's commands and
 * files (resolv.conf, netsh), so a client refuses anything else. */
int mqvpn_config_dns_server_ok(const char *addr);

/* Parse HOST:PORT / [HOST]:PORT without truncation; port must be 1..65535. */
int mqvpn_parse_host_port(const char *str, char *host, size_t host_len, int *port);

/*
 * Resolve the effective control-API endpoint by merging INI/JSON config
 * with CLI flags. Pure: no I/O, no globals.
 *
 *   file_listen   : file_cfg.control_listen — "" or NULL if absent
 *   cli_addr      : CLI --control-addr value — NULL if not passed
 *   cli_port      : CLI --control-port value (only meaningful when cli_port_set != 0)
 *   cli_port_set  : 1 iff --control-port was passed (so 0 means explicit disable)
 *   addr_buf      : caller-provided storage; *out_addr may point into it on return
 *   addr_buf_len  : capacity of addr_buf, must be >= 1
 *
 *   *out_addr     : NULL (control_socket defaults to 127.0.0.1) or a pointer
 *                   that lives at least as long as addr_buf and cli_addr
 *   *out_port     : 0 → control API disabled; >0 → bind on this port
 *
 * Returns 0 on success, -1 if file_listen is set but malformed.
 */
int mqvpn_resolve_control_endpoint(const char *file_listen, const char *cli_addr,
                                   int cli_port, int cli_port_set, char *addr_buf,
                                   size_t addr_buf_len, const char **out_addr,
                                   int *out_port);

#endif /* MQVPN_CONFIG_H */
