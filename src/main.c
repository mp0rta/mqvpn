// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "libmqvpn.h"
#include "addr_pool.h"
#include "log.h"
#include "config.h"
#include "auth.h"
#include "vpn_client.h"
#include "vpn_server.h"
#include "flow_sched.h"
#include "redundant_tx.h"
#include "mqvpn_sched_names.h"
#include "mqvpn_config_rules.h"
#include "user_spec.h"
#include "cli_connect.h"
#include "mqvpn_pin.h"
#include "json_util.h"
#include "log_file.h"
#if !defined(__APPLE__)
#  include "show_link.h"
#endif

#include <xquic/xquic.h> /* for XQC_ENABLE_* compile-time defines */

#ifdef _WIN32
#  include "platform_windows.h"
#  include "mgmt_win_charset.h"
#  include <winsock2.h>
#  include <ipexport.h> /* MAX_ADAPTER_NAME: the longest name Wintun takes, + 1 */
#elif defined(__APPLE__)
#  include "platform_darwin.h"
#  include "status.h"
#else
#  include "platform_linux.h"
#  include "status.h"
#endif

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void
usage(const char *prog)
{
    fprintf(
        stderr,
        "Usage:\n"
        "  sudo %s --config <path>                  (mode from config)\n"
        "  sudo %s --mode client --server <host:port> [options]\n"
        "  sudo %s --mode server --listen <bind:port> [options]\n"
        "\n"
        "Options:\n"
        "  --config PATH             Configuration file (INI or JSON format)\n"
        "  --mode client|server      Operating mode (required if no config)\n"
        "  --server HOST:PORT        Server address (client mode, [IPv6]:PORT for IPv6)\n"
        "  --listen BIND:PORT        Listen address (server mode, default 0.0.0.0:443)\n"
        "  --subnet CIDR             Client IP pool (server mode, default 10.0.0.0/24)\n"
        "  --subnet6 CIDR            IPv6 client IP pool (server mode, e.g. "
        "fd00:abcd::/112)\n"
        "  --tun-name NAME           TUN device name (default mqvpn0)\n"
        "  --cert PATH               TLS certificate (server mode)\n"
        "  --key PATH                TLS private key (server mode)\n"
        "  --tls-server-name NAME    TLS SNI / cert verify name (client mode)\n"
        "  --insecure                Accept untrusted certs (client mode, testing only)\n"
        "  --connect LINK            Connect with an mqvpn:// link (client mode)\n"
        "                            The link alone decides how the server is checked\n"
        "  --pin PIN                 Server public-key pin, 43 base64url characters\n"
        "                            (client mode)\n"
        "  --show-link               Print a connection link and QR code for this\n"
        "                            server and exit (server mode)\n"
        "  --host ADDR[:PORT]        Address clients use to reach this server\n"
        "                            (with --show-link)\n"
        "  --link-user NAME          Put this user's key in the link instead of the\n"
        "                            global auth key (with --show-link)\n"
        "  --auth-key KEY            PSK for authentication\n"
        "  --user NAME:KEY[:IP]      Add a server user credential; IP fixes the user's "
        "VPN address (repeatable)\n"
        "  --genkey                  Generate a random PSK and exit\n"
        "  --path IFACE              Network interface for multipath (repeatable, client "
        "mode)\n"
        "  --backup-path IFACE       Like --path, as a backup path: with --scheduler "
        "failover\n"
        "                            it carries traffic only while no --path works\n"
        "  --dns ADDR                DNS server IP address (repeatable, client mode, max "
        "4)\n"
        "  --no-reconnect            Disable automatic reconnection (client mode)\n"
        "  --kill-switch             Block traffic outside the VPN tunnel (client mode)\n"
        "  --no-manage-routes        Do not modify the host routing table "
        "(router/embedded integration)\n"
        "  --control-port PORT       TCP port for JSON control API (server mode)\n"
        "  --control-addr ADDR       Bind address for control API (default 127.0.0.1)\n"
        "                            (also configurable via [Control] Listen in INI / "
        "control_listen in JSON)\n"
        "  --status                  Query server status via control API and exit\n"
        "                            (uses --control-port, or [Control] Listen from "
        "--config)\n"
        "  --cc bbr2|bbr|cubic|none  Congestion control algorithm (default bbr2)\n"
        "  --scheduler minrtt|wlb|wlb_udp_pin|failover|backup_fec\n"
        "                            Multipath scheduler (default wlb)\n"
        "  --allow-client-scheduler  Let clients pick the download scheduler for their "
        "own\n"
        "                            connection (server mode)\n"
        "  --request-server-scheduler\n"
        "                            Ask the server to use --scheduler for the download "
        "too\n"
        "                            (client mode)\n"
        "  --init-max-path-id N      MP-QUIC draft-21 test knob: initial path-id "
        "credit\n"
        "                            TP (default = xquic default 8; set lower, "
        "e.g. 2,\n"
        "                            to exercise G-P16 PATHS_BLOCKED).\n"
        "  --mtu N                   TUN MTU, 1280-9000 (client: cap on negotiated;\n"
        "                            server: sets TUN MTU; default: auto = ~1382)\n"
        "  --path-mtu N              Underlay MTU to size QUIC packets for, 1280-9000\n"
        "                            (default: 0 = 1400-byte packets)\n"
        "  --pmtud                   Discover the path MTU (both ends, default off);\n"
        "                            --path-mtu is the cap\n"
        "  --max-clients N           Max concurrent clients (server mode, default 64)\n"
        "  --log-level debug|info|warn|error  (default info)\n"
        "  --log-file PATH           Write the log to PATH instead of stderr; at 1 MiB\n"
        "                            it moves to PATH.1 and PATH starts again\n"
#ifdef _WIN32
        "  --service                 Run as the Windows service (needs --config);\n"
        "                            logs to %%ProgramData%%\\mqvpn\\logs\\client.log\n"
        "                            unless --log-file is given\n"
#endif
        "  --version                 Show version and exit\n"
        "  --help                    Show this help\n"
        "\n"
        "CLI options override config file values.\n",
        prog, prog, prog);
}

/* Splits HOST:PORT; -1 with the reason in err. */
static int
host_port_or_err(const char *str, char *host, size_t host_len, int *port,
                 const char *label, char *err, size_t errlen)
{
    if (mqvpn_parse_host_port(str, host, host_len, port) < 0) {
        snprintf(err, errlen,
                 "invalid %s address '%s': use HOST:PORT or [IPv6]:PORT, port 1-65535",
                 label, str);
        return -1;
    }
    return 0;
}

static int
parse_host_port(const char *str, char *host, size_t host_len, int *port,
                const char *label)
{
    char err[512];
    if (host_port_or_err(str, host, host_len, port, label, err, sizeof(err)) < 0) {
        LOG_ERR("%s", err);
        return -1;
    }
    return 0;
}

static int
parse_mtu_arg(const char *opt, const char *str, int *out)
{
    char *end = NULL;
    errno = 0;
    long lv = strtol(str, &end, 10);
    if (end == str || !end || *end != '\0' || errno == ERANGE || !mqvpn_mtu_ok(lv)) {
        fprintf(stderr, "error: %s must be 0 or %d..%d\n", opt, MQVPN_MTU_MIN,
                MQVPN_MTU_MAX);
        return -1;
    }
    *out = (int)lv;
    return 0;
}

/* The command line as given. A NULL string, or -1 in an int marked so, means
 * the option was not passed and the config file decides. */
struct cli_args {
    const char *prog; /* argv[0], for usage() */
    const char *config_path;
    const char *mode; /* --mode, or the mode --show-link / --connect imply */
    const char *server_str;
    const char *listen_str;
    const char *subnet;
    const char *subnet6;
    const char *tun_name;
    const char *cert_file;
    const char *key_file;
    int insecure;             /* -1 = not passed */
    int allow_client_sched;   /* -1 = not passed */
    int request_server_sched; /* -1 = not passed */
    const char *tls_server_name;
    const char *auth_key;
    const char *connect_str;
    mqvpn_link_t link; /* parsed from connect_str */
    const char *pin;
    int show_link;
    const char *host_str;
    const char *link_user;
    char user_names[MQVPN_CONFIG_MAX_USERS][64];
    char user_keys[MQVPN_CONFIG_MAX_USERS][256];
    char user_ips[MQVPN_CONFIG_MAX_USERS][16];
    int n_users;
    int genkey;
    const char *log_level_str;
    const char *scheduler_str;
    const char *cc_str;
    uint64_t init_max_path_id; /* 0 = unset → xquic default (8) */
    int init_max_path_id_set;
    int mtu;         /* -1 = not passed */
    int path_mtu;    /* -1 = not passed */
    int pmtud;       /* -1 = not passed */
    int max_clients; /* -1 = not passed */
    const char *path_ifaces[MQVPN_MAX_PATH_IFACES];
    int path_backup[MQVPN_MAX_PATH_IFACES];
    int n_paths;
    const char *dns_servers[4];
    int n_dns;
    int no_reconnect;
    int kill_switch;   /* -1 = not passed */
    int manage_routes; /* -1 = not passed */
    int control_port;
    int control_port_set; /* 1 iff --control-port was passed explicitly */
    const char *control_addr;
    int status_mode;
    const char *log_file;
    int service; /* --service (Windows builds only) */
#ifdef _WIN32
    /* tun_name and path_ifaces as UTF-8: argv is in the ANSI code page */
    char tun_name_buf[MQVPN_CONFIG_IFNAME_MAX];
    char path_bufs[MQVPN_MAX_PATH_IFACES][MQVPN_CONFIG_IFNAME_MAX];
#endif
};

/* An empty command line: nothing passed. */
static void
cli_args_init(struct cli_args *cli)
{
    *cli = (struct cli_args){
        .insecure = -1,
        .allow_client_sched = -1,
        .request_server_sched = -1,
        .mtu = -1,
        .path_mtu = -1,
        .pmtud = -1,
        .max_clients = -1,
        .kill_switch = -1,
        .manage_routes = -1,
    };
}

#ifdef _WIN32
/* *name, from argv in the ANSI code page, as UTF-8 in buf, and *name pointed
 * at buf. -1 after printing the error when it is longer than an adapter name or
 * not valid in the code page (the converter does not say which). */
static int
win_name_arg(const char **name, char *buf, size_t len, const char *what)
{
    mgmt_win_acp_to_utf8(*name, buf, len);
    if ((*name)[0] && !buf[0]) {
        fprintf(stderr,
                "error: %s name is too long or is not valid in the system code page\n",
                what);
        return -1;
    }
    *name = buf;
    return 0;
}
#endif

/* Fills *cli from argv, then applies the rules that involve only the command
 * line. Returns -1 to go on, or the exit code: 0 after --version or --help,
 * 1 after an error it has printed. */
static int
parse_args(int argc, char *argv[], struct cli_args *cli)
{
    static struct option long_opts[] = {
        {"config", required_argument, NULL, 'C'},
        {"mode", required_argument, NULL, 'm'},
        {"server", required_argument, NULL, 's'},
        {"listen", required_argument, NULL, 'l'},
        {"subnet", required_argument, NULL, 'n'},
        {"subnet6", required_argument, NULL, '6'},
        {"tun-name", required_argument, NULL, 't'},
        {"cert", required_argument, NULL, 'c'},
        {"key", required_argument, NULL, 'k'},
        {"insecure", no_argument, NULL, 'i'},
        {"connect", required_argument, NULL, 0x110},
        {"pin", required_argument, NULL, 0x111},
        {"show-link", no_argument, NULL, 0x112},
        {"host", required_argument, NULL, 0x113},
        {"link-user", required_argument, NULL, 0x114},
        {"auth-key", required_argument, NULL, 'a'},
        {"user", required_argument, NULL, 'u'},
        {"genkey", no_argument, NULL, 'G'},
        {"path", required_argument, NULL, 'p'},
        {"backup-path", required_argument, NULL, 0x108},
        {"dns", required_argument, NULL, 'd'},
        {"scheduler", required_argument, NULL, 'S'},
        {"cc", required_argument, NULL, 0x101},
        {"init-max-path-id", required_argument, NULL, 0x100},
        {"mtu", required_argument, NULL, 0x102},
        {"path-mtu", required_argument, NULL, 0x107},
        {"pmtud", no_argument, NULL, 0x10f},
        {"max-clients", required_argument, NULL, 'M'},
        {"log-level", required_argument, NULL, 'L'},
        {"no-reconnect", no_argument, NULL, 'R'},
        {"kill-switch", no_argument, NULL, 'K'},
        {"no-manage-routes", no_argument, NULL, 0x103},
        {"tls-server-name", required_argument, NULL, 0x104},
        {"allow-client-scheduler", no_argument, NULL, 0x105},
        {"request-server-scheduler", no_argument, NULL, 0x106},
        {"control-port", required_argument, NULL, 'X'},
        {"control-addr", required_argument, NULL, 'x'},
        {"status", no_argument, NULL, 'T'},
        {"log-file", required_argument, NULL, 0x115},
#ifdef _WIN32
        {"service", no_argument, NULL, 0x116},
#endif
        {"version", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };

    cli_args_init(cli);
    cli->prog = argv[0];

    int opt;
    while ((opt = getopt_long(argc, argv, "C:m:s:l:n:6:t:c:k:ia:u:Gp:d:S:M:L:X:x:Vh",
                              long_opts, NULL)) != -1) {
        switch (opt) {
        case 'C': cli->config_path = optarg; break;
        case 'm': cli->mode = optarg; break;
        case 's': cli->server_str = optarg; break;
        case 'l': cli->listen_str = optarg; break;
        case 'n': cli->subnet = optarg; break;
        case '6': cli->subnet6 = optarg; break;
        case 't': cli->tun_name = optarg; break;
        case 'c': cli->cert_file = optarg; break;
        case 'k': cli->key_file = optarg; break;
        case 'i': cli->insecure = 1; break;
        case 'a': cli->auth_key = optarg; break;
        case 'u': {
            if (cli->n_users >= MQVPN_CONFIG_MAX_USERS) {
                fprintf(stderr, "error: max %d users supported\n",
                        MQVPN_CONFIG_MAX_USERS);
                return 1;
            }
            char pair[360];
            snprintf(pair, sizeof(pair), "%s", optarg);
            char *uname, *ukey, *uip;
            int split_rc = mqvpn_user_spec_split(pair, &uname, &ukey, &uip);
            if (split_rc == -2) {
                fprintf(stderr, "error: --user: the IP is not an IPv4 address (in "
                                "NAME:KEY:IP a key cannot contain ':')\n");
                return 1;
            }
            if (split_rc < 0) {
                fprintf(stderr, "error: --user must be NAME:KEY or NAME:KEY:IP\n");
                return 1;
            }
            if (strlen(uname) >= sizeof(cli->user_names[0])) {
                fprintf(stderr, "error: --user name exceeds %zu bytes\n",
                        sizeof(cli->user_names[0]) - 1);
                return 1;
            }
            snprintf(cli->user_names[cli->n_users], sizeof(cli->user_names[cli->n_users]),
                     "%s", uname);
            snprintf(cli->user_keys[cli->n_users], sizeof(cli->user_keys[cli->n_users]),
                     "%.*s", (int)(sizeof(cli->user_keys[cli->n_users]) - 1), ukey);
            snprintf(cli->user_ips[cli->n_users], sizeof(cli->user_ips[cli->n_users]),
                     "%s", uip ? uip : "");
            cli->n_users++;
            break;
        }
        case 'G': cli->genkey = 1; break;
        case 'p':
        case 0x108: /* --backup-path */
            if (cli->n_paths < MQVPN_MAX_PATH_IFACES) {
                cli->path_backup[cli->n_paths] = (opt == 0x108);
                cli->path_ifaces[cli->n_paths++] = optarg;
            } else {
                fprintf(stderr, "error: max %d paths supported\n", MQVPN_MAX_PATH_IFACES);
                return 1;
            }
            break;
        case 'd':
            if (cli->n_dns < 4) {
                cli->dns_servers[cli->n_dns++] = optarg;
            } else {
                fprintf(stderr, "error: max 4 DNS servers supported\n");
                return 1;
            }
            break;
        case 'S': cli->scheduler_str = optarg; break;
        case 0x101: cli->cc_str = optarg; break;
        case 0x100: {
            /* Reject leading '-' explicitly: strtoull silently wraps "-1" to
             * UINT64_MAX rather than failing. */
            if (optarg[0] == '-' || optarg[0] == '\0') {
                fprintf(stderr, "error: --init-max-path-id must be 0..%llu\n",
                        (unsigned long long)MQVPN_INIT_MAX_PATH_ID_MAX);
                return 1;
            }
            char *end = NULL;
            errno = 0;
            unsigned long long v = strtoull(optarg, &end, 10);
            if (!end || *end != '\0' || errno == ERANGE ||
                v > MQVPN_INIT_MAX_PATH_ID_MAX) {
                fprintf(stderr, "error: --init-max-path-id must be 0..%llu\n",
                        (unsigned long long)MQVPN_INIT_MAX_PATH_ID_MAX);
                return 1;
            }
            cli->init_max_path_id = (uint64_t)v;
            cli->init_max_path_id_set = 1;
            break;
        }
        case 0x102:
            if (parse_mtu_arg("--mtu", optarg, &cli->mtu) < 0) return 1;
            break;
        case 0x107:
            if (parse_mtu_arg("--path-mtu", optarg, &cli->path_mtu) < 0) return 1;
            break;
        case 0x10f: cli->pmtud = 1; break;
        case 'M': {
            char *end = NULL;
            errno = 0;
            long v = strtol(optarg, &end, 10);
            if (end == optarg || *end != '\0' || errno == ERANGE ||
                !mqvpn_max_clients_ok(v)) {
                fprintf(stderr, "error: --max-clients must be 1..%d\n",
                        MQVPN_ADDR_POOL_MAX);
                return 1;
            }
            cli->max_clients = (int)v;
            break;
        }
        case 'R': cli->no_reconnect = 1; break;
        case 'K': cli->kill_switch = 1; break;
        case 0x103: cli->manage_routes = 0; break; /* --no-manage-routes */
        case 0x104: cli->tls_server_name = optarg; break;
        case 0x110: cli->connect_str = optarg; break;
        case 0x111: cli->pin = optarg; break;
        case 0x112: cli->show_link = 1; break;
        case 0x113: cli->host_str = optarg; break;
        case 0x114: cli->link_user = optarg; break;
        case 0x105: cli->allow_client_sched = 1; break;
        case 0x106: cli->request_server_sched = 1; break;
        case 'X':
            cli->control_port = atoi(optarg);
            cli->control_port_set = 1;
            break;
        case 'x': cli->control_addr = optarg; break;
        case 'T': cli->status_mode = 1; break;
        case 'L': cli->log_level_str = optarg; break;
        case 0x115: cli->log_file = optarg; break;
        case 0x116: cli->service = 1; break;
        case 'V': printf("mqvpn %s\n", mqvpn_version_string()); return 0;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 1;
        }
    }

#ifdef _WIN32
    /* A name outside the code page cannot be given here: the CRT has already
     * replaced its characters. A config file or session.connect can. */
    if (cli->tun_name && win_name_arg(&cli->tun_name, cli->tun_name_buf,
                                      sizeof(cli->tun_name_buf), "tunnel") < 0)
        return 1;
    for (int i = 0; i < cli->n_paths; i++)
        if (win_name_arg(&cli->path_ifaces[i], cli->path_bufs[i],
                         sizeof(cli->path_bufs[i]), "interface") < 0)
            return 1;
#endif

    if (cli->service && !cli->config_path) {
        fprintf(stderr, "error: --service requires --config\n");
        return 1;
    }
    if (cli->host_str && !cli->show_link) {
        fprintf(stderr, "error: --host requires --show-link\n");
        return 1;
    }
    if (cli->link_user && !cli->show_link) {
        fprintf(stderr, "error: --link-user requires --show-link\n");
        return 1;
    }
    if (cli->show_link) {
        /* --show-link is a server command, as --connect is a client one. */
        if (cli->connect_str || (cli->mode && strcmp(cli->mode, "client") == 0)) {
            fprintf(stderr, "error: --show-link cannot be used with %s\n",
                    cli->connect_str ? "--connect" : "--mode client");
            return 1;
        }
#if defined(__APPLE__)
        fprintf(stderr, "error: server mode is not supported on macOS yet\n");
        return 1;
#endif
        cli->mode = "server";
    }

    /* --connect: the link replaces the whole server identity, so options that
     * would set or weaken it are errors (checked after parsing, so the order
     * of options does not matter). The link text is never printed. */
    if (cli->connect_str) {
        const char *conflict = cli->server_str      ? "--server"
                               : cli->auth_key      ? "--auth-key"
                               : cli->pin           ? "--pin"
                               : cli->insecure >= 0 ? "--insecure"
                               : (cli->mode && strcmp(cli->mode, "server") == 0)
                                   ? "--mode server"
                                   : NULL;
        if (conflict) {
            fprintf(stderr, "error: --connect cannot be used with %s\n", conflict);
            return 1;
        }
        memset(&cli->link, 0, sizeof(cli->link));
        cli->link.struct_size = sizeof(cli->link);
        if (mqvpn_link_parse(cli->connect_str, &cli->link) != MQVPN_OK) {
            fprintf(stderr, "error: invalid connection link\n");
            return 1;
        }
        cli->mode = "client";
    }
    if (cli->pin) {
        uint8_t pin_raw[32];
        if (mqvpn_pin_decode(cli->pin, pin_raw) < 0) {
            fprintf(stderr, "error: invalid pin: expected 43 base64url characters\n");
            return 1;
        }
    }
    return -1;
}

/* The settings that run: each command-line option over its config-file key.
 * The strings point into argv, the cli_args, the file config or
 * control_addr_buf. */
struct eff_settings {
    char control_addr_buf[256];
    const char *control_addr; /* NULL = the control socket's default */
    int control_port;         /* 0 = no control API */
    const char *mode;         /* set by pick_mode() */
    const char *server;
    const char *tls_name;   /* NULL = verify the server address */
    const char *server_pin; /* NULL = no pin */
    const char *listen;
    const char *subnet;
    const char *subnet6; /* NULL = no IPv6 pool */
    const char *tun_name;
    const char *cert;
    const char *key;
    const char *auth_key; /* NULL = none */
    const char *user_names[MQVPN_CONFIG_MAX_USERS];
    const char *user_keys[MQVPN_CONFIG_MAX_USERS];
    const char *user_ips[MQVPN_CONFIG_MAX_USERS]; /* NULL = from the pool */
    int n_users;
    int insecure;
    int allow_client_sched;
    int request_server_sched;
    int max_clients;
    int reconnect;
    int kill_switch;
    int manage_routes;
    int tun_mtu;
    int path_mtu;
    int pmtud;
    uint64_t init_max_path_id;
    const char *path_ifaces[MQVPN_MAX_PATH_IFACES];
    int path_backup[MQVPN_MAX_PATH_IFACES];
    int n_paths;
    const char *dns_servers[4];
    int n_dns;
    const char *log_level_name;
    const char *scheduler_name;
    const char *cc_name;
    /* set by resolve_names() */
    mqvpn_log_level_t log_level;
    int scheduler; /* mqvpn_scheduler_t */
    int cc;        /* mqvpn_cc_t */
    int reinjection;
    uint16_t redundant_ports[MQVPN_REDUNDANT_MAX_PORTS];
    int n_redundant_ports;
};

/* Fills *eff from the command line and the config file. Returns -1 with the
 * reason in err when [Control] Listen is invalid. */
static int
merge_settings(const struct cli_args *cli, const mqvpn_file_config_t *f,
               struct eff_settings *eff, char *err, size_t errlen)
{
    *eff = (struct eff_settings){0};

    /* Resolve effective control endpoint (INI base + per-field CLI overrides).
     * Used by both --status and the server-mode listener. */
    if (mqvpn_resolve_control_endpoint(
            f->control_listen, cli->control_addr, cli->control_port,
            cli->control_port_set, eff->control_addr_buf, sizeof(eff->control_addr_buf),
            &eff->control_addr, &eff->control_port) < 0) {
        snprintf(err, errlen, "invalid [Control] Listen = '%s'", f->control_listen);
        return -1;
    }
    /* --control-addr without a port is a silent-disable trap: warn so admins
     * notice the missing --control-port / [Control] Listen. */
    if (eff->control_addr != NULL && eff->control_port == 0) {
        LOG_WRN("--control-addr ignored: no port configured (use --control-port "
                "or [Control] Listen)");
    }

    /* CLI overrides config file values */
    eff->tun_name = cli->tun_name ? cli->tun_name : f->tun_name;
    eff->log_level_name = cli->log_level_str ? cli->log_level_str : f->log_level;
    eff->scheduler_name = cli->scheduler_str ? cli->scheduler_str : f->scheduler;
    eff->cc_name = cli->cc_str ? cli->cc_str : f->cc;
    eff->init_max_path_id =
        cli->init_max_path_id_set ? cli->init_max_path_id : (uint64_t)f->init_max_path_id;
    eff->listen = cli->listen_str ? cli->listen_str : f->listen;
    eff->subnet = cli->subnet ? cli->subnet : f->subnet;
    eff->subnet6 = cli->subnet6 ? cli->subnet6 : (f->subnet6[0] ? f->subnet6 : NULL);
    eff->cert = cli->cert_file ? cli->cert_file : f->cert_file;
    eff->key = cli->key_file ? cli->key_file : f->key_file;
    eff->insecure = cli->insecure >= 0 ? cli->insecure : f->insecure;
    eff->allow_client_sched = cli->allow_client_sched >= 0 ? cli->allow_client_sched
                                                           : f->allow_client_scheduler;
    eff->request_server_sched = cli->request_server_sched >= 0
                                    ? cli->request_server_sched
                                    : f->request_server_scheduler;
    eff->max_clients = cli->max_clients >= 0 ? cli->max_clients : f->max_clients;
    eff->tun_mtu = cli->mtu >= 0 ? cli->mtu : f->tun_mtu;
    eff->path_mtu = cli->path_mtu >= 0 ? cli->path_mtu : f->path_mtu;
    eff->pmtud = cli->pmtud >= 0 ? cli->pmtud : f->pmtud;
    eff->reconnect = cli->no_reconnect ? 0 : f->reconnect;
    eff->kill_switch = cli->kill_switch >= 0 ? cli->kill_switch : f->kill_switch;
    eff->manage_routes = cli->manage_routes >= 0 ? cli->manage_routes : f->manage_routes;
    eff->tls_name = cli->tls_server_name    ? cli->tls_server_name
                    : f->tls_server_name[0] ? f->tls_server_name
                                            : NULL;
    eff->server_pin = cli->pin ? cli->pin : f->server_pin[0] ? f->server_pin : NULL;

    /* Auth key: CLI > config (use auth_key for client, server_auth_key for server) */
    eff->auth_key = cli->auth_key
                        ? cli->auth_key
                        : (f->server_auth_key[0] ? f->server_auth_key
                                                 : (f->auth_key[0] ? f->auth_key : NULL));

    if (cli->n_users > 0) {
        eff->n_users = cli->n_users;
        for (int i = 0; i < eff->n_users; i++) {
            eff->user_names[i] = cli->user_names[i];
            eff->user_keys[i] = cli->user_keys[i];
            eff->user_ips[i] = cli->user_ips[i][0] ? cli->user_ips[i] : NULL;
        }
    } else if (f->n_users > 0) {
        eff->n_users = f->n_users;
        for (int i = 0; i < eff->n_users; i++) {
            eff->user_names[i] = f->user_names[i];
            eff->user_keys[i] = f->user_keys[i];
            eff->user_ips[i] = f->user_ips[i][0] ? f->user_ips[i] : NULL;
        }
    }

    /* Server address: CLI > config */
    eff->server = cli->server_str ? cli->server_str : f->server_addr;

    /* Paths: CLI paths override config paths entirely */
    eff->n_paths = cli->n_paths;
    /* (void *): MSVC warns C4090 when an array of const char * converts to
     * void *, though no qualifier is dropped. */
    memcpy((void *)eff->path_ifaces, cli->path_ifaces, sizeof(eff->path_ifaces));
    memcpy(eff->path_backup, cli->path_backup, sizeof(eff->path_backup));
    if (eff->n_paths == 0 && f->n_paths > 0) {
        eff->n_paths = f->n_paths;
        for (int i = 0; i < eff->n_paths; i++) {
            eff->path_ifaces[i] = f->paths[i];
            eff->path_backup[i] = f->path_backup[i];
        }
    }

    /* DNS: CLI servers override config DNS entirely */
    eff->n_dns = cli->n_dns;
    memcpy((void *)eff->dns_servers, cli->dns_servers, sizeof(eff->dns_servers));
    if (eff->n_dns == 0 && f->n_dns > 0) {
        eff->n_dns = f->n_dns;
        for (int i = 0; i < eff->n_dns; i++) {
            eff->dns_servers[i] = f->dns_servers[i];
        }
    }
    return 0;
}

/* Determine mode: CLI > config file > error. Returns -1 after printing the
 * error. */
static int
pick_mode(const struct cli_args *cli, const mqvpn_file_config_t *f,
          struct eff_settings *eff)
{
    eff->mode = cli->mode;
    if (!eff->mode) {
        if (cli->config_path) {
            eff->mode = f->is_server ? "server" : "client";
            /* Client mode needs server address, unless it waits for one over
             * the management IPC */
            if (!f->is_server && !f->client_mgmt_persistent && eff->server[0] == '\0') {
                LOG_ERR("config has no [Server] Address and no --mode specified");
                usage(cli->prog);
                return -1;
            }
        } else {
            LOG_ERR("--mode is required");
            usage(cli->prog);
            return -1;
        }
    }
    return 0;
}

#if !defined(__APPLE__)
/* --show-link: print the link for this server's config and exit; the
 * server is not started. Returns the exit code. */
static int
show_server_link(const struct cli_args *cli, const struct eff_settings *eff)
{
    const char *link_key = eff->auth_key;
    if (cli->link_user) {
        link_key = NULL;
        for (int i = 0; i < eff->n_users; i++) {
            /* no break: a repeated name keeps its last key, as the server does */
            if (strcmp(eff->user_names[i], cli->link_user) == 0)
                link_key = eff->user_keys[i];
        }
        if (!link_key) {
            /* the name is not echoed: NAME:KEY typed here would leak the key */
            fprintf(stderr, "error: --link-user: no user with that name\n");
            return 1;
        }
    }
    if (!link_key || link_key[0] == '\0') {
        fprintf(stderr, "error: --show-link needs an auth key: set --auth-key or "
                        "[Auth] Key, or pick a user with --link-user NAME\n");
        return 1;
    }
    char bind_addr[256] = "0.0.0.0";
    int bind_port = 443;
    if (parse_host_port(eff->listen, bind_addr, sizeof(bind_addr), &bind_port, "listen") <
        0) {
        return 1;
    }
    return show_link_run(bind_addr, bind_port, eff->cert, link_key, cli->host_str,
                         stdout);
}
#endif

/* Turns the names in *eff into the library's values (the caller sets the log
 * level). Returns -1 with the reason in err for a scheduler or congestion
 * control this build cannot run, or (client) a bad RedundantPorts list. */
static int
resolve_names(const mqvpn_file_config_t *f, struct eff_settings *eff, char *err,
              size_t errlen)
{
    /* Set log level */
    eff->log_level = MQVPN_LOG_INFO;
    if (strcmp(eff->log_level_name, "debug") == 0)
        eff->log_level = MQVPN_LOG_DEBUG;
    else if (strcmp(eff->log_level_name, "info") == 0)
        eff->log_level = MQVPN_LOG_INFO;
    else if (strcmp(eff->log_level_name, "warn") == 0)
        eff->log_level = MQVPN_LOG_WARN;
    else if (strcmp(eff->log_level_name, "error") == 0)
        eff->log_level = MQVPN_LOG_ERROR;

    /* Parse scheduler. Name lookup is the shared table (mqvpn_sched_names.h);
     * the backup_fec build-flag gate stays here — it's a CLI-surface-only
     * policy, not a table fact (mqvpn_config.c's JSON path accepts
     * "backup_fec" unconditionally; see that file's parse_scheduler_name). */
    int sched_lookup = mqvpn_sched_from_name(eff->scheduler_name);
    if (sched_lookup < 0) {
        snprintf(err, errlen,
                 "--scheduler must be 'minrtt', 'wlb', 'wlb_udp_pin', 'failover', or "
                 "'backup_fec'");
        return -1;
    }
    eff->scheduler = sched_lookup;
    if (eff->scheduler == MQVPN_SCHED_BACKUP_FEC) {
#if !(defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_XOR))
        snprintf(err, errlen,
                 "--scheduler 'backup_fec' requires rebuild with -DXQC_ENABLE_FEC=ON "
                 "-DXQC_ENABLE_XOR=ON in xquic");
        return -1;
#endif
    }

    /* Parse congestion control. Same shared-table + site-gate split. */
    int cc_lookup = mqvpn_cc_from_name(eff->cc_name);
    if (cc_lookup < 0) {
        snprintf(err, errlen, "--cc must be 'bbr2', 'bbr', 'cubic', or 'none'");
        return -1;
    }
    eff->cc = cc_lookup;
    if (eff->cc == MQVPN_CC_NONE) {
#ifndef XQC_ENABLE_UNLIMITED
        snprintf(err, errlen,
                 "--cc 'none' requires rebuild with -DXQC_ENABLE_UNLIMITED=ON in xquic");
        return -1;
#endif
    }

    /* Parse reinjection mode. No CLI flag (config file/JSON only — YAGNI).
     * Name lookup is the shared table (mqvpn_sched_names.h). Unlike the
     * scheduler/cc CLI gates above, an unrecognized value here is a WARN +
     * fallback to "off", not a fatal error: mqvpn_config.c's JSON surface is
     * the hard-error surface for this key (see that file's parse_reinj_name
     * call site). */
    int reinj_lookup = mqvpn_reinj_from_name(f->reinjection);
    eff->reinjection = MQVPN_REINJ_OFF;
    if (reinj_lookup < 0) {
        LOG_WRN("[Multipath] Reinjection '%s' not recognized "
                "(expected 'off', 'deadline', or 'idle'); using 'off'",
                f->reinjection);
    } else {
        eff->reinjection = reinj_lookup;
    }

    /* Redundant mode: a bad RedundantPorts list is fatal only when the mode is
     * on; it never degrades to "all UDP". */
    if (f->redundant && strcmp(eff->mode, "client") == 0) {
        eff->n_redundant_ports =
            f->redundant_ports_err
                ? -1
                : mqvpn_redundant_parse_ports(f->redundant_ports, eff->redundant_ports,
                                              MQVPN_REDUNDANT_MAX_PORTS);
        if (eff->n_redundant_ports < 0) {
            snprintf(err, errlen,
                     "[Multipath] RedundantPorts '%s' is not a comma-separated list of "
                     "up to 16 ports (1-65535)",
                     f->redundant_ports);
            return -1;
        }
    }
    return 0;
}

/* The cfg the client platform runs: the merged settings and the keys only the
 * config file sets, with the server address already parsed. Warns about
 * backup paths that will not act as backups. tests/test_cli_cfg.c checks that
 * every config key reaches this cfg or the server's. */
static void
build_client_cfg(const mqvpn_file_config_t *f, const struct eff_settings *eff,
                 const char *host, int port, mqvpn_client_cfg_t *cfg)
{
    *cfg = (mqvpn_client_cfg_t){
        .client_mgmt_enabled = f->client_mgmt_enabled,
        .client_mgmt_persistent = f->client_mgmt_persistent,
        .client_mgmt_endpoint = f->client_mgmt_endpoint,
        .client_mgmt_socket_mode = f->client_mgmt_socket_mode,
        .client_mgmt_socket_group = f->client_mgmt_socket_group,
        .server_addr = host,
        .server_port = port,
        .tls_server_name = eff->tls_name,
        .tun_name = eff->tun_name,
        .insecure = eff->insecure,
        .server_pin = eff->server_pin,
        .log_level = eff->log_level,
        .n_paths = eff->n_paths,
        .scheduler = eff->scheduler,
        .request_server_scheduler = eff->request_server_sched,
        .auth_key = eff->auth_key,
        .n_dns = eff->n_dns,
        .reconnect = eff->reconnect,
        .reconnect_interval = f->reconnect_interval,
        .kill_switch = eff->kill_switch,
        .manage_routes = eff->manage_routes,
        .init_max_path_id = eff->init_max_path_id,
        .bbr2_fast_convergence = f->bbr2_fast_convergence,
        .bbr2_rttvar_compensation = f->bbr2_rttvar_compensation,
        .tun_mtu = eff->tun_mtu,
        .path_mtu = eff->path_mtu,
        .pmtud = eff->pmtud,
        .cc = eff->cc,
        .reinjection = eff->reinjection,
        .reinj_srtt_factor_pct = f->reinjection_srtt_factor_pct,
        .reinj_hard_deadline_ms = f->reinjection_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = f->reinjection_deadline_lower_bound_ms,
        .redundant = f->redundant,
        .redundant_dedup = f->redundant_dedup,
        .n_redundant_ports = eff->n_redundant_ports,
        /* INI [Reorder]/[ReorderRule]; always valid (mqvpn_config_defaults
         * seeds mode OFF even with no [Reorder] section). No CLI flags in v1. */
        .reorder = f->reorder,
        /* INI [Hybrid]; always valid (mqvpn_config_defaults seeds the
         * disabled defaults even with no [Hybrid] section). */
        .hybrid = f->hybrid,
        /* [Advanced]; 0 = off. Client-only (server path never reads it). */
        .recv_rate_limit = f->recv_rate_limit,
        /* [Advanced] UdpGso; default 1. Applies to client and server. */
        .udp_gso = f->udp_gso,
        /* [Advanced] UdpGro; default 1. Applies to client and server. */
        .udp_gro = f->udp_gro,
        /* [Advanced] TunOffload / TunGro; default 1. Linux only. */
        .tun_offload = f->tun_offload,
        .tun_gro = f->tun_gro,
    };
    memcpy(cfg->redundant_ports, eff->redundant_ports,
           (size_t)eff->n_redundant_ports * sizeof(eff->redundant_ports[0]));
    /* Backup paths: with no path marked, every path but the first is
     * one under the schedulers that use them, so a path keeps its role
     * when it is dropped and added again. */
    int sched_backup = eff->scheduler == MQVPN_SCHED_FAILOVER ||
                       eff->scheduler == MQVPN_SCHED_BACKUP_FEC;
    int n_backup = 0;
    for (int i = 0; i < eff->n_paths; i++)
        n_backup += eff->path_backup[i];
    if (n_backup && !sched_backup)
        LOG_WRN("backup paths have no effect with --scheduler %s; "
                "they are used like any other path",
                mqvpn_sched_to_name((mqvpn_scheduler_t)eff->scheduler));
    if (n_backup && n_backup == eff->n_paths)
        LOG_WRN("every path is a backup path; they are used "
                "together");
    for (int i = 0; i < eff->n_paths; i++) {
        cfg->path_ifaces[i] = eff->path_ifaces[i];
        cfg->path_backup[i] = sched_backup && (n_backup ? eff->path_backup[i] : i > 0);
    }
    for (int i = 0; i < eff->n_dns; i++) {
        cfg->dns_servers[i] = eff->dns_servers[i];
    }
}

/* The checks run_client() makes before it builds the cfg. from_link: the
 * address comes from a connection link. Fills host and *port when there is a
 * server. Returns -1 with the reason in err. */
static int
check_client_settings(const mqvpn_file_config_t *f, const struct eff_settings *eff,
                      int from_link, char *host, size_t host_len, int *port, char *err,
                      size_t errlen)
{
    if (f->client_mgmt_persistent && !f->client_mgmt_enabled) {
        snprintf(err, errlen, "Persistent requires [ClientManagement] Enabled");
        return -1;
    }
    int have_server = eff->server && eff->server[0] != '\0';
    if (!from_link) { /* the link supplies the address itself */
        if (!have_server && !f->client_mgmt_persistent) {
            snprintf(err, errlen, "--server is required for client mode");
            return -1;
        }
        /* A persistent client with no server is given one over the IPC. */
        if (have_server && host_port_or_err(eff->server, host, host_len, port, "server",
                                            err, errlen) < 0) {
            return -1;
        }
    }

    /* The library lets insecure win over the pin; refuse the combination so a
     * pinned config is never silently unchecked. A link forces insecure off. */
    if (!from_link && eff->insecure && eff->server_pin) {
        snprintf(err, errlen,
                 "a server pin cannot be used with insecure mode: remove --insecure / "
                 "Insecure, or remove the pin");
        return -1;
    }
    for (int i = 0; i < eff->n_dns; i++) {
        if (!mqvpn_config_dns_server_ok(eff->dns_servers[i])) {
            snprintf(err, errlen, "invalid DNS server %d: use an IPv4 or IPv6 address",
                     i + 1);
            return -1;
        }
    }
#ifdef _WIN32
    if (eff->tun_name && !mqvpn_config_win_tun_name_ok(eff->tun_name)) {
        snprintf(err, errlen, "the TUN name cannot contain '\"' on Windows");
        return -1;
    }
    /* The name is under MQVPN_CONFIG_IFNAME_MAX bytes and UTF-8 never has fewer
     * bytes than UTF-16 units, so only invalid UTF-8 (an INI file saved in the
     * code page; JSON is checked by the parser) fails to convert here. */
    wchar_t wtun[MQVPN_CONFIG_IFNAME_MAX];
    if (eff->tun_name) {
        if (mgmt_win_utf8_to_wide(eff->tun_name, wtun, sizeof(wtun) / sizeof(wtun[0])) <
            0) {
            snprintf(err, errlen,
                     "the TUN name is not valid UTF-8: save the configuration file as "
                     "UTF-8");
            return -1;
        }
        if (wcslen(wtun) >= MAX_ADAPTER_NAME) {
            snprintf(err, errlen,
                     "the TUN name cannot be longer than %d characters on Windows",
                     MAX_ADAPTER_NAME - 1);
            return -1;
        }
    }
#endif
    return 0;
}

/* A session config with no path fails on Windows (no default interface there);
 * session.connect refuses it at the reply. paths_required: 1 on Windows. */
#ifdef _WIN32
#  define SESSION_PATHS_REQUIRED 1
#else
#  define SESSION_PATHS_REQUIRED 0
#endif
static int
check_session_paths(const struct eff_settings *eff, int paths_required, char *err,
                    size_t errlen)
{
    if (paths_required && eff->n_paths == 0) {
        snprintf(err, errlen,
                 "paths is required on Windows: name at least one adapter by its "
                 "FriendlyName (Get-NetAdapter lists them)");
        return -1;
    }
    return 0;
}

/* One session's settings and everything they point into, in one block. cfg
 * comes first: release() frees the block through it. */
struct session_cfg {
    mqvpn_client_cfg_t cfg;
    mqvpn_file_config_t f;
    struct eff_settings eff;
    char host[256];
};

/* The log sink while the config loader runs: the first error line is kept,
 * every other line goes on to the previous sink. File-scope, and the sink
 * ignores its ctx: a thread that logs while the sink is swapped may pair the
 * sink with a stale ctx, or call it after the swap back. */
static struct {
    char first_error[512];
    int got;
    mqvpn_log_fn old_fn;
    void *old_ctx;
} g_capture;

static void
capture_first_error(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)ctx;
    if (level == MQVPN_LOG_ERROR && !g_capture.got) {
        snprintf(g_capture.first_error, sizeof(g_capture.first_error), "%s", msg);
        g_capture.got = 1;
    } else if (g_capture.old_fn) {
        g_capture.old_fn(level, msg, g_capture.old_ctx);
    } else {
        mqvpn_log_stderr(level, msg);
    }
}

/* from_json of k_cfg_source: the steps main() takes for a JSON --config file
 * in client mode, with an empty command line. The client_mgmt_* and log_level
 * values come from startup. */
static int
client_cfg_from_json(const char *json_text, const mqvpn_client_cfg_t *startup,
                     mqvpn_client_cfg_t **out, char *err, size_t errlen)
{
    *out = NULL;
    err[0] = '\0';
    struct session_cfg *s = calloc(1, sizeof(*s));
    if (!s) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    mqvpn_config_defaults(&s->f);

    /* The loader refuses a key of the wrong type, so it must not see the keys
     * startup decides. Text that is not a JSON object goes to the loader as it
     * is, for the loader to report. */
    yyjson_doc *doc = yyjson_read(json_text, strlen(json_text), 0);
    char *stripped = NULL;
    int rc = 0;
    if (yyjson_is_obj(yyjson_doc_get_root(doc))) {
        yyjson_mut_doc *m = yyjson_doc_mut_copy(doc, NULL);
        yyjson_mut_obj_iter it = yyjson_mut_obj_iter_with(yyjson_mut_doc_get_root(m));
        yyjson_mut_val *k;
        while ((k = yyjson_mut_obj_iter_next(&it)) != NULL) {
            const char *name = yyjson_mut_get_str(k);
            if (strncmp(name, "client_mgmt_", strlen("client_mgmt_")) == 0 ||
                strcmp(name, "log_level") == 0)
                yyjson_mut_obj_iter_remove(&it);
        }
        stripped = m ? yyjson_mut_write(m, 0, NULL) : NULL;
        yyjson_mut_doc_free(m);
        if (!stripped) {
            snprintf(err, errlen, "out of memory");
            rc = -1;
        }
    }

    if (rc == 0) {
        g_capture.got = 0;
        mqvpn_log_swap_sink(capture_first_error, NULL, &g_capture.old_fn,
                            &g_capture.old_ctx);
        rc = mqvpn_config_load_json_filecfg(&s->f, stripped ? stripped : json_text);
        mqvpn_log_swap_sink(g_capture.old_fn, g_capture.old_ctx, NULL, NULL);
        if (rc < 0)
            snprintf(err, errlen, "%s",
                     g_capture.got ? g_capture.first_error : "invalid config");
    }
    free(stripped);
    if (rc == 0 && s->f.is_server) {
        snprintf(err, errlen,
                 "a session takes a client config, not a server one "
                 "(\"mode\": \"server\" or \"listen\")");
        rc = -1;
    }
    yyjson_doc_free(doc);

    int port = 0;
    if (rc == 0) {
        struct cli_args cli;
        cli_args_init(&cli);
        rc = merge_settings(&cli, &s->f, &s->eff, err, errlen);
    }
    if (rc == 0) {
        s->eff.mode = "client"; /* pick_mode() sets it at startup */
        rc = resolve_names(&s->f, &s->eff, err, errlen);
    }
    if (rc == 0)
        rc = check_client_settings(&s->f, &s->eff, 0, s->host, sizeof(s->host), &port,
                                   err, errlen);
    if (rc == 0) rc = check_session_paths(&s->eff, SESSION_PATHS_REQUIRED, err, errlen);
    if (rc < 0) {
        free(s);
        return -1;
    }
    build_client_cfg(&s->f, &s->eff, s->host, port, &s->cfg);
    s->cfg.client_mgmt_enabled = startup->client_mgmt_enabled;
    s->cfg.client_mgmt_persistent = startup->client_mgmt_persistent;
    s->cfg.client_mgmt_endpoint = startup->client_mgmt_endpoint;
    s->cfg.client_mgmt_socket_mode = startup->client_mgmt_socket_mode;
    s->cfg.client_mgmt_socket_group = startup->client_mgmt_socket_group;
    s->cfg.log_level = startup->log_level;
    *out = &s->cfg;
    return 0;
}

static void
client_cfg_release(mqvpn_client_cfg_t *cfg)
{
    free(cfg); /* the first member of its struct session_cfg */
}

static const mqvpn_client_cfg_source_t k_cfg_source = {client_cfg_from_json,
                                                       client_cfg_release};

/* Checks the client settings and runs the client. Returns the exit code. */
static int
run_client(const struct cli_args *cli, const mqvpn_file_config_t *f,
           const struct eff_settings *eff)
{
    char host[256] = "";
    int port = 0;
    char err[512];
    if (check_client_settings(f, eff, cli->connect_str != NULL, host, sizeof(host), &port,
                              err, sizeof(err)) < 0) {
        LOG_ERR("%s", err);
        return 1;
    }

    if (eff->insecure && !cli->connect_str) {
        LOG_WRN("--insecure: accepting untrusted certificates");
    }

    mqvpn_client_cfg_t cfg;
    build_client_cfg(f, eff, host, port, &cfg);
    if (cli->connect_str) cli_connect_apply(&cfg, &cli->link, cli->tls_server_name);
#ifdef _WIN32
    if (cli->service) return win_platform_run_service(&cfg, &k_cfg_source);
    return win_platform_run_client(&cfg, &k_cfg_source);
#elif defined(__APPLE__)
    return darwin_platform_run_client(&cfg, &k_cfg_source);
#else
    return linux_platform_run_client(&cfg, &k_cfg_source);
#endif
}

/* The cfg the server platform runs: the merged settings and the keys only
 * the config file sets, with the listen address already parsed.
 * tests/test_cli_cfg.c checks that every config key reaches this cfg or the
 * client's. */
static void
build_server_cfg(const mqvpn_file_config_t *f, const struct eff_settings *eff,
                 const char *bind_addr, int bind_port, mqvpn_server_cfg_t *cfg)
{
    *cfg = (mqvpn_server_cfg_t){
        .listen_addr = bind_addr,
        .listen_port = bind_port,
        .subnet = eff->subnet,
        .subnet6 = eff->subnet6,
        .tun_name = eff->tun_name,
        .cert_file = eff->cert,
        .key_file = eff->key,
        .log_level = eff->log_level,
        .scheduler = eff->scheduler,
        .allow_client_scheduler = eff->allow_client_sched,
        .auth_key = eff->auth_key,
        .n_users = eff->n_users,
        .max_clients = eff->max_clients,
        .control_addr = eff->control_addr,
        .control_port = eff->control_port,
        .init_max_path_id = eff->init_max_path_id,
        .bbr2_fast_convergence = f->bbr2_fast_convergence,
        .bbr2_rttvar_compensation = f->bbr2_rttvar_compensation,
        .tun_mtu = eff->tun_mtu,
        .path_mtu = eff->path_mtu,
        .pmtud = eff->pmtud,
        .cc = eff->cc,
        .reinjection = eff->reinjection,
        .reinj_srtt_factor_pct = f->reinjection_srtt_factor_pct,
        .reinj_hard_deadline_ms = f->reinjection_hard_deadline_ms,
        .reinj_deadline_lower_bound_ms = f->reinjection_deadline_lower_bound_ms,
        .redundant_dedup = f->redundant_dedup,
        /* INI [Reorder]/[ReorderRule]; always valid (mqvpn_config_defaults
         * seeds mode OFF even with no [Reorder] section). No CLI flags in v1. */
        .reorder = f->reorder,
        /* INI [Hybrid]; always valid (mqvpn_config_defaults seeds the
         * disabled defaults even with no [Hybrid] section). */
        .hybrid = f->hybrid,
        /* [Advanced] UdpGso; default 1. Applies to client and server. */
        .udp_gso = f->udp_gso,
        /* [Advanced] UdpGro; default 1. Applies to client and server. */
        .udp_gro = f->udp_gro,
        /* [Advanced] TunOffload / TunGro; default 1. Linux only. */
        .tun_offload = f->tun_offload,
        .tun_gro = f->tun_gro,
    };
    for (int i = 0; i < eff->n_users; i++) {
        cfg->user_names[i] = eff->user_names[i];
        cfg->user_keys[i] = eff->user_keys[i];
        cfg->user_ips[i] = eff->user_ips[i];
    }
}

/* Checks the server settings and runs the server. Returns the exit code. */
static int
run_server(const mqvpn_file_config_t *f, const struct eff_settings *eff)
{
    if ((!eff->auth_key || eff->auth_key[0] == '\0') && eff->n_users == 0) {
        LOG_ERR("auth is required for server mode (--auth-key or --user)\n"
                "  generate one with: mqvpn --genkey");
        return 1;
    }

    char bind_addr[256] = "0.0.0.0";
    int bind_port = 443;
    if (parse_host_port(eff->listen, bind_addr, sizeof(bind_addr), &bind_port, "listen") <
        0) {
        return 1;
    }

    mqvpn_server_cfg_t cfg;
    build_server_cfg(f, eff, bind_addr, bind_port, &cfg);
#ifdef _WIN32
    return win_platform_run_server(&cfg);
#elif defined(__APPLE__)
    LOG_ERR("server mode is not supported on macOS yet");
    return 1;
#else
    return linux_platform_run_server(&cfg);
#endif
}

static int
run(int argc, char *argv[])
{
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "error: WSAStartup failed\n");
        return 1;
    }
#endif

    struct cli_args cli;
    int rc = parse_args(argc, argv, &cli);
    if (rc >= 0) return rc;

    /* The log file opens before anything else logs. A service has no stderr,
     * so it logs to a file by default. */
    const char *log_path = cli.log_file;
#ifdef _WIN32
    char svc_log[512];
    if (!log_path && cli.service) {
        char why[256];
        if (win_service_log_path(svc_log, sizeof(svc_log), why, sizeof(why)) < 0) {
            fprintf(stderr, "error: %s\n", why);
            return 1;
        }
        log_path = svc_log;
    }
#endif
    if (log_path && mqvpn_log_file_open(log_path, MQVPN_LOG_FILE_MAX_BYTES) < 0) {
        fprintf(stderr, "error: cannot open the log file %s\n", log_path);
        return 1;
    }

    /* --genkey: generate PSK and exit */
    if (cli.genkey) {
        return mqvpn_auth_genkey() < 0 ? 1 : 0;
    }

    /* Load config file (if given), then apply CLI overrides.
     * Hoisted above --status so [Control] Listen in the INI/JSON config
     * can satisfy --status without requiring --control-port on the CLI. */
    mqvpn_file_config_t file_cfg;
    mqvpn_config_defaults(&file_cfg);

    if (cli.config_path) {
        if (mqvpn_config_load(&file_cfg, cli.config_path) < 0) {
            return 1;
        }
    }

    char err[512];
    struct eff_settings eff;
    if (merge_settings(&cli, &file_cfg, &eff, err, sizeof(err)) < 0) {
        LOG_ERR("%s", err);
        return 1;
    }

#ifndef _WIN32
    /* --status: query control API and exit */
    if (cli.status_mode) {
        if (eff.control_port <= 0) {
            fprintf(stderr, "error: --status requires --control-port or "
                            "[Control] Listen in config\n");
            return 1;
        }
        return run_status(eff.control_addr, eff.control_port);
    }
#endif

    if (pick_mode(&cli, &file_cfg, &eff) < 0) return 1;

#if !defined(__APPLE__)
    if (cli.show_link) return show_server_link(&cli, &eff);
#endif

    if (resolve_names(&file_cfg, &eff, err, sizeof(err)) < 0) {
        LOG_ERR("%s", err);
        return 1;
    }
    mqvpn_log_set_level(eff.log_level);

    if (strcmp(eff.mode, "client") == 0) return run_client(&cli, &file_cfg, &eff);
    if (strcmp(eff.mode, "server") == 0) return run_server(&file_cfg, &eff);
    LOG_ERR("--mode must be 'client' or 'server'");
    return 1;
}

int
main(int argc, char *argv[])
{
#ifdef _WIN32
    /* log lines are UTF-8, adapter names included */
    UINT old_cp = GetConsoleOutputCP();
    if (old_cp != 0 && old_cp != CP_UTF8) SetConsoleOutputCP(CP_UTF8);
    int rc = run(argc, argv);
    if (old_cp != 0) SetConsoleOutputCP(old_cp);
    return rc;
#else
    return run(argc, argv);
#endif
}
