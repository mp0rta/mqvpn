// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_endpoint.h"
#include "cmp_error.h"
#include "ctl_sock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <windows.h>

int
ctl_acp_to_utf8(const char *in, char *out, size_t out_len)
{
    wchar_t w[CMP_ENDPOINT_MAX * 2];
    int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, in, -1, w,
                                (int)(sizeof(w) / sizeof(w[0])));
    if (n <= 0) return -1;
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)out_len, NULL, NULL) > 0 ? 0
                                                                                     : -1;
}
#endif

static const ctl_command_t commands[] = {
    {"version", ctl_cmd_version, "show the mqvpnctl and client endpoint versions"},
    {"status", ctl_cmd_status,
     "show the state and paths; --watch [--interval S] repeats"},
    {"paths", ctl_cmd_paths, "list paths; \"paths show HANDLE|IFACE\" shows one"},
    {"stats", ctl_cmd_stats, "show traffic counters; \"stats reorder|hybrid\" for more"},
    {"events", ctl_cmd_events, "list events; --since N, --type PATTERN, --follow"},
    {"connect", ctl_cmd_connect, "start a session and wait; --config FILE, --no-wait"},
    {"disconnect", ctl_cmd_disconnect, "stop the session"},
    {"reconnect", ctl_cmd_reconnect, "restart the session and wait; --no-wait"},
};

static void
usage(FILE *f)
{
    fprintf(f, "Usage: mqvpnctl [--endpoint EP] [--timeout SEC] [--json] <command>\n"
               "\n"
               "Commands:\n");
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
        fprintf(f, "  %-10s %s\n", commands[i].name, commands[i].help);
    fprintf(f, "\n"
               "Options:\n"
               "  --endpoint EP   management socket (default: $MQVPN_CLIENT_ENDPOINT or "
               "the OS default)\n"
               "  --timeout SEC   time limit per step, 1-3600 seconds\n"
               "                  (connect and reconnect: for the whole wait)\n"
               "  --json          machine-readable output\n"
               "  -h, --help      show this help\n");
}

/* The exit code, or 1 when the output did not reach stdout. */
static int
finish(int rc)
{
    if (fflush(stdout) == 0 && !ferror(stdout)) return rc;
    fprintf(stderr, "mqvpnctl: cannot write output\n");
    return rc ? rc : 1;
}

static int
parse_timeout(const char *s)
{
    char *end;
    long v = strtol(s, &end, 10);
    return (*s && !*end && v >= 1 && v <= 3600) ? (int)v : -1;
}

static int
run(int argc, char **argv)
{
    ctl_opts_t o = {0};
    const ctl_command_t *cmd = NULL;
    int npos = 0;
    char **pos = argv; /* positionals are compacted into argv in place */

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(stdout);
            return finish(0);
        } else if (strcmp(a, "--json") == 0) {
            o.json = 1;
        } else if (strcmp(a, "--endpoint") == 0 || strcmp(a, "--timeout") == 0) {
            if (i + 1 >= argc) {
                usage(stderr);
                return 2;
            }
            const char *v = argv[++i];
            if (a[2] == 'e') {
                o.endpoint = v;
            } else if ((o.timeout_ms_override = parse_timeout(v)) < 0) {
                usage(stderr);
                return 2;
            } else {
                o.timeout_ms_override *= 1000;
            }
        } else if (a[0] == '-' && npos == 0) { /* after the command: its own option */
            usage(stderr);
            return 2;
        } else {
            pos[npos++] = argv[i];
        }
    }
    for (size_t i = 0; npos > 0 && i < sizeof(commands) / sizeof(commands[0]); i++)
        if (strcmp(pos[0], commands[i].name) == 0) cmd = &commands[i];
    if (!cmd) {
        usage(stderr);
        return 2;
    }

    char ep[CMP_ENDPOINT_MAX];
    if (!o.endpoint) o.endpoint = getenv("MQVPN_CLIENT_ENDPOINT");
#ifdef _WIN32
    char ep_utf8[CTL_ACP_UTF8_MAX];
    if (o.endpoint && o.endpoint[0]) {
        if (ctl_acp_to_utf8(o.endpoint, ep_utf8, sizeof(ep_utf8)) != 0) {
            ctl_emit_error(&o, CMP_E_INVALID_PARAMS,
                           "endpoint path is not valid in the console code page", NULL);
            return finish(2);
        }
        o.endpoint = ep_utf8;
    }
#endif
    if (cmp_endpoint_resolve(o.endpoint, ep, sizeof(ep)) != 0) {
        ctl_emit_error(&o, CMP_E_INVALID_PARAMS, "endpoint path too long", NULL);
        return finish(2);
    }
    if (strlen(ep) > ctl_sock_max_path()) {
        ctl_emit_error(&o, CMP_E_INVALID_PARAMS, "endpoint path too long for AF_UNIX",
                       NULL);
        return finish(2);
    }
    o.endpoint = ep;
    int rc = cmd->fn(&o, npos - 1, pos + 1);
    if (rc < 0) { /* the command rejected its arguments */
        usage(stderr);
        return 2;
    }
    return finish(rc);
}

int
main(int argc, char **argv)
{
#ifdef _WIN32
    /* text output is UTF-8; --json bytes are unaffected */
    UINT old_cp = GetConsoleOutputCP();
    if (old_cp != 0 && old_cp != CP_UTF8) SetConsoleOutputCP(CP_UTF8);
    int rc = run(argc, argv);
    if (old_cp != 0) SetConsoleOutputCP(old_cp);
    return rc;
#else
    return run(argc, argv);
#endif
}
