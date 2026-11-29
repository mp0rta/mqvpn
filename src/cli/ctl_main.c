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

/* argv and getenv are in the ANSI code page; the endpoint code takes UTF-8. */
static int
acp_to_utf8(const char *in, char *out, size_t out_len)
{
    wchar_t w[CMP_ENDPOINT_MAX * 2];
    int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, in, -1, w,
                                (int)(sizeof(w) / sizeof(w[0])));
    if (n <= 0) return -1;
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)out_len, NULL, NULL) > 0 ? 0
                                                                                     : -1;
}
#endif

static void
usage(FILE *f)
{
    fprintf(f, "Usage: mqvpnctl [--endpoint EP] [--timeout SEC] [--json] <command>\n"
               "\n"
               "Commands:\n"
               "  version    show the mqvpnctl and client endpoint versions\n"
               "\n"
               "Options:\n"
               "  --endpoint EP   management socket (default: $MQVPN_CLIENT_ENDPOINT or "
               "the OS default)\n"
               "  --timeout SEC   overall wait per step, 1-3600 seconds\n"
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

int
main(int argc, char **argv)
{
    ctl_opts_t o = {0};
    const char *cmd = NULL;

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
        } else if (a[0] == '-' || cmd) {
            usage(stderr);
            return 2;
        } else {
            cmd = a;
        }
    }
    if (!cmd || strcmp(cmd, "version") != 0) {
        usage(stderr);
        return 2;
    }

    char ep[CMP_ENDPOINT_MAX];
    if (!o.endpoint) o.endpoint = getenv("MQVPN_CLIENT_ENDPOINT");
#ifdef _WIN32
    char ep_utf8[CMP_ENDPOINT_MAX * 3];
    if (o.endpoint && o.endpoint[0]) {
        if (acp_to_utf8(o.endpoint, ep_utf8, sizeof(ep_utf8)) != 0) {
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
    return finish(ctl_cmd_version(&o));
}
