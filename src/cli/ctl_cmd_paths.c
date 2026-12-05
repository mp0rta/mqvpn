// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int
print_out(const ctl_opts_t *o, yyjson_val *v, int table)
{
    int rc = 0;
    if (o->json) {
        rc = ctl_print_result_json(v);
        if (rc) ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    } else if (table) {
        ctl_print_path_table(v);
    } else {
        ctl_print_kv(v, "");
    }
    return rc;
}

/* The whole of s as a decimal integer. */
static int
parse_handle(const char *s, long long *out)
{
    char *end;
    if (!*s) return 0;
    for (const char *c = s; *c; c++)
        if (!isdigit((unsigned char)*c)) return 0;
    errno = 0;
    *out = strtoll(s, &end, 10);
    return *s && !*end && !errno;
}

static int
show(const ctl_opts_t *o, const char *arg)
{
#ifdef _WIN32
    /* argv is in the ANSI code page, the endpoint's names are UTF-8; a name that does
     * not convert becomes "", which matches nothing */
    char arg_utf8[CTL_ACP_UTF8_MAX];
    if (ctl_acp_to_utf8(arg, arg_utf8, sizeof(arg_utf8)) != 0) arg_utf8[0] = '\0';
    arg = arg_utf8;
#endif
    long long h;
    ctl_reply_t r;
    int rc = ctl_oneshot(o, "path.list", NULL, NULL, &r);
    if (rc != 0) return rc;
    yyjson_val *pick = NULL, *p;
    size_t idx, max;
    yyjson_val *paths = yyjson_obj_get(r.result, "paths");
    /* a number is a handle first; only when no path has it is it an interface name */
    int is_handle = parse_handle(arg, &h);
    if (is_handle) {
        yyjson_arr_foreach(paths, idx, max, p)
        {
            yyjson_val *hv = yyjson_obj_get(p, "handle");
            if (yyjson_is_int(hv) && yyjson_get_sint(hv) == h) {
                pick = p;
                break;
            }
        }
    }
    /* first non-closed match, else the first match; "" is no path's identity (a path
     * whose interface is unknown reports "") */
    if (!pick && *arg) {
        yyjson_arr_foreach(paths, idx, max, p)
        {
            const char *name = yyjson_get_str(yyjson_obj_get(p, "interface"));
            if (!name || strcmp(name, arg) != 0) continue;
            if (!pick) pick = p;
            if (!yyjson_equals_str(yyjson_obj_get(p, "state"), "closed")) {
                pick = p;
                break;
            }
        }
    }
    if (!pick) {
        char msg[160];
        /* cut on a character boundary: a split character cannot be serialised */
        int cut = (int)strnlen(arg, 100);
        while (cut > 0 && ((unsigned char)arg[cut] & 0xC0) == 0x80)
            cut--;
        if (is_handle)
            snprintf(msg, sizeof(msg), "path %.*s not found", cut, arg);
        else
            snprintf(msg, sizeof(msg), "path \"%.*s\" not found", cut, arg);
        /* synthesized the way the endpoint's PATH_NOT_FOUND reply looks */
        ctl_emit_error(o, CMP_E_PATH_NOT_FOUND, msg, NULL);
        rc = ctl_exit_code_for(CTL_RPC_E_REMOTE, 0, CMP_E_PATH_NOT_FOUND);
    } else {
        rc = print_out(o, pick, 0);
    }
    ctl_reply_free(&r);
    return rc;
}

int
ctl_cmd_paths(const ctl_opts_t *o, int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[0], "show") == 0)
        return argv[1][0] == '-' ? -1 : show(o, argv[1]);
    if (argc != 0) return -1;
    ctl_reply_t r;
    int rc = ctl_oneshot(o, "path.list", NULL, NULL, &r);
    if (rc != 0) return rc;
    if (o->json) {
        rc = print_out(o, r.result, 0);
    } else {
        ctl_print_path_table(yyjson_obj_get(r.result, "paths"));
    }
    ctl_reply_free(&r);
    return rc;
}
