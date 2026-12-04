// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* "-" for null or a missing key. */
static const char *
str_or_dash(yyjson_val *obj, const char *key)
{
    const char *s = yyjson_get_str(yyjson_obj_get(obj, key));
    return s ? s : "-";
}

/* The same HANDLE / IFACE / STATE / RTT / RX / TX table for status and paths. */
void
ctl_print_path_table(yyjson_val *paths)
{
    size_t idx, max;
    yyjson_val *p;
    printf("%-8s %-16s %-10s %-10s %-14s %s\n", "HANDLE", "IFACE", "STATE", "RTT", "RX",
           "TX");
    yyjson_arr_foreach(paths, idx, max, p)
    {
        char handle[24] = "-", rtt[24] = "-", rx[24] = "-", tx[24] = "-";
        yyjson_val *v = yyjson_obj_get(p, "handle");
        if (yyjson_is_int(v))
            snprintf(handle, sizeof(handle), "%" PRId64, yyjson_get_sint(v));
        v = yyjson_obj_get(p, "srtt_ms");
        if (yyjson_is_num(v)) snprintf(rtt, sizeof(rtt), "%.2f ms", yyjson_get_num(v));
        v = yyjson_obj_get(p, "rx_bytes");
        if (yyjson_is_uint(v)) snprintf(rx, sizeof(rx), "%" PRIu64, yyjson_get_uint(v));
        v = yyjson_obj_get(p, "tx_bytes");
        if (yyjson_is_uint(v)) snprintf(tx, sizeof(tx), "%" PRIu64, yyjson_get_uint(v));
        printf("%-8s %-16s %-10s %-10s %-14s %s\n", handle, str_or_dash(p, "interface"),
               str_or_dash(p, "state"), rtt, rx, tx);
    }
}

static void
print_text(yyjson_val *r)
{
    yyjson_val *sess = yyjson_obj_get(r, "session");
    yyjson_val *srv = yyjson_obj_get(r, "server");
    yyjson_val *tun = yyjson_obj_get(r, "tunnel");
    yyjson_val *sch = yyjson_obj_get(yyjson_obj_get(r, "multipath"), "scheduler");

    printf("State: %s\n", str_or_dash(sess, "state"));

    yyjson_val *port = yyjson_obj_get(srv, "port");
    const char *host = str_or_dash(srv, "host");
    printf(strchr(host, ':') ? "Server: [%s]" : "Server: %s", host); /* IPv6 literal */
    if (yyjson_is_int(port)) printf(":%" PRId64, yyjson_get_sint(port));
    const char *res = yyjson_get_str(yyjson_obj_get(srv, "resolved_address"));
    if (res) printf(" (%s)", res);
    printf("\n");

    const char *v4 = yyjson_get_str(yyjson_obj_get(tun, "ipv4"));
    yyjson_val *mtu = yyjson_obj_get(tun, "mtu");
    printf("Tunnel: %s %s %s", str_or_dash(tun, "name"), str_or_dash(tun, "state"),
           v4 ? v4 : "-");
    if (yyjson_is_int(mtu)) printf(" mtu %" PRId64, yyjson_get_sint(mtu));
    printf("\n");

    yyjson_val *up = yyjson_obj_get(sess, "uptime_seconds");
    if (!yyjson_is_null(yyjson_obj_get(sess, "connected_at")) && yyjson_is_uint(up))
        printf("Uptime: %" PRIu64 "s\n", yyjson_get_uint(up));
    else
        printf("Uptime: -\n");

    const char *req = yyjson_get_str(yyjson_obj_get(sch, "requested"));
    const char *app = yyjson_get_str(yyjson_obj_get(sch, "applied"));
    if (req && app && strcmp(req, app) != 0)
        printf("Scheduler: %s (server applied: %s)\n", req, app);
    else
        printf("Scheduler: %s\n", req ? req : (app ? app : "-"));

    yyjson_val *le = yyjson_obj_get(sess, "last_error");
    const char *lm = yyjson_get_str(yyjson_obj_get(le, "message"));
    yyjson_val *lc = yyjson_obj_get(le, "code");
    if (lm && yyjson_is_int(lc))
        printf("Last error: %s (%" PRId64 ")\n", lm, yyjson_get_sint(lc));
    else
        printf("Last error: -\n");
    printf("Next retry: %s\n", str_or_dash(sess, "next_retry_at"));

    printf("\n");
    ctl_print_path_table(yyjson_obj_get(r, "paths"));
}

int
ctl_cmd_status(const ctl_opts_t *o, int argc, char **argv)
{
    (void)argv;
    if (argc != 0) return -1;
    ctl_reply_t r;
    int rc = ctl_oneshot(o, "status.get", NULL, NULL, &r);
    if (rc != 0) return rc;
    if (o->json) {
        rc = ctl_print_result_json(r.result);
        if (rc) ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    } else {
        print_text(r.result);
    }
    ctl_reply_free(&r);
    return rc;
}
