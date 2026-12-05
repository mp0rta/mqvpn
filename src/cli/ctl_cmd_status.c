// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"
#include "cmp_proto.h"

#ifndef _WIN32
#  include <unistd.h>
#endif

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WATCH_INTERVAL_DEFAULT_S 2
#define WATCH_INTERVAL_MAX_S     3600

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

/* rate: the "Rate:" line (without the newline) of --watch, NULL for a plain status. */
static void
print_text(yyjson_val *r, const char *rate)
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
    if (rate) printf("%s\n", rate);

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

typedef struct {
    int have_prev;
    uint64_t rx, tx;
    long long at_ms;
} watch_prev_t;

/* "Rate: rx X Mbit/s, tx Y Mbit/s" when both can be computed against the previous
 * round, else "Rate: -". Then the current counters become the previous ones. */
static void
format_rate(yyjson_val *result, long long now, watch_prev_t *prev, char *out,
            size_t out_len)
{
    yyjson_val *t = yyjson_obj_get(result, "traffic");
    yyjson_val *rxv = yyjson_obj_get(t, "rx_bytes"), *txv = yyjson_obj_get(t, "tx_bytes");
    uint64_t rbps, tbps;
    snprintf(out, out_len, "Rate: -");
    if (!yyjson_is_uint(rxv) || !yyjson_is_uint(txv)) {
        prev->have_prev = 0;
        return;
    }
    uint64_t rx = yyjson_get_uint(rxv), tx = yyjson_get_uint(txv);
    if (prev->have_prev && ctl_rate_bps(prev->rx, rx, now - prev->at_ms, &rbps) &&
        ctl_rate_bps(prev->tx, tx, now - prev->at_ms, &tbps))
        snprintf(out, out_len, "Rate: rx %.1f Mbit/s, tx %.1f Mbit/s", (double)rbps / 1e6,
                 (double)tbps / 1e6);
    prev->have_prev = 1;
    prev->rx = rx;
    prev->tx = tx;
    prev->at_ms = now;
}

static int
write_failed(const ctl_opts_t *o)
{
    ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "cannot write output", NULL);
    return 1;
}

/* One status.get per interval on one connection. The wait is the socket read: nothing
 * is requested meanwhile, so a line arriving then is a protocol error. */
static int
watch(const ctl_opts_t *o, int interval_s)
{
    ctl_sock_t s;
    ctl_reply_t hello;
    int rc = ctl_session_open(o, &s, &hello);
    if (rc != 0) return rc;
    ctl_reply_free(&hello);

#ifndef _WIN32
    int tty = !o->json && isatty(STDOUT_FILENO);
#else
    int tty = 0;
#endif
    watch_prev_t prev = {0};
    for (int round = 0;; round++) {
        ctl_reply_t r;
        rc = ctl_session_call(o, &s, "status.get", NULL, NULL, &r);
        if (rc != 0) break;
        long long now = ctl_sock_now_ms();
        int bad = 0;
        if (o->json) {
            bad = ctl_print_result_json(r.result) != 0;
        } else {
            char rate[96];
            format_rate(r.result, now, &prev, rate, sizeof(rate));
            if (tty)
                bad = fputs("\033[H\033[2J", stdout) == EOF;
            else if (round > 0)
                bad = fputc('\n', stdout) == EOF;
            if (!bad) print_text(r.result, rate);
        }
        ctl_reply_free(&r);
        if (bad || fflush(stdout) != 0 || ferror(stdout)) {
            rc = write_failed(o);
            break;
        }

        const char *line;
        size_t len;
        int e =
            ctl_sock_recv_line(&s, CMP_MAX_RESPONSE_LINE, interval_s * 1000, &line, &len);
        if (e == CTL_SOCK_E_TIMEOUT) continue;
        if (e == CTL_SOCK_OK) {
            ctl_emit_error(o, CMP_E_PROTOCOL_INCOMPATIBLE, "unexpected message", NULL);
            rc = 9;
        } else {
            ctl_emit_error(o, CMP_E_UNAVAILABLE,
                           e == CTL_SOCK_E_EOF ? "endpoint closed the connection"
                                               : "connection to the client failed",
                           NULL);
            rc = 1;
        }
        break;
    }
    ctl_sock_close(&s);
    return rc;
}

/* 1..WATCH_INTERVAL_MAX_S, digits only; 0 = invalid. */
static int
parse_interval(const char *v)
{
    char *end;
    if (*v < '0' || *v > '9') return 0;
    errno = 0;
    long n = strtol(v, &end, 10);
    if (*end || errno || n < 1 || n > WATCH_INTERVAL_MAX_S) return 0;
    return (int)n;
}

int
ctl_cmd_status(const ctl_opts_t *o, int argc, char **argv)
{
    int is_watch = 0, interval = 0;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--watch") == 0) {
            is_watch = 1;
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            if (!(interval = parse_interval(argv[++i]))) return -1;
        } else {
            return -1;
        }
    }
    if (interval && !is_watch) return -1;
    if (is_watch) return watch(o, interval ? interval : WATCH_INTERVAL_DEFAULT_S);

    ctl_reply_t r;
    int rc = ctl_oneshot(o, "status.get", NULL, NULL, &r);
    if (rc != 0) return rc;
    if (o->json) {
        rc = ctl_print_result_json(r.result);
        if (rc) ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    } else {
        print_text(r.result, NULL);
    }
    ctl_reply_free(&r);
    return rc;
}
