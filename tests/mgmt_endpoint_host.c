// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_endpoint_host — test host for the management IPC endpoint.
 *
 * Opens the listener and the connection layer directly (not through
 * mgmt_runtime_start) so the limits can be shrunk from the command line.
 * Used by scripts/ci_e2e/run_client_mgmt_ipc_test.sh.
 *
 *   mgmt_endpoint_host <path> [--mode 0660] [--group NAME] [--version STR]
 *       [--budget N] [--handshake-ms N] [--max-conn N] [--silent] [--no-accept]
 *       [--stop-file PATH] [--fake-provider[=noclient]]
 *       [--events N] [--event-interval-ms M] [--failed-attempt]
 */
#include "cmp_error.h"
#include "mgmt_conn.h"
#include "mgmt_events.h"
#include "mgmt_fake_provider.h"
#include "mgmt_listen.h"

#include <event2/event.h>
#include <event2/util.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <winsock2.h>
#else
#  include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <time.h>

#define SILENT_MAX 64

static struct event_base *g_eb;
static const char *g_stop_file;
static mgmt_events_t *g_ring;
static unsigned long g_tick_no;
static evutil_socket_t g_silent_fds[SILENT_MAX];
static int g_silent_n;

static void
stop_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    (void)arg;
    event_base_loopbreak(g_eb);
}

static void
poll_stop_file_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    (void)arg;
    struct stat st;
    if (g_stop_file && stat(g_stop_file, &st) == 0) event_base_loopbreak(g_eb);
}

/* The host is test code: it may read the wall clock the core never reads. */
static void
emit_tick(void)
{
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    char msg[32];
    snprintf(msg, sizeof(msg), "tick %lu", ++g_tick_no);
    mgmt_events_emit(g_ring, (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000,
                     MGMT_SEV_INFO, "test.tick", msg, NULL, NULL);
}

/* --failed-attempt: the events a failed connection attempt records, with
 * fixed values (iface NULL: a session event; why NULL: last_error is null). */
static void
emit_failed_attempt(void)
{
    static const struct {
        mgmt_severity_t sev;
        const char *type, *msg, *iface, *why;
    } e[] = {
        {MGMT_SEV_INFO, "path.adding", "Path did not come up", "eth0",
         "no answer from the server on this path"},
        {MGMT_SEV_WARNING, "session.reconnecting",
         "Session state changed to reconnecting", NULL,
         "handshake timed out: no answer from the server"},
        {MGMT_SEV_INFO, "session.closed", "Session state changed to closed", NULL, NULL},
    };
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    for (size_t i = 0; i < sizeof(e) / sizeof(e[0]); i++) {
        yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
        yyjson_mut_val *data = d ? yyjson_mut_obj(d) : NULL, *le;
        if (data && e[i].iface) yyjson_mut_obj_add_str(d, data, "interface", e[i].iface);
        if (data && e[i].why && (le = yyjson_mut_obj_add_obj(d, data, "last_error"))) {
            yyjson_mut_obj_add_sint(d, le, "code", CMP_E_SERVER_UNREACHABLE);
            yyjson_mut_obj_add_str(d, le, "message", e[i].why);
        } else if (data) {
            yyjson_mut_obj_add_null(d, data, "last_error");
        }
        mgmt_events_emit(g_ring,
                         (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000,
                         e[i].sev, e[i].type, e[i].msg, d, data);
        yyjson_mut_doc_free(d);
    }
}

static void
tick_cb(evutil_socket_t fd, short what, void *arg)
{
    (void)fd;
    (void)what;
    (void)arg;
    emit_tick();
}

/* --silent: accept and keep the connection open, never read it. */
static void
silent_accept_cb(evutil_socket_t lfd, short what, void *arg)
{
    (void)what;
    (void)arg;
    evutil_socket_t c = accept(lfd, NULL, NULL);
    if (c == (evutil_socket_t)-1) return;
    if (g_silent_n < SILENT_MAX)
        g_silent_fds[g_silent_n++] = c;
    else
        evutil_closesocket(c);
}

/* Fixed values, so mqvpnctl output is the same on every OS. Path names are
 * written as UTF-8 byte escapes: the MSVC source charset must not matter. */
#define JA_ETHERNET_2 \
    "\xe3\x82\xa4\xe3\x83\xbc\xe3\x82\xb5\xe3\x83\x8d\xe3\x83\x83\xe3\x83\x88 2"
#define D10            "0123456789"
#define LONG_IFACE_100 D10 D10 D10 D10 D10 D10 D10 D10 D10 D10

static void
fake_fill(mgmt_fake_t *f, int noclient)
{
    memset(f, 0, sizeof(*f));
    f->snap.now_ms = 1761219245000ULL;
    f->snap.process_uptime_ms = 60000;
    f->snap.session_generation = 1; /* reconnected twice: a start has happened */
    f->snap.reconnect_count = 2;
    f->snap.last_error_code = CMP_E_AUTH_FAILED;
    snprintf(f->snap.last_error, sizeof(f->snap.last_error), "authentication failed");
    f->snap.next_retry_at_ms = f->snap.now_ms + 4000;
    snprintf(f->snap.scheduler_requested, sizeof(f->snap.scheduler_requested), "wlb");
    snprintf(f->snap.scheduler_applied, sizeof(f->snap.scheduler_applied), "minrtt");
    snprintf(f->snap.server_host, sizeof(f->snap.server_host), "vpn.example.net");
    f->snap.server_port = 443;
    f->state = MQVPN_STATE_RECONNECTING;
    if (noclient) {
        f->rc_state = f->rc_stats = f->rc_paths = f->rc_path_stats = f->rc_reorder =
            MGMT_PROV_UNAVAILABLE;
        return;
    }
    for (int i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        f->reorder.residence_bucket[i] = (uint64_t)i;
    static const struct {
        int64_t handle;
        int64_t path_id;
        const char *name;  /* mqvpn_path_info_t.name (15 chars max) */
        const char *iface; /* snapshot interface */
        mqvpn_path_status_t status;
    } p[3] = {{3, 1, "eth0", "eth0", MQVPN_PATH_ACTIVE},
              {1, 3, "wan1", LONG_IFACE_100, MQVPN_PATH_STANDBY},
              {7, 7, "ja", JA_ETHERNET_2, MQVPN_PATH_CLOSED}};
    f->n_paths = f->snap.n_paths = 3;
    for (int i = 0; i < 3; i++) {
        f->paths[i].struct_size = sizeof(f->paths[i]);
        f->paths[i].handle = p[i].handle;
        f->paths[i].status = p[i].status;
        snprintf(f->paths[i].name, sizeof(f->paths[i].name), "%s", p[i].name);
        f->path_stats[i].struct_size = sizeof(f->path_stats[i]);
        f->path_stats[i].handle = p[i].handle;
        f->path_stats[i].stats.path_id = (uint64_t)p[i].path_id;
        f->path_stats[i].stats.srtt_us = 18200;
        f->snap.paths[i].handle = p[i].handle;
        snprintf(f->snap.paths[i].iface, sizeof(f->snap.paths[i].iface), "%s",
                 p[i].iface);
    }
}

static int
usage(void)
{
    fprintf(stderr,
            "usage: mgmt_endpoint_host <path> [--mode M] [--group G] [--version V]\n"
            "       [--budget N] [--handshake-ms N] [--max-conn N] [--silent]\n"
            "       [--no-accept] [--stop-file PATH] [--fake-provider[=noclient]]\n"
            "       [--events N] [--event-interval-ms M] [--failed-attempt]\n");
    return 1;
}

int
main(int argc, char **argv)
{
    const char *path = NULL, *mode_s = NULL, *group = NULL, *version = "test";
    long budget = -1, hs_ms = -1, max_conn = -1, n_events = 0, event_ms = 0;
    int silent = 0, no_accept = 0, fake = 0, fake_noclient = 0, failed_attempt = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        int has_val = i + 1 < argc;
        if (!strcmp(a, "--silent")) {
            silent = 1;
        } else if (!strcmp(a, "--fake-provider")) {
            fake = 1;
        } else if (!strcmp(a, "--fake-provider=noclient")) {
            fake = fake_noclient = 1;
        } else if (!strcmp(a, "--no-accept")) {
            no_accept = 1;
        } else if (!strcmp(a, "--failed-attempt")) {
            failed_attempt = 1;
        } else if (!strcmp(a, "--mode") && has_val) {
            mode_s = argv[++i];
        } else if (!strcmp(a, "--group") && has_val) {
            group = argv[++i];
        } else if (!strcmp(a, "--version") && has_val) {
            version = argv[++i];
        } else if (!strcmp(a, "--budget") && has_val) {
            budget = atol(argv[++i]);
        } else if (!strcmp(a, "--handshake-ms") && has_val) {
            hs_ms = atol(argv[++i]);
        } else if (!strcmp(a, "--max-conn") && has_val) {
            max_conn = atol(argv[++i]);
        } else if (!strcmp(a, "--events") && has_val) {
            n_events = atol(argv[++i]);
        } else if (!strcmp(a, "--event-interval-ms") && has_val) {
            event_ms = atol(argv[++i]);
        } else if (!strcmp(a, "--stop-file") && has_val) {
            g_stop_file = argv[++i];
        } else if (a[0] != '-' && !path) {
            path = a;
        } else {
            return usage();
        }
    }
    if (!path) return usage();

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif

    char err[256] = "";
    mgmt_listen_opts_t lo = {.path = path,
                             .mode = mode_s ? (int)strtol(mode_s, NULL, 8) : 0660,
                             .group = group};
    mgmt_listen_t *l = mgmt_listen_open(&lo, err, sizeof(err));
    if (!l) {
        fprintf(stderr, "mgmt_endpoint_host: %s\n", err);
        return 1;
    }

    g_eb = event_base_new();
    if (!g_eb) {
        fprintf(stderr, "mgmt_endpoint_host: event_base_new failed\n");
        mgmt_listen_close(l);
        return 1;
    }

    mgmt_core_t core = {.endpoint_version = version}; /* outlives the endpoint */
    /* same as mgmt_runtime_start, which this host does not link */
    if (evutil_secure_rng_init() != 0) {
        fprintf(stderr, "mgmt_endpoint_host: no secure random source\n");
        mgmt_listen_close(l);
        return 1;
    }
    unsigned char id[16];
    evutil_secure_rng_get_bytes(id, sizeof(id));
    for (size_t i = 0; i < sizeof(id); i++)
        snprintf(core.instance_id + 2 * i, 3, "%02x", id[i]);
    mgmt_fake_t fk; /* the core borrows its provider */
    if (fake) {
        fake_fill(&fk, fake_noclient);
        core.provider = mgmt_fake_provider(&fk);
    }
    if (n_events > 0 || event_ms > 0 || failed_attempt) {
        g_ring = mgmt_events_new();
        if (!g_ring) {
            fprintf(stderr, "mgmt_endpoint_host: cannot create the event ring\n");
            mgmt_listen_close(l);
            return 1;
        }
        core.events = g_ring;
        if (fake) mgmt_events_set_generation(g_ring, fk.snap.session_generation);
        for (long i = 0; i < n_events; i++)
            emit_tick();
        if (failed_attempt) emit_failed_attempt();
    }
    mgmt_endpoint_t *ep = NULL;
    struct event *lev = NULL;
    if (!no_accept) {
        mgmt_conn_limits_t lim;
        mgmt_conn_limits_default(&lim);
        if (budget >= 0) lim.request_budget_per_loop = (uint32_t)budget;
        if (hs_ms >= 0) lim.handshake_deadline_ms = (uint32_t)hs_ms;
        if (max_conn >= 0) lim.max_connections = (uint32_t)max_conn;
        if (silent) {
            evutil_socket_t fd = mgmt_listen_fd(l);
            evutil_make_socket_nonblocking(fd);
            lev = event_new(g_eb, fd, EV_READ | EV_PERSIST, silent_accept_cb, NULL);
            if (!lev || event_add(lev, NULL) != 0) {
                fprintf(stderr, "mgmt_endpoint_host: cannot watch the listener\n");
                mgmt_listen_close(l);
                return 1;
            }
        } else {
            ep = mgmt_endpoint_new(g_eb, &core, &lim);
            if (!ep || !mgmt_endpoint_add_listener(ep, mgmt_listen_fd(l), MGMT_ROLE_USER,
                                                   path)) {
                fprintf(stderr, "mgmt_endpoint_host: cannot start the endpoint\n");
                if (ep) mgmt_endpoint_free(ep);
                mgmt_listen_close(l);
                return 1;
            }
        }
    }

    struct event *etmr = NULL;
    if (g_ring && event_ms > 0) {
        struct timeval etv = {event_ms / 1000, (event_ms % 1000) * 1000};
        etmr = event_new(g_eb, -1, EV_PERSIST, tick_cb, NULL);
        if (!etmr || event_add(etmr, &etv) != 0) {
            fprintf(stderr, "mgmt_endpoint_host: cannot start the event timer\n");
            return 1;
        }
    }
    struct event *tmr = event_new(g_eb, -1, EV_PERSIST, poll_stop_file_cb, NULL);
    struct timeval tv = {0, 100 * 1000};
    if (tmr) event_add(tmr, &tv);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
    struct event *sigt = evsignal_new(g_eb, SIGTERM, stop_cb, NULL);
    struct event *sigi = evsignal_new(g_eb, SIGINT, stop_cb, NULL);
    if (sigt) event_add(sigt, NULL);
    if (sigi) event_add(sigi, NULL);
#endif

    printf("listening on %s\n", path);
    fflush(stdout);

    event_base_dispatch(g_eb);

    /* Runtime order: endpoint free -> one loop pass so the connection fds
     * really close -> listener close (unlinks the path). */
    if (ep) mgmt_endpoint_free(ep);
    if (lev) event_free(lev);
    for (int i = 0; i < g_silent_n; i++)
        evutil_closesocket(g_silent_fds[i]);
    event_base_loop(g_eb, EVLOOP_NONBLOCK);
    mgmt_listen_close(l);
    if (tmr) event_free(tmr);
    if (etmr) event_free(etmr);
    mgmt_events_free(g_ring); /* after the endpoint, which holds streams into it */
#ifndef _WIN32
    if (sigt) event_free(sigt);
    if (sigi) event_free(sigi);
#endif
    event_base_free(g_eb);
    return 0;
}
