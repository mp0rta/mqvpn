// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_tcp_egress.c — server-side H3 request dispatch tests.
 *
 * Unlike test_tcp_lane.c (fake-xquic), this needs the REAL xquic engine:
 * the thing under test is xquic-facing dispatch in cb_request_read
 * (mqvpn_server.c). mqvpn_server_t is exercised through the public
 * libmqvpn.h API (as in test_server.c's loopback harness), but the public
 * mqvpn_client API only ever sends fixed :protocol values ("connect-ip",
 * and "mqvpn-tcp" from the hybrid TCP lane) — it has no way to send an
 * arbitrary/bogus :protocol. So the "client" side here is a minimal raw H3
 * probe built directly on top of xquic, mirroring the engine/connection
 * setup mqvpn_client.c uses internally: it can open Extended CONNECT
 * requests with a caller-chosen :protocol and read back the response's
 * :status, and it can establish a genuine CONNECT-IP tunnel (200 +
 * ADDRESS_ASSIGN) and push inner-IP datagrams through it, which the
 * tunnel-survives-non-tunnel-stream-close regression test needs.
 */

#include "libmqvpn.h"
#include "mqvpn_bind_posix.h"
#include "hybrid/tcp_egress.h"
#include "mqvpn_conn_settings.h"
#include "mqvpn_internal.h"
#include "dgram_ctx.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <xquic/xqc_http3.h>
#include <xquic/xquic.h>

/* ── Test infrastructure (mirrors test_server.c) ── */

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST(name)                 \
    static void test_##name(void); \
    static void run_##name(void)   \
    {                              \
        g_tests_run++;             \
        printf("  %-50s ", #name); \
        test_##name();             \
        g_tests_passed++;          \
        printf("PASS\n");          \
    }                              \
    static void test_##name(void)

#define ASSERT_EQ(a, b)                                                                \
    do {                                                                               \
        if ((a) != (b)) {                                                              \
            printf("FAIL\n    %s:%d: %s == %lld, expected %lld\n", __FILE__, __LINE__, \
                   #a, (long long)(a), (long long)(b));                                \
            exit(1);                                                                   \
        }                                                                              \
    } while (0)

#define ASSERT_STREQ(a, b)                                                           \
    do {                                                                             \
        if (strcmp((a), (b)) != 0) {                                                 \
            printf("FAIL\n    %s:%d: \"%s\" == \"%s\", expected \"%s\"\n", __FILE__, \
                   __LINE__, #a, (a), (b));                                          \
            exit(1);                                                                 \
        }                                                                            \
    } while (0)

/* xquic's process-wide clock, which the mqvpn server engine sets: the probe
 * engine's timers run on it, so its receive times must too (exported by the
 * static lib, not part of the public xquic.h). */
extern xqc_timestamp_pt xqc_monotonic_timestamp;

static uint64_t
test_now_us(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ull + (uint64_t)tv.tv_usec;
}

/* Counts inner-IP packets the server forwarded out of the tunnel — the
 * observable the tunnel-survival regression test asserts on. */
static int g_tun_output_count = 0;

static void
counting_tun_output(const uint8_t *pkt, size_t len, void *user_ctx)
{
    (void)pkt;
    (void)len;
    (void)user_ctx;
    g_tun_output_count++;
}

static void
noop_tunnel_config_ready(const mqvpn_tunnel_info_t *info, void *user_ctx)
{
    (void)info;
    (void)user_ctx;
}

/* ── Minimal raw H3 probe client ── */

/* First member of probe_conn_t and probe_req_t: the engine-wide request
 * callbacks tell the two user_data types apart by it. */
enum { PROBE_KIND_CONN = 0, PROBE_KIND_REQ = 1 };

typedef struct {
    int kind; /* PROBE_KIND_CONN (0, so a memset probe qualifies) */
    xqc_engine_t *engine;
    int fd;
    xqc_cid_t cid;
    xqc_h3_conn_t *h3_conn;

    /* :protocol for the probe request (the one probe_open_request sends) */
    const char *protocol;
    size_t protocol_len;
    char authority[64];
    int auto_open; /* open the probe request from handshake_finished */
    /* :path for the probe request; NULL -> "/probe" (the historical
     * fixed probe path, still fine for tests that only care about
     * :protocol dispatch). Must be set BEFORE the request is opened
     * (either before harness_start with auto_open, or before a manual
     * probe_open_request call). */
    const char *path;

    int handshake_done;
    int response_done;
    int request_closed;
    char status[16];

    /* Cached request object (relay tests below): probe_open_request_
     * with_body sets this so probe_send_body_retry/probe_send_fin_retry
     * and a direct xqc_h3_request_close (closing-notify idempotency test)
     * have something to act on. NULL for the fire-and-forget dispatch
     * probes above, which never need it. */
    xqc_h3_request_t *req;

    /* CONNECT-IP tunnel state (probe_open_connect_ip) */
    uint64_t masque_stream_id;
    int tunnel_ready; /* ADDRESS_ASSIGN (v4) parsed from the response body */
    uint8_t assigned_ip[4];
    int assigned6_seen;       /* ADDRESS_ASSIGN (v6) parsed from the response body */
    uint8_t assigned_prefix6; /* its wire prefix length */
    uint8_t body_buf[256];
    size_t body_len;

    /* Raw body capture (relay tests below): when set, probe_cb_request_
     * read's body branch accumulates bytes verbatim into a growable buffer
     * instead of running the CONNECT-IP capsule decoder above — the
     * connect-tcp relay tests need the exact echoed bytes, not capsule
     * semantics. raw_recv_fin mirrors recv_body's *fin contract (verified
     * level-triggered re-report — set once observed, never cleared). */
    int raw_capture;
    uint8_t *raw_recv_buf;
    size_t raw_recv_len;
    size_t raw_recv_cap;
    int raw_recv_fin;

    /* recv_rate_bytes_per_sec of every request the probe opens (0: default
     * stream settings); harness_start_opts sets it. */
    uint64_t stream_recv_rate;
} probe_conn_t;

/* One connect-tcp request with its own state (probe_open_tcp_request). */
typedef struct {
    int kind; /* PROBE_KIND_REQ */
    xqc_h3_request_t *req;
    size_t body_rcvd;
    int reading; /* the read callback drains the body only while set */
    int fin;
    int closed;
    char status[8];
    /* Test-local: when set, the read callback checks the body against bp_pat
     * keyed on body_rcvd and latches a mismatch in bad_pattern. */
    int check_pattern;
    int bad_pattern;
} probe_req_t;

static xqc_stream_settings_t *
probe_stream_settings(const probe_conn_t *p, xqc_stream_settings_t *buf)
{
    if (!p->stream_recv_rate) return NULL;
    memset(buf, 0, sizeof(*buf));
    buf->recv_rate_bytes_per_sec = p->stream_recv_rate;
    return buf;
}

static void
probe_log_write(xqc_log_level_t lvl, const void *buf, size_t size, void *user_data)
{
    (void)lvl;
    (void)buf;
    (void)size;
    (void)user_data;
    /* Silent — this test cares about dispatch behavior, not xquic's own log
     * noise. */
}

typedef struct harness harness_t;
static void harness_note_probe_wake(harness_t *h, uint64_t wake_after);

static void
probe_set_event_timer(xqc_usec_t wake_after, void *user_data)
{
    /* Engine user_data is the harness (NULL for a bare engine). */
    if (user_data) harness_note_probe_wake((harness_t *)user_data, wake_after);
    /* The driving loop below polls unconditionally rather than waiting for
     * xquic's requested wake time (mirrors test_server.c's bounded
     * poll-loop idiom). */
}

static ssize_t
probe_write_socket(const unsigned char *buf, size_t size, const struct sockaddr *peer,
                   socklen_t peerlen, void *conn_user_data)
{
    probe_conn_t *p = (probe_conn_t *)conn_user_data;
    ssize_t res;
    do {
        res = sendto(p->fd, buf, size, MSG_DONTWAIT, peer, peerlen);
    } while (res < 0 && errno == EINTR);
    if (res < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return XQC_SOCKET_EAGAIN;
        return XQC_SOCKET_ERROR;
    }
    return res;
}

static int
probe_cert_verify(const unsigned char *certs[], const size_t cert_len[], size_t certs_len,
                  void *conn_user_data)
{
    (void)certs;
    (void)cert_len;
    (void)certs_len;
    (void)conn_user_data;
    return 0; /* accept the test server's self-signed cert */
}

static void
probe_save_token(const unsigned char *t, unsigned tl, void *u)
{
    (void)t;
    (void)tl;
    (void)u;
}
static void
probe_save_session(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}
static void
probe_save_tp(const char *d, size_t dl, void *u)
{
    (void)d;
    (void)dl;
    (void)u;
}

/* Extended CONNECT with the probe's caller-chosen :protocol. */
/* Key the dispatch probe sends as "authorization: Bearer <key>"; NULL
 * (the default) sends none, so the server's auth stays open. */
static const char *g_probe_auth;

static int
probe_open_request(probe_conn_t *p)
{
    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), p);
    if (!req) return -1;

    const char *path = p->path ? p->path : "/probe";
    char bearer[96];
    xqc_http_header_t hdrs[6] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = (void *)p->protocol, .iov_len = p->protocol_len},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = (void *)path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 6};
    if (g_probe_auth) { /* the server's "authorization: Bearer <key>" */
        snprintf(bearer, sizeof(bearer), "Bearer %s", g_probe_auth);
        hdrs[5] =
            (xqc_http_header_t){.name = {.iov_base = "authorization", .iov_len = 13},
                                .value = {.iov_base = bearer, .iov_len = strlen(bearer)},
                                .flags = 0};
        headers.count = 6;
    }

    /* fin=1: headers-only probe request, no body needed for any of the
     * dispatch branches under test. */
    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 1);
    if (ret < 0) return -1;
    return 0;
}

/* Same header set as probe_open_request, but fin=0 (a body follows) and
 * caches the request object on the probe (p->req) for the relay tests
 * below — those need to drive send_body/send_fin/close on the SAME
 * request object across multiple harness_pump slices, not just fire
 * headers and forget it. Kept as a separate function rather than adding a
 * fin parameter to probe_open_request: every existing caller of that one
 * wants the fixed fin=1 dispatch-probe shape, and this one is only ever
 * used by the mqvpn-tcp relay tests (which always want fin=0 + the cached
 * pointer). */
static int
probe_open_request_with_body(probe_conn_t *p)
{
    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), p);
    if (!req) return -1;

    const char *path = p->path ? p->path : "/probe";
    xqc_http_header_t hdrs[5] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = (void *)p->protocol, .iov_len = p->protocol_len},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = (void *)path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 5};

    ssize_t ret = xqc_h3_request_send_headers(req, &headers, 0);
    if (ret < 0) return -1;
    p->req = req;
    return 0;
}

/* Genuine CONNECT-IP request (same header set mqvpn_client sends, minus
 * optional auth/reorder). fin=0 — this stream IS the tunnel. */
static int
probe_open_connect_ip(probe_conn_t *p)
{
    /* NULL settings, as mqvpn_client passes for the tunnel request. */
    xqc_h3_request_t *req = xqc_h3_request_create(p->engine, &p->cid, NULL, p);
    if (!req) return -1;

    xqc_http_header_t hdrs[6] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "connect-ip", .iov_len = 10},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = "/.well-known/masque/ip/*/*/", .iov_len = 27},
         .flags = 0},
        {.name = {.iov_base = "capsule-protocol", .iov_len = 16},
         .value = {.iov_base = "?1", .iov_len = 2},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 6, .capacity = 6};

    if (xqc_h3_request_send_headers(req, &headers, 0) < 0) return -1;
    p->masque_stream_id = xqc_h3_stream_id(req);
    return 0;
}

/* Minimal inner IPv4 packet (20-byte header, no payload) framed per RFC
 * 9297 and sent as an H3 DATAGRAM on the tunnel. src = the session's
 * assigned IP so the server's anti-spoof check passes. */
static int
probe_send_inner_ipv4(probe_conn_t *p)
{
    uint8_t pkt[20];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x45; /* v4, IHL 5 */
    pkt[3] = 20;   /* total length */
    pkt[8] = 64;   /* TTL */
    pkt[9] = 17;   /* protocol: UDP (arbitrary) */
    memcpy(pkt + 12, p->assigned_ip, 4);
    pkt[16] = 10; /* dst 10.0.0.1 (server-side pool addr; not validated) */
    pkt[19] = 1;

    uint8_t frame[64];
    size_t written = 0;
    if (xqc_h3_ext_masque_frame_udp(frame, sizeof(frame), &written, p->masque_stream_id,
                                    MQVPN_CTX_IP, pkt, sizeof(pkt)) != XQC_OK)
        return -1;

    uint64_t dgram_id = 0;
    return xqc_h3_ext_datagram_send(p->h3_conn, frame, written, &dgram_id,
                                    XQC_DATA_QOS_HIGH) == XQC_OK
               ? 0
               : -1;
}

static int
probe_cb_h3_conn_create(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)cid;
    probe_conn_t *p = (probe_conn_t *)user_data;
    p->h3_conn = h3_conn;
    return 0;
}

static void
probe_cb_h3_conn_handshake_finished(xqc_h3_conn_t *h3_conn, void *user_data)
{
    (void)h3_conn;
    probe_conn_t *p = (probe_conn_t *)user_data;
    p->handshake_done = 1;
    if (p->auto_open) probe_open_request(p);
}

static int
probe_cb_h3_conn_close(xqc_h3_conn_t *h3_conn, const xqc_cid_t *cid, void *user_data)
{
    (void)h3_conn;
    (void)cid;
    (void)user_data;
    return 0;
}

/* Deterministic byte pattern for the backpressure tests. */
static uint8_t
bp_pat(uint64_t k)
{
    return (uint8_t)(k ^ (k >> 8) ^ (k >> 16));
}

static int
bp_queue_bytes(int fd, unsigned long req)
{
    int v = 0;
    return ioctl(fd, req, &v) == 0 ? v : 0;
}

static void
probe_parse_status(xqc_h3_request_t *h3_request, char *status, size_t cap)
{
    unsigned char fin = 0;
    xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
    if (!headers) return;
    for (int i = 0; i < (int)headers->count; i++) {
        xqc_http_header_t *h = &headers->headers[i];
        if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
            size_t n = h->value.iov_len < cap - 1 ? h->value.iov_len : cap - 1;
            memcpy(status, h->value.iov_base, n);
            status[n] = '\0';
        }
    }
}

static int
probe_req_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
               probe_req_t *r)
{
    if (flag & XQC_REQ_NOTIFY_READ_HEADER)
        probe_parse_status(h3_request, r->status, sizeof(r->status));
    if ((flag & XQC_REQ_NOTIFY_READ_BODY) && r->reading) {
        unsigned char buf[4096];
        unsigned char fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) > 0) {
            if (r->check_pattern)
                for (ssize_t i = 0; i < n; i++)
                    if (buf[i] != bp_pat(r->body_rcvd + (uint64_t)i)) r->bad_pattern = 1;
            r->body_rcvd += (size_t)n;
        }
        if (fin) r->fin = 1;
    }
    return 0;
}

static int
probe_cb_request_read(xqc_h3_request_t *h3_request, xqc_request_notify_flag_t flag,
                      void *user_data)
{
    if (*(int *)user_data == PROBE_KIND_REQ)
        return probe_req_read(h3_request, flag, (probe_req_t *)user_data);
    probe_conn_t *p = (probe_conn_t *)user_data;

    if (flag & XQC_REQ_NOTIFY_READ_HEADER) {
        unsigned char fin = 0;
        xqc_http_headers_t *headers = xqc_h3_request_recv_headers(h3_request, &fin);
        if (headers) {
            for (int i = 0; i < (int)headers->count; i++) {
                xqc_http_header_t *h = &headers->headers[i];
                if (h->name.iov_len == 7 && memcmp(h->name.iov_base, ":status", 7) == 0) {
                    size_t n = h->value.iov_len < sizeof(p->status) - 1
                                   ? h->value.iov_len
                                   : sizeof(p->status) - 1;
                    memcpy(p->status, h->value.iov_base, n);
                    p->status[n] = '\0';
                }
            }
            p->response_done = 1;
        }
    }

    if (flag & XQC_REQ_NOTIFY_READ_BODY) {
        if (p->raw_capture) {
            /* Relay tests: capture the echoed bytes verbatim,
             * growing the buffer as needed — no capsule framing on a
             * connect-tcp stream, this IS the relayed payload. */
            unsigned char buf[4096];
            unsigned char fin = 0;
            ssize_t n;
            while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) >
                   0) {
                if (p->raw_recv_len + (size_t)n > p->raw_recv_cap) {
                    size_t new_cap = p->raw_recv_cap ? p->raw_recv_cap * 2 : 65536;
                    while (new_cap < p->raw_recv_len + (size_t)n)
                        new_cap *= 2;
                    uint8_t *nb = realloc(p->raw_recv_buf, new_cap);
                    if (!nb) {
                        printf("FAIL\n    probe raw_recv_buf realloc failed\n");
                        exit(1);
                    }
                    p->raw_recv_buf = nb;
                    p->raw_recv_cap = new_cap;
                }
                memcpy(p->raw_recv_buf + p->raw_recv_len, buf, (size_t)n);
                p->raw_recv_len += (size_t)n;
            }
            if (n == 0 && fin) p->raw_recv_fin = 1;
            return 0;
        }
        /* Accumulate and decode capsules — the CONNECT-IP response body
         * carries ADDRESS_ASSIGN (and ROUTE_ADVERTISEMENT), which the
         * tunnel-survival test needs for the inner packet's src IP. */
        unsigned char buf[256];
        unsigned char fin = 0;
        ssize_t n;
        while ((n = xqc_h3_request_recv_body(h3_request, buf, sizeof(buf), &fin)) > 0) {
            size_t space = sizeof(p->body_buf) - p->body_len;
            size_t take = (size_t)n < space ? (size_t)n : space;
            memcpy(p->body_buf + p->body_len, buf, take);
            p->body_len += take;
        }
        while (p->body_len > 0) {
            uint64_t cap_type;
            const uint8_t *cap_payload;
            size_t cap_len, consumed;
            if (xqc_h3_ext_capsule_decode(p->body_buf, p->body_len, &cap_type,
                                          &cap_payload, &cap_len, &consumed) != XQC_OK)
                break;
            if (cap_type == XQC_H3_CAPSULE_ADDRESS_ASSIGN) {
                uint64_t req_id;
                uint8_t ip_ver, ip_addr[16], prefix;
                size_t ip_len = 16, aa_consumed;
                if (xqc_h3_ext_connectip_parse_address_assign(
                        cap_payload, cap_len, &req_id, &ip_ver, ip_addr, &ip_len, &prefix,
                        &aa_consumed) == XQC_OK) {
                    if (ip_ver == 4) {
                        memcpy(p->assigned_ip, ip_addr, 4);
                        p->tunnel_ready = 1;
                    } else if (ip_ver == 6) {
                        p->assigned_prefix6 = prefix;
                        p->assigned6_seen = 1;
                    }
                }
            }
            if (consumed < p->body_len)
                memmove(p->body_buf, p->body_buf + consumed, p->body_len - consumed);
            p->body_len -= consumed;
        }
    }

    return 0;
}

static int
probe_cb_request_write(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    (void)user_data;
    return 0;
}

static int
probe_cb_request_close(xqc_h3_request_t *h3_request, void *user_data)
{
    (void)h3_request;
    if (user_data && *(int *)user_data == PROBE_KIND_REQ) {
        probe_req_t *r = (probe_req_t *)user_data;
        r->closed = 1;
        r->req = NULL;
        return 0;
    }
    probe_conn_t *p = (probe_conn_t *)user_data;
    if (p) p->request_closed = 1;
    return 0;
}

static void
probe_cb_request_closing_notify(xqc_h3_request_t *h3_request, xqc_int_t err,
                                void *user_data)
{
    (void)h3_request;
    (void)err;
    (void)user_data;
}

static xqc_engine_t *
probe_create_engine(void *engine_user_data)
{
    xqc_engine_ssl_config_t engine_ssl;
    memset(&engine_ssl, 0, sizeof(engine_ssl));
    engine_ssl.ciphers = XQC_TLS_CIPHERS;
    engine_ssl.groups = XQC_TLS_GROUPS;

    xqc_engine_callback_t engine_cbs = {
        .set_event_timer = probe_set_event_timer,
        .log_callbacks =
            {
                .xqc_log_write_err = probe_log_write,
                .xqc_log_write_stat = probe_log_write,
            },
    };

    xqc_transport_callbacks_t tcbs = {
        .write_socket = probe_write_socket,
        .save_token = probe_save_token,
        .save_session_cb = probe_save_session,
        .save_tp_cb = probe_save_tp,
        .cert_verify_cb = probe_cert_verify,
    };

    xqc_config_t xconfig;
    if (xqc_engine_get_default_config(&xconfig, XQC_ENGINE_CLIENT) < 0) return NULL;
    xconfig.cfg_log_level = XQC_LOG_ERROR;

    xqc_engine_t *engine = xqc_engine_create(XQC_ENGINE_CLIENT, &xconfig, &engine_ssl,
                                             &engine_cbs, &tcbs, engine_user_data);
    if (!engine) return NULL;

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs =
            {
                .h3_conn_create_notify = probe_cb_h3_conn_create,
                .h3_conn_close_notify = probe_cb_h3_conn_close,
                .h3_conn_handshake_finished = probe_cb_h3_conn_handshake_finished,
            },
        .h3r_cbs =
            {
                .h3_request_close_notify = probe_cb_request_close,
                .h3_request_read_notify = probe_cb_request_read,
                .h3_request_write_notify = probe_cb_request_write,
                .h3_request_closing_notify = probe_cb_request_closing_notify,
            },
    };
    if (xqc_h3_ctx_init(engine, &h3_cbs) != XQC_OK) {
        xqc_engine_destroy(engine);
        return NULL;
    }

    xqc_h3_conn_settings_t h3s = {
        .max_field_section_size = 32 * 1024,
        .qpack_blocked_streams = 64,
        .qpack_enc_max_table_capacity = 16 * 1024,
        .qpack_dec_max_table_capacity = 16 * 1024,
        .enable_connect_protocol = 1,
        .h3_datagram = 1,
    };
    xqc_h3_engine_set_local_settings(engine, &h3s);

    return engine;
}

/* ── Loopback harness: mqvpn server (public API) + raw H3 probe ── */

/* Minimal fd-interest reactor for mqvpn_server_callbacks_t.egress_fd_register
 * — a real platform embedder runs an actual event loop (epoll/kqueue/IOCP);
 * this harness just tracks the handful of egress fds a test's connect-tcp
 * flows open and polls them from harness_pump. Without this, tcp_egress.c's
 * EINPROGRESS connects register interest but nothing ever calls
 * mqvpn_server_on_egress_fd_ready, so they stall forever (exactly the
 * documented rough edge for an operator who never wires the callback —
 * except here it's the TEST that must wire it, not the code under test). */
#define HARNESS_MAX_EGRESS_FDS 8

typedef struct {
    int fd;
    void *fd_ctx;
    int want_read, want_write;
    int active;
} harness_egress_fd_t;

typedef struct harness_delayed {
    struct harness_delayed *next;
    uint64_t due_us;
    size_t len;
    struct sockaddr_storage from;
    socklen_t from_len;
    uint8_t data[];
} harness_delayed_t;

struct harness {
    int svr_fd, cli_fd;
    /* POSIX bind over svr_fd. Borrowed: mqvpn_server_destroy finalises it,
     * harness_stop closes the fd afterwards. */
    void *svr_tctx;
    struct sockaddr_in svr_addr, cli_addr;
    mqvpn_server_t *svr;
    probe_conn_t probe;
    harness_egress_fd_t egress_fds[HARNESS_MAX_EGRESS_FDS];
    int egress_dispatches;    /* mqvpn_server_on_egress_fd_ready calls made by
                               * harness_pump — a test resets and reads it. */
    int freeze_probe;         /* 1: harness_pump neither feeds nor runs the
                               * probe engine, so nothing the server sends is
                               * ever answered (keeps an H3 stream from ever
                               * finishing its close). */
    uint64_t probe_recv_rate; /* the probe's recv_rate_bytes_per_sec */
    uint32_t s2c_delay_us;    /* harness_pump delays server->probe datagrams by
                               * this much; may change mid-test. */
    harness_delayed_t *dq_head, *dq_tail;
    uint64_t probe_wake_count;   /* set_event_timer calls of the probe engine */
    uint64_t probe_last_wake_us; /* wake_after of the latest one */
};

static void
harness_note_probe_wake(harness_t *h, uint64_t wake_after)
{
    h->probe_wake_count++;
    h->probe_last_wake_us = wake_after;
}

/* mqvpn_server_callbacks_t.egress_fd_register implementation: records/
 * updates one slot in h->egress_fds, keyed by fd. Passed mqvpn_server_new's
 * user_ctx (the harness itself) as `user_ctx`. Mirrors the real contract
 * (libmqvpn.h / platform_linux.c): register only ever (re)arms interest —
 * dropping it is the SEPARATE egress_fd_unregister callback below, not a
 * want_read=want_write=0 call here. */
static void
harness_egress_fd_register(int fd, int want_read, int want_write, void *fd_ctx,
                           void *user_ctx)
{
    harness_t *h = (harness_t *)user_ctx;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (h->egress_fds[i].active && h->egress_fds[i].fd == fd) {
            h->egress_fds[i].fd_ctx = fd_ctx;
            h->egress_fds[i].want_read = want_read;
            h->egress_fds[i].want_write = want_write;
            return;
        }
    }
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h->egress_fds[i].active) {
            h->egress_fds[i].fd = fd;
            h->egress_fds[i].fd_ctx = fd_ctx;
            h->egress_fds[i].want_read = want_read;
            h->egress_fds[i].want_write = want_write;
            h->egress_fds[i].active = 1;
            return;
        }
    }
    /* Slot table full: this harness only ever runs one or two flows per
     * test, so silently dropping here would only mask a real test bug —
     * fail loudly instead of stalling mysteriously later. */
    printf("FAIL\n    harness_egress_fd_register: HARNESS_MAX_EGRESS_FDS exceeded\n");
    exit(1);
}

/* mqvpn_server_callbacks_t.egress_fd_unregister implementation: clears the
 * slot for fd, if any. No-op for an fd the harness never registered
 * (mirrors platform_linux.c's find_egress_slot-returns-NULL no-op) — every
 * flow-destroy path calls this, including ones that never registered a fd
 * at all (synchronous connect() failures). Critical for correctness, not
 * just bookkeeping: once tcp_egress.c close()s the real fd, the fd number
 * can be reused by an unrelated socket; if the harness kept polling a stale
 * slot it would eventually call mqvpn_server_on_egress_fd_ready with a
 * dangling fd_ctx pointing at an already-freed flow. */
static void
harness_egress_fd_unregister(int fd, void *user_ctx)
{
    harness_t *h = (harness_t *)user_ctx;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (h->egress_fds[i].active && h->egress_fds[i].fd == fd) {
            h->egress_fds[i].active = 0;
            return;
        }
    }
}

/* Server log capture: harness_start installs capture_log while g_log.on is
 * set, and the INFO lines it sees land in g_log.buf, one per line. Tests
 * raise the level with harness_cfg_log_info. */
static struct {
    int on;
    size_t len;
    char buf[8192];
} g_log;

static void
capture_log(mqvpn_log_level_t level, const char *msg, void *user_ctx)
{
    (void)user_ctx;
    size_t n = strlen(msg);
    if (level != MQVPN_LOG_INFO || g_log.len + n + 2 > sizeof(g_log.buf)) return;
    memcpy(g_log.buf + g_log.len, msg, n);
    g_log.len += n;
    g_log.buf[g_log.len++] = '\n';
    g_log.buf[g_log.len] = '\0';
}

/* Fake egress_dst_is_local: a test sets the answer per family before
 * starting a harness; harness_start installs it only while g_fake_local.on
 * is set, so every other test keeps the callback NULL. `old_struct_size`
 * passes a struct_size that ends before the field, as a platform built
 * against an older header would. `asked` records what each call was given:
 * the family, the length and the address bytes that length covers. */
static struct {
    int on, old_struct_size;
    int answer4, answer6;
    int calls;
    struct {
        int family;
        socklen_t len;
        uint8_t addr[16];
    } asked[4];
} g_fake_local;

static int
fake_egress_dst_is_local(const struct sockaddr *dst, socklen_t dst_len, void *user_ctx)
{
    (void)user_ctx;
    if (g_fake_local.calls < 4) {
        int i = g_fake_local.calls;
        g_fake_local.asked[i].family = dst->sa_family;
        g_fake_local.asked[i].len = dst_len;
        if (dst->sa_family == AF_INET && dst_len >= sizeof(struct sockaddr_in))
            memcpy(g_fake_local.asked[i].addr,
                   &((const struct sockaddr_in *)dst)->sin_addr, 4);
        else if (dst->sa_family == AF_INET6 && dst_len >= sizeof(struct sockaddr_in6))
            memcpy(g_fake_local.asked[i].addr,
                   &((const struct sockaddr_in6 *)dst)->sin6_addr, 16);
    }
    g_fake_local.calls++;
    return dst->sa_family == AF_INET ? g_fake_local.answer4 : g_fake_local.answer6;
}

/* Asserts the fake's call `i` was asked about `literal` as a whole sockaddr
 * of its family. */
static void
check_asked(int i, const char *literal)
{
    uint8_t want[16] = {0};
    int v6 = strchr(literal, ':') != NULL;
    ASSERT_EQ(inet_pton(v6 ? AF_INET6 : AF_INET, literal, want), 1);
    ASSERT_EQ(g_fake_local.asked[i].family, v6 ? AF_INET6 : AF_INET);
    ASSERT_EQ(g_fake_local.asked[i].len,
              (socklen_t)(v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in)));
    ASSERT_EQ(memcmp(g_fake_local.asked[i].addr, want, v6 ? 16 : 4), 0);
}

/* Everything up to (and including) the QUIC connect. Returns 0 on success;
 * on failure everything partially created is torn down. `cfg_hook`
 * (nullable) runs on the server config after the fixed harness defaults and
 * before mqvpn_server_new — the seam tests use to exercise config-dependent
 * server behavior (e.g. the egress ACL) through the PUBLIC setter API. */
typedef struct {
    uint64_t recv_rate_bytes_per_sec; /* probe conn-level receive rate, 0: none */
    uint32_t s2c_delay_us;            /* initial server->probe delay */
} harness_probe_opts_t;

static int
harness_start_opts(harness_t *h, const char *protocol, size_t protocol_len, int auto_open,
                   void (*cfg_hook)(mqvpn_config_t *), const harness_probe_opts_t *opts)
{
    memset(h, 0, sizeof(*h));
    if (opts) {
        h->probe_recv_rate = opts->recv_rate_bytes_per_sec;
        h->s2c_delay_us = opts->s2c_delay_us;
        h->probe.stream_recv_rate =
            mqvpn_tcp_stream_recv_rate(opts->recv_rate_bytes_per_sec);
    }
    h->svr_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (h->svr_fd < 0) return -1;
    h->cli_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (h->cli_fd < 0) {
        close(h->svr_fd);
        return -1;
    }

    memset(&h->svr_addr, 0, sizeof(h->svr_addr));
    h->svr_addr.sin_family = AF_INET;
    h->svr_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h->svr_addr.sin_port = htons(0);
    if (bind(h->svr_fd, (struct sockaddr *)&h->svr_addr, sizeof(h->svr_addr)) != 0)
        goto fail_sockets;

    memset(&h->cli_addr, 0, sizeof(h->cli_addr));
    h->cli_addr.sin_family = AF_INET;
    h->cli_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    h->cli_addr.sin_port = htons(0);
    if (bind(h->cli_fd, (struct sockaddr *)&h->cli_addr, sizeof(h->cli_addr)) != 0)
        goto fail_sockets;

    socklen_t alen = sizeof(h->svr_addr);
    getsockname(h->svr_fd, (struct sockaddr *)&h->svr_addr, &alen);
    alen = sizeof(h->cli_addr);
    getsockname(h->cli_fd, (struct sockaddr *)&h->cli_addr, &alen);

    /* ── Server ── */
    {
        mqvpn_config_t *svr_cfg = mqvpn_config_new();
        mqvpn_config_set_listen(svr_cfg, "0.0.0.0", 443);
        mqvpn_config_set_subnet(svr_cfg, "10.0.0.0/24");
        mqvpn_config_set_tls_cert(svr_cfg, TEST_CERT_FILE, TEST_KEY_FILE);
        mqvpn_config_set_log_level(svr_cfg, MQVPN_LOG_ERROR);
        /* [Hybrid] Enabled defaults to false (docs/control-api.md) — this
         * whole file's dispatch tests exercise the connect-tcp path, which
         * (I2 fix) now ALSO gates on this runtime flag, not just the compile
         * flag. Default it on here so every existing test keeps exercising
         * real dispatch; run_hybrid_disabled_gets_501 below overrides it
         * back off via cfg_hook to cover the gate itself. */
        mqvpn_config_set_hybrid_enabled(svr_cfg, 1);
        if (cfg_hook) cfg_hook(svr_cfg);

        mqvpn_server_callbacks_t svr_cbs = MQVPN_SERVER_CALLBACKS_INIT;
        svr_cbs.tun_output = counting_tun_output;
        svr_cbs.tunnel_config_ready = noop_tunnel_config_ready;
        svr_cbs.egress_fd_register = harness_egress_fd_register;
        svr_cbs.egress_fd_unregister = harness_egress_fd_unregister;
        if (g_log.on) svr_cbs.log = capture_log;
        if (g_fake_local.on) svr_cbs.egress_dst_is_local = fake_egress_dst_is_local;
        if (g_fake_local.old_struct_size)
            svr_cbs.struct_size =
                (uint32_t)offsetof(mqvpn_server_callbacks_t, egress_dst_is_local);

        h->svr = mqvpn_server_new(svr_cfg, &svr_cbs, h);
        mqvpn_config_free(svr_cfg);
        if (!h->svr) goto fail_sockets;

        mqvpn_bind_posix_opts_t svr_bopts = {0};
        svr_bopts.struct_size = sizeof(svr_bopts);
        svr_bopts.udp_gso = 1;
        svr_bopts.socket_buf_bytes = -1;
        snprintf(svr_bopts.tag, sizeof(svr_bopts.tag), "server");
        if (mqvpn_bind_posix_server_new(h->svr_fd, &svr_bopts, &h->svr_tctx) != MQVPN_OK)
            goto fail_server;
        if (mqvpn_server_set_transport(h->svr, mqvpn_bind_posix_server_ops(), h->svr_tctx,
                                       (struct sockaddr *)&h->svr_addr,
                                       sizeof(h->svr_addr)) != MQVPN_OK) {
            /* A refused install leaves the ctx caller-owned. */
            mqvpn_bind_posix_server_free(h->svr_tctx);
            h->svr_tctx = NULL;
            goto fail_server;
        }
        if (mqvpn_server_start(h->svr) != MQVPN_OK) goto fail_server;
    }

    /* ── Raw H3 probe client ── */
    h->probe.fd = h->cli_fd;
    h->probe.protocol = protocol;
    h->probe.protocol_len = protocol_len;
    h->probe.auto_open = auto_open;
    snprintf(h->probe.authority, sizeof(h->probe.authority), "127.0.0.1:%d",
             ntohs(h->svr_addr.sin_port));

    h->probe.engine = probe_create_engine(h);
    if (!h->probe.engine) goto fail_server;

    {
        xqc_conn_settings_t cs;
        mqvpn_conn_settings_input_t cs_in = {
            .is_server = false,
            .enable_multipath = false,
            .scheduler = MQVPN_SCHED_MINRTT,
            .cc = MQVPN_CC_BBR2,
            .init_max_path_id = 0,
            .recv_rate_bytes_per_sec = h->probe_recv_rate,
        };
        mqvpn_build_conn_settings(&cs_in, &cs);

        xqc_conn_ssl_config_t ssl_cfg;
        memset(&ssl_cfg, 0, sizeof(ssl_cfg));
        ssl_cfg.cert_verify_flag = XQC_TLS_CERT_FLAG_ALLOW_SELF_SIGNED;

        /* xqc_h3_connect may return a cid pointer that is not 8-byte aligned
         * for xqc_cid_t (it points into xquic-internal storage); we only copy
         * its bytes, so hold it as void* to avoid a -fsanitize=alignment
         * report on a pointer we never dereference as an xqc_cid_t. */
        const void *cid = xqc_h3_connect(h->probe.engine, &cs, NULL, 0, "127.0.0.1", 0,
                                         &ssl_cfg, (struct sockaddr *)&h->svr_addr,
                                         sizeof(h->svr_addr), &h->probe);
        if (!cid) {
            xqc_engine_destroy(h->probe.engine);
            goto fail_server;
        }
        memcpy(&h->probe.cid, cid, sizeof(h->probe.cid));
    }
    return 0;

fail_server:
    mqvpn_server_destroy(h->svr);
fail_sockets:
    close(h->svr_fd);
    close(h->cli_fd);
    return -1;
}

static int
harness_start(harness_t *h, const char *protocol, size_t protocol_len, int auto_open,
              void (*cfg_hook)(mqvpn_config_t *))
{
    return harness_start_opts(h, protocol, protocol_len, auto_open, cfg_hook, NULL);
}

/* Reads the probe socket and hands datagrams to the probe engine, each one
 * s2c_delay_us after it arrived (immediately while no delay is set and
 * nothing is queued; a lowered delay never reorders queued datagrams). */
static void
harness_deliver_s2c(harness_t *h, uint8_t *buf, size_t cap)
{
    for (;;) {
        struct sockaddr_storage from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(h->cli_fd, buf, cap, MSG_DONTWAIT, (struct sockaddr *)&from,
                             &from_len);
        if (n <= 0) break;
        if (!h->s2c_delay_us && !h->dq_head) {
            xqc_engine_packet_process(h->probe.engine, buf, (size_t)n,
                                      (struct sockaddr *)&h->cli_addr,
                                      sizeof(h->cli_addr), (struct sockaddr *)&from,
                                      from_len, xqc_monotonic_timestamp(), NULL);
            continue;
        }
        harness_delayed_t *d = malloc(sizeof(*d) + (size_t)n);
        if (!d) {
            printf("FAIL\n    harness_deliver_s2c: out of memory\n");
            exit(1);
        }
        d->next = NULL;
        d->due_us = test_now_us() + h->s2c_delay_us;
        d->len = (size_t)n;
        d->from = from;
        d->from_len = from_len;
        memcpy(d->data, buf, (size_t)n);
        if (h->dq_tail)
            h->dq_tail->next = d;
        else
            h->dq_head = d;
        h->dq_tail = d;
    }
    uint64_t now = test_now_us();
    while (h->dq_head && h->dq_head->due_us <= now) {
        harness_delayed_t *d = h->dq_head;
        h->dq_head = d->next;
        if (!h->dq_head) h->dq_tail = NULL;
        xqc_engine_packet_process(h->probe.engine, d->data, d->len,
                                  (struct sockaddr *)&h->cli_addr, sizeof(h->cli_addr),
                                  (struct sockaddr *)&d->from, d->from_len,
                                  xqc_monotonic_timestamp(), NULL);
        free(d);
    }
}

/* Drives both engines (drain sockets, tick, poll) until *done becomes
 * nonzero or ~budget_ms of wall time elapses. */
static void
harness_pump(harness_t *h, const int *done, int budget_ms)
{
    uint8_t buf[65536];
    for (int elapsed = 0; elapsed < budget_ms && !*done;) {
        mqvpn_bind_posix_server_drain(h->svr_tctx, h->svr, 64);
        if (!h->freeze_probe) harness_deliver_s2c(h, buf, sizeof(buf));

        /* Egress fd events (connect-tcp connect()/relay I/O the server
         * registered via egress_fd_register). Zero-timeout poll: this is
         * the reactor's "check what's ready right now" pass, matched by
         * the harness-wide sleep-and-retry loop below for the case where
         * nothing is ready yet. */
        for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
            if (!h->egress_fds[i].active) continue;
            /* No-interest registration (want_read=0, want_write=0): the
             * server parked the fd (e.g. ACTIVE flow awaiting the relay
             * stage). libevent would never fire an event with neither
             * EV_READ nor EV_WRITE — skip entirely, or poll()'s
             * always-reported POLLHUP/POLLERR would dispatch events the
             * real platform never delivers. */
            if (!h->egress_fds[i].want_read && !h->egress_fds[i].want_write) continue;
            struct pollfd epfd = {.fd = h->egress_fds[i].fd, .events = 0};
            if (h->egress_fds[i].want_read) epfd.events |= POLLIN;
            if (h->egress_fds[i].want_write) epfd.events |= POLLOUT;
            if (poll(&epfd, 1, 0) > 0 && epfd.revents != 0) {
                int readable = (epfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
                int writable = (epfd.revents & (POLLOUT | POLLERR)) != 0;
                h->egress_dispatches++;
                mqvpn_server_on_egress_fd_ready(h->svr, h->egress_fds[i].fd,
                                                h->egress_fds[i].fd_ctx, readable,
                                                writable);
            }
        }

        mqvpn_server_tick(h->svr);
        if (!h->freeze_probe) xqc_engine_main_logic(h->probe.engine);

        if (*done) break;

        mqvpn_interest_t svr_int = {0};
        mqvpn_server_get_interest(h->svr, &svr_int);
        int wait_ms = 20;
        if (svr_int.next_timer_ms > 0 && svr_int.next_timer_ms < wait_ms)
            wait_ms = svr_int.next_timer_ms;
        if (h->dq_head) {
            int64_t due_ms =
                ((int64_t)h->dq_head->due_us - (int64_t)test_now_us()) / 1000;
            if (due_ms < wait_ms) wait_ms = (int)due_ms;
        }
        if (wait_ms < 1) wait_ms = 1;

        struct pollfd pfds[2] = {
            {.fd = h->svr_fd, .events = POLLIN},
            {.fd = h->cli_fd, .events = POLLIN},
        };
        poll(pfds, 2, wait_ms);
        elapsed += wait_ms;
    }
}

/* Send `len` bytes of H3 body from `data`, retrying across -XQC_EAGAIN by
 * pumping the harness between attempts (mirrors the client tcp_lane's own
 * partial-accept-then-retry discipline — the probe's send window is
 * finite, and the downlink-backpressure test deliberately never drains its
 * sink, which propagates all the way back to blocking the probe's own H3
 * sends via ordinary QUIC stream flow control). `iter_budget` bounds the
 * number of 20ms pump slices attempted (not wall-clock time — the harness's
 * own poll already has generous per-iteration timeouts) as a livelock
 * backstop; a real bug shows up as a failed byte-count assertion long
 * before this fires. Returns 0 once every byte was accepted by xquic, -1 on
 * a fatal send error or exhausted budget. */
static int
probe_send_body_retry(harness_t *h, probe_conn_t *p, const uint8_t *data, size_t len,
                      int iter_budget)
{
    size_t off = 0;
    for (int i = 0; i < iter_budget; i++) {
        while (off < len) {
            ssize_t sent = xqc_h3_request_send_body(
                p->req, (unsigned char *)(uintptr_t)(data + off), len - off, 0);
            if (sent == -XQC_EAGAIN) break;
            if (sent < 0) return -1;
            off += (size_t)sent;
        }
        if (off >= len) return 0;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

/* Bare H3 fin (send_body(NULL, 0, 1)), same EAGAIN-retry shape as above.
 * Mirrors the server's own svr_tcp_egress_try_uplink_fin retry discipline
 * from the OTHER direction — xquic does not buffer a fin-only send across
 * -XQC_EAGAIN on either side of the connection. */
static int
probe_send_fin_retry(harness_t *h, probe_conn_t *p, int iter_budget)
{
    for (int i = 0; i < iter_budget; i++) {
        ssize_t sent = xqc_h3_request_send_body(p->req, NULL, 0, 1);
        if (sent >= 0) return 0;
        if (sent != -XQC_EAGAIN) return -1;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

/* Opens a connect-tcp request to 127.0.0.1:dst_port with its own state `r`
 * (zeroed here, reading on). The stream settings are those of every probe
 * request (probe_stream_settings). */
static int
probe_open_tcp_request(harness_t *h, probe_req_t *r, uint16_t dst_port)
{
    probe_conn_t *p = &h->probe;
    memset(r, 0, sizeof(*r));
    r->kind = PROBE_KIND_REQ;
    r->reading = 1;

    xqc_stream_settings_t ss;
    xqc_h3_request_t *req =
        xqc_h3_request_create(p->engine, &p->cid, probe_stream_settings(p, &ss), r);
    if (!req) return -1;

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%u/", dst_port);
    xqc_http_header_t hdrs[5] = {
        {.name = {.iov_base = ":method", .iov_len = 7},
         .value = {.iov_base = "CONNECT", .iov_len = 7},
         .flags = 0},
        {.name = {.iov_base = ":protocol", .iov_len = 9},
         .value = {.iov_base = "mqvpn-tcp", .iov_len = 9},
         .flags = 0},
        {.name = {.iov_base = ":scheme", .iov_len = 7},
         .value = {.iov_base = "https", .iov_len = 5},
         .flags = 0},
        {.name = {.iov_base = ":authority", .iov_len = 10},
         .value = {.iov_base = p->authority, .iov_len = strlen(p->authority)},
         .flags = 0},
        {.name = {.iov_base = ":path", .iov_len = 5},
         .value = {.iov_base = path, .iov_len = strlen(path)},
         .flags = 0},
    };
    xqc_http_headers_t headers = {.headers = hdrs, .count = 5, .capacity = 5};
    if (xqc_h3_request_send_headers(req, &headers, 0) < 0) return -1;
    r->req = req;
    return 0;
}

static void
harness_stop(harness_t *h)
{
    /* Destroy before close: mqvpn_server_destroy finalises the bind ctx (so
     * no drain may follow), and only then is the fd the harness's to close. */
    xqc_engine_destroy(h->probe.engine);
    mqvpn_server_destroy(h->svr);
    h->svr_tctx = NULL;
    while (h->dq_head) {
        harness_delayed_t *d = h->dq_head;
        h->dq_head = d->next;
        free(d);
    }
    h->dq_tail = NULL;
    close(h->svr_fd);
    close(h->cli_fd);
}

/* ── Minimal in-test TCP echo/sink server (relay tests below) ──
 *
 * The relay paths under test run REAL syscalls against a REAL egress
 * socket (send()/recv()/shutdown() in tcp_egress.c) — proving them needs a
 * real TCP peer, not a fake-xquic double (test_tcp_lane.c's approach
 * doesn't apply: the thing under test IS the socket boundary itself). This
 * is a tiny, single-connection, manually-pumped TCP server driven from the
 * SAME test-loop tick as harness_pump — no threads, so it composes with
 * the existing poll-based harness without adding concurrency to reason
 * about. */
typedef struct {
    int listen_fd;
    int conn_fd; /* -1 until accepted */
    int port;
    int echo;                   /* 1: echo every byte read straight back (tests 1-3);
                                 * 0: sink mode — accept only, never read (test 4 drains
                                 * the accepted fd directly from the test body instead). */
    int close_after_first_echo; /* test 2 (EOF -> H3 FIN): close() right
                                 * after echoing back whatever was read. */
    int eof_seen;               /* recv()==0 observed on conn_fd (echo mode only). */
    uint64_t echoed_bytes;
} tcp_sink_t;

static int
tcp_sink_open(tcp_sink_t *s, int echo)
{
    memset(s, 0, sizeof(*s));
    s->conn_fd = -1;
    s->echo = echo;
    s->listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (s->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->listen_fd, 4) != 0) {
        close(s->listen_fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(s->listen_fd, (struct sockaddr *)&addr, &alen);
    s->port = ntohs(addr.sin_port);
    return 0;
}

/* One non-blocking tick: accept if not yet accepted, then (echo mode only)
 * drain+echo whatever's currently available and note EOF. Sink mode
 * (echo=0) only ever accepts here — test 4 reads the accepted fd directly
 * from the test body once it's ready to start draining, which is the
 * entire point of that test. Call once per harness_pump slice. */
static void
tcp_sink_pump(tcp_sink_t *s)
{
    if (s->conn_fd < 0) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        int fd = accept(s->listen_fd, (struct sockaddr *)&from, &flen);
        if (fd >= 0) {
            int fl = fcntl(fd, F_GETFL, 0);
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            s->conn_fd = fd;
        }
        return;
    }
    if (!s->echo) return;

    uint8_t buf[4096];
    for (;;) {
        ssize_t n = recv(s->conn_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n == 0) {
            s->eof_seen = 1;
            break;
        }
        if (n < 0) break; /* EAGAIN (or a real error) — nothing more now */
        ssize_t off = 0;
        while (off < n) {
            /* MSG_NOSIGNAL: don't let a peer that already closed take the
             * whole test process down with SIGPIPE (same suppression the
             * code under test applies to its own sends). */
            ssize_t sent = send(s->conn_fd, buf + off, (size_t)(n - off),
                                MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent <= 0)
                break; /* best-effort; the small test payloads
                        * used here never hit real backpressure
                        * echoing back over loopback. */
            off += sent;
        }
        s->echoed_bytes += (uint64_t)n;
        if (s->close_after_first_echo) {
            close(s->conn_fd);
            s->conn_fd = -1;
            return;
        }
    }
}

static void
tcp_sink_close(tcp_sink_t *s)
{
    if (s->conn_fd >= 0) close(s->conn_fd);
    close(s->listen_fd);
}

/* Bytes of `sink_sent` (what the sink wrote toward the egress socket) that sit
 * neither in the sink's send queue nor in the egress socket's receive queue,
 * minus the relay's own one-chunk stash (TCP_EGRESS_RELAY_CHUNK in
 * tcp_egress.c): what is parked in QUIC for that flow. The egress socket is
 * the one connected to the sink's port. */
static size_t
harness_held_bytes(harness_t *h, tcp_sink_t *sink, size_t sink_sent)
{
    int egress_fd = -1;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS && egress_fd < 0; i++) {
        if (!h->egress_fds[i].active) continue;
        struct sockaddr_in a;
        socklen_t al = sizeof(a);
        if (getpeername(h->egress_fds[i].fd, (struct sockaddr *)&a, &al) == 0 &&
            ntohs(a.sin_port) == sink->port)
            egress_fd = h->egress_fds[i].fd;
    }
    if (egress_fd < 0) {
        printf("FAIL\n    %s:%d: no egress fd for the sink's port %d\n", __FILE__,
               __LINE__, sink->port);
        exit(1);
    }
    long long sendq = bp_queue_bytes(sink->conn_fd, SIOCOUTQ);
    long long recvq = bp_queue_bytes(egress_fd, SIOCINQ);
    /* Assumes one relay stash is in use, so the result is a lower bound. */
    long long held = (long long)sink_sent - sendq - recvq - 16384;
    return held > 0 ? (size_t)held : 0;
}

/* harness_pump, plus a tcp_sink_pump tick before each slice — the shape
 * every relay test drives its I/O with. `done` follows harness_pump's own
 * contract (a probe-side flag such as response_done); pass a throwaway int
 * for tests that only care about the sink-side observable. */
static void
harness_pump_with_sink(harness_t *h, tcp_sink_t *sink, const int *done, int budget_ms)
{
    for (int elapsed = 0; elapsed < budget_ms && !*done; elapsed += 20) {
        tcp_sink_pump(sink);
        int slice_done = 0;
        harness_pump(h, &slice_done, 20);
        if (*done) break;
    }
}

/* ── Shared dispatch probe ──
 *
 * Opens one Extended CONNECT with `protocol`, drives to a response, returns
 * the response :status in out_status. 0 = response observed, -1 = timeout. */
static int
run_dispatch_probe(const char *protocol, size_t protocol_len, char *out_status,
                   size_t out_status_cap)
{
    harness_t h;
    if (harness_start(&h, protocol, protocol_len, /*auto_open=*/1, NULL) != 0) return -1;

    harness_pump(&h, &h.probe.response_done, 10000);

    int ok = h.probe.response_done;
    if (ok) snprintf(out_status, out_status_cap, "%s", h.probe.status);

    harness_stop(&h);
    return ok ? 0 : -1;
}

/* Same as run_dispatch_probe but with a caller-chosen :path — needed for
 * the connect-tcp ACL wiring test below, which must send a syntactically
 * valid connect-tcp template (run_dispatch_probe's probes all use the
 * fixed "/probe" path, which never gets past svr_tcp_egress_parse_path).
 * auto_open is NOT used here: the path must be set on the probe before its
 * request is opened, and auto_open would fire from handshake_finished
 * before this function gets a chance to set it. `cfg_hook` (nullable)
 * customizes the server config — see harness_start. */
static int
run_dispatch_probe_with_path(const char *protocol, size_t protocol_len, const char *path,
                             void (*cfg_hook)(mqvpn_config_t *), char *out_status,
                             size_t out_status_cap)
{
    harness_t h;
    if (harness_start(&h, protocol, protocol_len, /*auto_open=*/0, cfg_hook) != 0)
        return -1;
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    if (!h.probe.handshake_done || probe_open_request(&h.probe) != 0) {
        harness_stop(&h);
        return -1;
    }

    harness_pump(&h, &h.probe.response_done, 10000);
    int ok = h.probe.response_done;
    if (ok) snprintf(out_status, out_status_cap, "%s", h.probe.status);

    harness_stop(&h);
    return ok ? 0 : -1;
}

/* ── Tests ── */

TEST(unrecognized_protocol_gets_501)
{
    char status[16] = {0};
    int rc = run_dispatch_probe("something-bogus", strlen("something-bogus"), status,
                                sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "501");
}

TEST(mqvpn_tcp_bad_path_gets_400)
{
    /* Proves the dispatch branch is reached and real request-path parsing
     * runs: the probe's fixed "/probe" :path doesn't match the connect-tcp
     * template, so (with no PSK configured, i.e. auth open) the request is
     * rejected for a malformed path — not the old unconditional 403 stub. */
    char status[16] = {0};
    int rc = run_dispatch_probe("mqvpn-tcp", 9, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "400");
}

TEST(mqvpn_tcp_acl_denied_gets_403)
{
    /* Proves the egress ACL is wired into the LIVE request path, not just
     * unit-tested in isolation: a syntactically valid connect-tcp request
     * targeting an RFC1918 address must be denied even though this
     * harness's server has no PSK configured (the ACL is unconditional;
     * only the identity check is optional). */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/10.0.0.5/80/", NULL,
                                          status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

TEST(mqvpn_tcp_v6_loopback_denied_gets_403)
{
    /* Task 6.2 wiring proof, live: a syntactically valid connect-tcp
     * request with a BARE v6 literal target must be recognized (not
     * rejected as an oversized/unparseable host — the old 16-byte
     * target_host buffer made this a 400) and denied via
     * svr_tcp_egress_acl_allowed's ':'-based family detection +
     * DEFAULT_DENY_V6. No real network I/O: the ACL denies before
     * start_connect ever runs, exactly like the v4 RFC1918 test above. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/::1/80/", NULL, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

/* Config hook for the v6 tunnel-subnet test below: the PUBLIC Subnet6
 * setter, as a platform embedding libmqvpn would call it. */
static void
harness_cfg_subnet6(mqvpn_config_t *cfg)
{
    if (mqvpn_config_set_subnet6(cfg, "2001:db8:abcd::/112") != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_subnet6 rejected valid input\n");
        exit(1);
    }
}

TEST(mqvpn_tcp_v6_tunnel_subnet_denied_gets_403)
{
    /* has_v6-gated tunnel-deny wiring, live: with Subnet6 configured, a v6
     * egress target INSIDE that tunnel subnet must be denied — proving
     * svr_get_egress_policy's has_v6 branch (not just acl_decide's tunnel
     * parameter in isolation) is wired into the real request path, mirroring
     * how mqvpn_tcp_acl_denied_gets_403 proves the v4 tunnel/ACL wiring. No
     * real connect() happens: the ACL denies before start_connect runs. */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/2001:db8:abcd::5/80/",
                                          harness_cfg_subnet6, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
}

TEST(mqvpn_tcp_translated_v4_denied_gets_403)
{
    /* Live wiring for the embedded-IPv4 check: NAT64 64:ff9b::7f00:1 and
     * 6to4 2002:7f00:1:: both embed 127.0.0.1, so the request path must
     * deny them like the plain IPv4 literal, before any socket exists. */
    const char *paths[] = {"/.well-known/mqvpn/tcp/64:ff9b::7f00:1/80/",
                           "/.well-known/mqvpn/tcp/2002:7f00:1::/80/"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        char status[16] = {0};
        int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9, paths[i], NULL, status,
                                              sizeof(status));
        ASSERT_EQ(rc, 0);
        ASSERT_STREQ(status, "403");
    }
}

static void
harness_cfg_log_info(mqvpn_config_t *cfg)
{
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_acl_refusal_is_logged)
{
    /* An operator must be able to find a refusal: one INFO line per refused
     * target (the default level shows INFO), the target printed from the
     * parsed address: the upper-case, dotted-tail spelling below comes out
     * canonical. A target that is not an IP literal is refused too, and its
     * text never reaches the log. */
    const char *paths[] = {"/.well-known/mqvpn/tcp/10.0.0.5/80/",
                           "/.well-known/mqvpn/tcp/64:FF9B::10.0.5.5/443/",
                           "/.well-known/mqvpn/tcp/not-an-ip/80/"};
    const char *lines[] = {
        "connect-tcp: flow to 10.0.0.5:80 (user (global)) refused by the egress ACL\n",
        "connect-tcp: flow to [64:ff9b::a00:505]:443 (user (global)) refused by the "
        "egress ACL\n",
        "connect-tcp: flow to an unparseable target (user (global)) refused by the "
        "egress ACL\n"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        char status[16] = {0};
        memset(&g_log, 0, sizeof(g_log));
        g_log.on = 1;
        int rc = run_dispatch_probe_with_path(
            "mqvpn-tcp", 9, paths[i], harness_cfg_log_info, status, sizeof(status));
        g_log.on = 0;
        ASSERT_EQ(rc, 0);
        ASSERT_STREQ(status, "403");
        ASSERT_EQ(strstr(g_log.buf, lines[i]) != NULL, 1);
    }
}

static void
harness_cfg_user_alice_log_info(mqvpn_config_t *cfg)
{
    if (mqvpn_config_add_user(cfg, "alice", "alice-test-key") != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_add_user rejected valid input\n");
        exit(1);
    }
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_acl_refusal_names_the_user)
{
    /* With auth on, the refusal line names the user the key belongs to. */
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    g_probe_auth = "alice-test-key";
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/10.0.0.5/80/",
        harness_cfg_user_alice_log_info, status, sizeof(status));
    g_probe_auth = NULL;
    g_log.on = 0;
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 10.0.0.5:80 (user alice) refused by the "
                     "egress ACL\n") != NULL,
              1);
}

/* Config hook for hybrid_disabled_gets_501 below: overrides harness_start's
 * default (Enabled=1, see its comment) back to false, matching the real
 * documented default (docs/control-api.md: "[Hybrid] Enabled" is a
 * client+server kill switch, default false). */
static void
harness_cfg_hybrid_disabled(mqvpn_config_t *cfg)
{
    mqvpn_config_set_hybrid_enabled(cfg, 0);
}

TEST(hybrid_disabled_gets_501)
{
    /* I2 regression: a hybrid-compiled server with runtime Enabled=false
     * must treat :protocol=="mqvpn-tcp" exactly like an unrecognized
     * protocol (501), not serve egress. Uses a syntactically VALID
     * connect-tcp path (same template mqvpn_tcp_acl_denied_gets_403 above
     * uses) specifically to prove the gate fires before path parsing / ACL
     * / connect ever run — a bad-path or ACL-denied response would not
     * distinguish "gated off" from "gated on but rejected downstream". */
    char status[16] = {0};
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, "/.well-known/mqvpn/tcp/10.0.0.5/80/",
        harness_cfg_hybrid_disabled, status, sizeof(status));
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "501");
}

/* Config hook for the allow-hole tests below: the PUBLIC egress-ACL setter,
 * exactly as a platform embedding libmqvpn would call it. 127.0.0.1/32
 * (not 10.0.0.0/8): these tests now drive a REAL egress connect() against a
 * loopback listener the test process itself opens, so the hole needs to
 * punch through the built-in loopback default-deny, not RFC1918. */
static void
harness_cfg_allow_127(mqvpn_config_t *cfg)
{
    const char *allow[] = {"127.0.0.1/32"};
    if (mqvpn_config_set_hybrid_egress_acl(cfg, allow, 1, NULL, 0) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_egress_acl rejected valid input\n");
        exit(1);
    }
}

/* Same allow-hole, plus a short (1s) connect timeout — used by the
 * connect-timeout test so the deadline sweep fires quickly instead of
 * waiting out the 10s config default. */
static void
harness_cfg_allow_127_short_timeout(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_connect_timeout(cfg, 1) != MQVPN_OK) {
        printf(
            "FAIL\n    mqvpn_config_set_hybrid_connect_timeout rejected valid input\n");
        exit(1);
    }
}

/* Allow-hole + a global egress fd cap of 1 (limits work, Step 1) — used by
 * the global-cap 503 test below. */
static void
harness_cfg_allow_127_global_cap1(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_max_global_flows(cfg, 1) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_max_global_flows rejected valid "
               "input\n");
        exit(1);
    }
}

/* Allow-hole + a 1s ACTIVE idle timeout (limits work, Step 2) — shared
 * tcp_idle_timeout_sec field with the client's tcp_lane, set via the same
 * public setter tcp_lane's own tests use; tcp_max_flows kept at its
 * ordinary default (256) since these tests aren't exercising that cap. */
static void
harness_cfg_allow_127_idle_timeout_1(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    if (mqvpn_config_set_hybrid_limits(cfg, 256, 1) != MQVPN_OK) {
        printf("FAIL\n    mqvpn_config_set_hybrid_limits rejected valid input\n");
        exit(1);
    }
}

/* Injects an INVALID hybrid scalar the way the INI/JSON bridge does —
 * mqvpn_config_apply_hybrid (mqvpn_internal.h) copies raw with no range
 * checks, exactly like platform_linux.c's file-config bridge; the PUBLIC
 * setters would reject the 0 — then punches the usual loopback allow hole
 * alongside it. Used by the sanitize-at-consumer test below: server_new
 * must warn-reset ONLY the bad field, leaving the hole (ACL) intact. */
static void
harness_cfg_invalid_hybrid_global_cap0(mqvpn_config_t *cfg)
{
    mqvpn_hybrid_config_t bad;
    mqvpn_hybrid_config_default(&bad);
    bad.enabled = 1;              /* mqvpn_config_apply_hybrid replaces the WHOLE block,
                                   * including Enabled — without this, this test's own
                                   * harness_start default (Enabled=1) is wiped out by
                                   * mqvpn_hybrid_config_default's false, and I2's runtime
                                   * gate would 501 the probe before it ever reaches the
                                   * sanitize-then-ACL behavior this test targets. */
    bad.tcp_max_global_flows = 0; /* invalid: would freeze the fd budget at 0 */
    mqvpn_config_apply_hybrid(cfg, &bad);
    harness_cfg_allow_127(cfg);
}

/* Opens a real loopback listener on an ephemeral port and returns it
 * (still LISTENing, nothing accepted) plus the port in host byte order.
 * Shared by the real-connect-success test and the second-probe-after-
 * timeout regression below. */
static int
open_loopback_listener(int *out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);
    *out_port = ntohs(addr.sin_port);
    return fd;
}

TEST(mqvpn_tcp_acl_allow_hole_reaches_real_connect)
{
    /* Proves CONFIGURED allow lists reach the live request path (public
     * setter -> config.hybrid -> svr_get_egress_policy -> decision) all the
     * way through to a real, successful egress connect(): with
     * egress_allow=127.0.0.1/32 punched through the loopback default-deny,
     * a connect-tcp request targeting a real local listener gets a genuine
     * 200 (replacing the old start_connect stub's unconditional 503), AND
     * the stream stays open (fin=0 — the relay-ready contract the next
     * task's relay depends on): no request-close lands within a post-200
     * pump window. Contrast the 501/4xx paths, where fin=1 makes
     * request_closed fire promptly (see the tunnel-survival test). */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    /* Zero egress flows: get_interest works and imposes no egress clamp
     * (whatever xquic's timer says stands — only sanity-assertable here
     * since xquic's own value isn't pinned). Contrast the <= 1000 assert
     * below once a flow is live. */
    {
        mqvpn_interest_t it = {0};
        ASSERT_EQ(mqvpn_server_get_interest(h.svr, &it), MQVPN_OK);
        ASSERT_EQ(it.next_timer_ms >= 1, 1);
    }

    ASSERT_EQ(probe_open_request(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* One live egress flow: the interest timer must be clamped to <= 1s so
     * a quiet platform still ticks often enough for the connect-timeout /
     * idle-eviction sweeps (svr_tcp_egress_tick) to fire near their
     * deadlines — xquic's own timer knows nothing about them. */
    {
        mqvpn_interest_t it = {0};
        ASSERT_EQ(mqvpn_server_get_interest(h.svr, &it), MQVPN_OK);
        ASSERT_EQ(it.next_timer_ms >= 1 && it.next_timer_ms <= 1000, 1);
    }

    /* fin=0 assertion: keep pumping past the 200 — the request must NOT
     * close. (400ms window; a server-sent fin would close the client-side
     * request well within it, as the 501 test's request_closed wait shows.) */
    harness_pump(&h, &h.probe.request_closed, 400);
    ASSERT_EQ(h.probe.request_closed, 0);

    harness_stop(&h);
    close(listen_fd);
}

/* One connect-tcp request with the fake egress_dst_is_local answering
 * answer4 / answer6; its :status lands in `status`. */
static void
probe_with_fake_local(int answer4, int answer6, const char *path,
                      void (*cfg_hook)(mqvpn_config_t *), char *status, size_t cap)
{
    memset(&g_fake_local, 0, sizeof(g_fake_local));
    g_fake_local.on = 1;
    g_fake_local.answer4 = answer4;
    g_fake_local.answer6 = answer6;
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9, path, cfg_hook, status, cap);
    g_fake_local.on = 0;
    ASSERT_EQ(rc, 0);
}

TEST(mqvpn_tcp_own_address_denied_gets_403)
{
    /* 192.0.2.1 passes every static rule, so only the platform's "local"
     * answer can refuse it, before any socket exists. "Cannot tell" (< 0)
     * refuses it too. */
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(1, 0, "/.well-known/mqvpn/tcp/192.0.2.1/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(g_fake_local.calls, 1);
    check_asked(0, "192.0.2.1");
    /* The refusal line names the reason, so an operator can tell it apart. */
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 192.0.2.1:80 (user (global)) refused by "
                     "the egress ACL (server's own address)\n") != NULL,
              1);
    /* "Cannot tell" refuses too, with its own reason in the log line. */
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(-1, -1, "/.well-known/mqvpn/tcp/192.0.2.1/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to 192.0.2.1:80 (user (global)) refused by "
                     "the egress ACL (could not check whether it is the server's "
                     "own address)\n") != NULL,
              1);
    /* The NAT64 form of 192.0.2.1: its IPv6 address is not local, the IPv4
     * address inside it is, and both are asked about. */
    probe_with_fake_local(1, 0, "/.well-known/mqvpn/tcp/64:ff9b::c000:201/80/", NULL,
                          status, sizeof(status));
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(g_fake_local.calls, 2);
    check_asked(0, "64:ff9b::c000:201");
    check_asked(1, "192.0.2.1");
    /* "Cannot tell" for the IPv4 address inside it refuses as well, and the
     * log says the check failed rather than claiming it is the server's. */
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    probe_with_fake_local(-1, 0, "/.well-known/mqvpn/tcp/64:ff9b::c000:201/80/",
                          harness_cfg_log_info, status, sizeof(status));
    g_log.on = 0;
    ASSERT_STREQ(status, "403");
    ASSERT_EQ(strstr(g_log.buf,
                     "connect-tcp: flow to [64:ff9b::c000:201]:80 (user (global)) "
                     "refused by the egress ACL (could not check whether it is "
                     "the server's own address)\n") != NULL,
              1);
}

TEST(mqvpn_tcp_own_address_old_struct_size_ignores_callback)
{
    /* A callbacks table whose struct_size ends before egress_dst_is_local
     * leaves the rule off: the core never calls past the caller's struct. */
    char status[16] = {0};
    memset(&g_fake_local, 0, sizeof(g_fake_local));
    g_fake_local.on = 1;
    g_fake_local.old_struct_size = 1;
    g_fake_local.answer4 = 1;
    int rc = run_dispatch_probe_with_path("mqvpn-tcp", 9,
                                          "/.well-known/mqvpn/tcp/10.0.0.5/80/", NULL,
                                          status, sizeof(status));
    g_fake_local.on = 0;
    g_fake_local.old_struct_size = 0;
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "403");      /* the RFC 1918 row refuses it */
    ASSERT_EQ(g_fake_local.calls, 0); /* the callback past struct_size is never called */
}

TEST(mqvpn_tcp_own_address_allow_hole_reaches_real_connect)
{
    /* EgressAllow opens a local destination as it opens the default-deny
     * rows (the hybrid e2e suites reach listeners on the server's own
     * loopback this way), and a "not local" answer changes nothing. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    char status[16] = {0};
    probe_with_fake_local(1, 1, path, harness_cfg_allow_127, status, sizeof(status));
    ASSERT_STREQ(status, "200");
    probe_with_fake_local(0, 0, path, harness_cfg_allow_127, status, sizeof(status));
    ASSERT_STREQ(status, "200");
    close(listen_fd);
}

static void
harness_cfg_allow_127_log_info(mqvpn_config_t *cfg)
{
    harness_cfg_allow_127(cfg);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_INFO);
}

TEST(mqvpn_tcp_allowed_flow_logs_no_refusal)
{
    /* Only a refusal writes the refusal line: an allowed flow that reaches a
     * real listener leaves none. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);
    char status[16] = {0};
    memset(&g_log, 0, sizeof(g_log));
    g_log.on = 1;
    int rc = run_dispatch_probe_with_path(
        "mqvpn-tcp", 9, path, harness_cfg_allow_127_log_info, status, sizeof(status));
    g_log.on = 0;
    close(listen_fd);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(status, "200");
    ASSERT_EQ(strstr(g_log.buf, "refused by the egress ACL") == NULL, 1);
}

TEST(mqvpn_tcp_connect_timeout_gets_504)
{
    /* Deterministic, netns-free "blackhole": a listening socket with a
     * small backlog whose accept queue is filled by non-blocking filler
     * connects that are never accept()ed. A subsequent connect() to the
     * same listener then never resolves (empirically verified 5/5 runs
     * with an 800ms poll window standalone before wiring this in) — the
     * server's own connect_deadline_us sweep (svr_tcp_egress_tick), not any
     * OS-level SYN-retry timeout, is what must fire here. TcpConnectTimeoutSec
     * is set to 1 via cfg_hook so the test doesn't wait out the 10s default. */
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);
    ASSERT_EQ(listen(listen_fd, 1), 0); /* re-listen with backlog=1 (was 4) */

    struct sockaddr_in target_addr;
    memset(&target_addr, 0, sizeof(target_addr));
    target_addr.sin_family = AF_INET;
    target_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    target_addr.sin_port = htons((uint16_t)target_port);

#define N_FILLERS 16
    int filler_fds[N_FILLERS];
    for (int i = 0; i < N_FILLERS; i++) {
        filler_fds[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        ASSERT_EQ(filler_fds[i] >= 0, 1);
        connect(filler_fds[i], (struct sockaddr *)&target_addr, sizeof(target_addr));
    }
    usleep(200000); /* let whichever fillers can complete their handshake do so */

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_short_timeout),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "504");

    /* Regression: after the timed-out flow is torn down, its counters
     * (per-connection tcp_flow_count, global tcp_egress_global_fd_count)
     * must not be stuck elevated (or underflowed) — a second connect-tcp
     * request on the SAME h3 connection, this time to a real listener,
     * must still succeed. */
    int ok_port = 0;
    int ok_listen_fd = open_loopback_listener(&ok_port);
    ASSERT_EQ(ok_listen_fd >= 0, 1);
    char ok_path[64];
    snprintf(ok_path, sizeof(ok_path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", ok_port);

    h.probe.path = ok_path;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    ASSERT_EQ(probe_open_request(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(ok_listen_fd);
    for (int i = 0; i < N_FILLERS; i++)
        close(filler_fds[i]);
    close(listen_fd);
#undef N_FILLERS
}

/* Global fd cap (limits work, Step 1): with tcp_max_global_flows=1, a first
 * connect-tcp flow is admitted and stays open; a SECOND, CONCURRENT flow on
 * the SAME H3 connection is rejected with 503 before it even attempts a
 * connect() (the admission check in svr_tcp_egress_start_connect runs before
 * socket()). Proves the cap is server-wide, not merely per-H3-connection:
 * distinct from tcp_max_flows (default 256), which wouldn't reject a second
 * request on the same connection at all. Uses a second, independently
 * request-scoped probe_conn_t as request-level user_data for the SAME
 * xquic connection/cid (probe_open_request_with_body only touches
 * request-scoped fields, so this is safe) rather than a second full client
 * connection — simpler, and the global counter tcp_egress.c decrements/
 * increments doesn't care which connection a flow came from either way. */
TEST(mqvpn_tcp_global_cap_gets_503)
{
    int port1 = 0, port2 = 0;
    int fd1 = open_loopback_listener(&port1);
    ASSERT_EQ(fd1 >= 0, 1);
    int fd2 = open_loopback_listener(&port2);
    ASSERT_EQ(fd2 >= 0, 1);

    char path1[64], path2[64];
    snprintf(path1, sizeof(path1), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", port1);
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", port2);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_global_cap1),
              0);
    h.probe.path = path1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200"); /* consumes the one global fd slot */

    /* mqvpn_server_get_stats().tcp_flows_active must reflect exactly this
     * one open egress flow — the whole-server wiring reads
     * tcp_egress_global_fd_count verbatim (see mqvpn_server.c), so this
     * pins that it is neither stuck at 0 nor double-counting. */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_active, 1);
    }

    probe_conn_t second;
    memset(&second, 0, sizeof(second));
    second.engine = h.probe.engine;
    memcpy(&second.cid, &h.probe.cid, sizeof(second.cid));
    second.protocol = h.probe.protocol;
    second.protocol_len = h.probe.protocol_len;
    snprintf(second.authority, sizeof(second.authority), "%s", h.probe.authority);
    second.path = path2;
    ASSERT_EQ(probe_open_request_with_body(&second), 0);

    harness_pump(&h, &second.response_done, 10000);
    ASSERT_EQ(second.response_done, 1);
    ASSERT_STREQ(second.status, "503");

    /* The cumulative cap counters must move: exactly one flow was admitted
     * so far (flows_total == 1, still active) and exactly one was cap-503'd
     * (flows_rejected == 1). Neither decrements, so these are stable proofs
     * the wiring reads the real tcp_egress counters, not a stub. */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_total, 1);
        ASSERT_EQ(st.tcp_flows_rejected, 1);
    }

    /* Release the one slot (close flow #1's stream and wait for the
     * client-visible close), then a THIRD attempt on the same connection
     * must succeed again — the cap releases on destroy, same regression
     * shape as the connect-timeout test above. */
    ASSERT_EQ(xqc_h3_request_close(h.probe.req), 0);
    int flow1_gone = 0;
    for (int i = 0; i < 500 && !flow1_gone; i++) {
        int never = 0;
        harness_pump(&h, &never, 20);
        flow1_gone = h.probe.request_closed;
    }
    ASSERT_EQ(flow1_gone, 1);

    /* The slot's release must be visible in tcp_flows_active too — proves
     * the counter decrements on flow teardown, not just increments on
     * open (a stuck-elevated counter would otherwise silently mislead
     * monitoring long after the flow that caused it is gone). */
    {
        mqvpn_stats_t st;
        memset(&st, 0, sizeof(st));
        ASSERT_EQ(mqvpn_server_get_stats(h.svr, &st), MQVPN_OK);
        ASSERT_EQ(st.tcp_flows_active, 0);
    }

    h.probe.path = path1;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    h.probe.request_closed = 0;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(fd1);
    close(fd2);
    free(h.probe.raw_recv_buf);
    free(second.raw_recv_buf);
}

/* Sanitize-at-consumer (limits follow-up): an INVALID hybrid scalar arriving
 * through the raw file-config bridge (TcpMaxGlobalFlows = 0 — CFG_U32
 * stores it unchecked) must be warn-reset PER FIELD by mqvpn_server_new
 * BEFORE the fd budget is frozen — and ONLY that field: a whole-block
 * default reset would silently drop the operator's egress ACL policy over
 * an unrelated typo (fail-open on the deny direction). Two behavioral pins:
 *   1. the frozen budget is nonzero (came from the DEFAULT cap, not the
 *      invalid 0 — without the consumer-side sanitize it would freeze at 0
 *      and every connect-tcp request would 503 with zero log);
 *   2. the allow hole injected ALONGSIDE the invalid scalar SURVIVES: a
 *      loopback target gets a real 200 — not 403 (which a whole-block
 *      reset wiping the ACL would produce) and not 503 (which the
 *      unsanitized budget-0 config would produce).
 * The warns themselves aren't asserted (the harness pins log_level=ERROR
 * and has no capture hook); the behavioral outcome is the contract. */
TEST(mqvpn_tcp_invalid_hybrid_field_sanitized_acl_survives)
{
    int target_port = 0;
    int listen_fd = open_loopback_listener(&target_port);
    ASSERT_EQ(listen_fd >= 0, 1);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", target_port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_invalid_hybrid_global_cap0),
              0);

    /* Pin 1: budget frozen from the per-field default, not the invalid 0. */
    ASSERT_EQ(mqvpn_server_egress_fd_budget(h.svr) > 0, 1);

    /* Pin 2: 200 — hole survived AND budget admits (403 = ACL wiped by a
     * whole-block reset; 503 = budget frozen at the unsanitized 0). */
    h.probe.path = path;
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request(&h.probe), 0);
    harness_pump(&h, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    close(listen_fd);
}

/* ── Relay: real syscalls against a real TCP peer ──
 *
 * Every test below opens a genuine connect-tcp flow against tcp_sink_t
 * (never against the raw H3 probe's own transport — this exercises
 * tcp_egress.c's send()/recv()/shutdown() calls for real, over loopback). */

/* Test 1: echo roundtrip — proves BOTH relay directions in one shot: the
 * probe's body reaches the sink (downlink), and the sink's echoed reply
 * reaches the probe's H3 response body (uplink). */
TEST(mqvpn_tcp_echo_roundtrip)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "hello mqvpn-tcp relay";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    int got_all = 0;
    for (int i = 0; i < 500 && !got_all; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_all = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_all, 1);
    ASSERT_EQ(h.probe.raw_recv_len, msg_len);
    ASSERT_EQ(memcmp(h.probe.raw_recv_buf, msg, msg_len), 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Test 1b: ONE readable event relays at most TCP_EGRESS_RELAY_BUDGET bytes.
 *
 * The relay loop used to read until the egress socket ran dry. That is right
 * for one flow and wrong for several: an egress socket with a fast peer
 * behind it is refilled about as fast as the loop drains it, so what stops
 * the loop is xquic's send queue — by which point the flow the reactor
 * happened to dispatch first has spent the whole send-queue release, and the
 * other flows on the connection are down to what their H3 write notify can
 * push out of a stash. TCP_EGRESS_RELAY_BUDGET's comment in tcp_egress.h has
 * the mechanism and the xquic side of it.
 *
 * A unit test cannot see the throughput split that comes out of that, but it
 * can see the thing that causes it, so that is what is asserted: queue more
 * than a budget on the egress socket, dispatch exactly ONE readable event,
 * and count what left the socket. Without a budget the answer is "all of it".
 *
 * Deliberately NOT a fairness or throughput assertion — that needs several
 * concurrent flows over real paths, which is netns territory
 * (tests/test_e2e_hybrid_h2.sh, whose iperf3 probes run one flow at a time).
 *
 * The two properties that make the budget a yield rather than a stall are
 * pinned as well: want_read stays armed (the flow is out of budget, not
 * uplink_withheld), and a second event takes the remainder with no re-arm of
 * any kind — the fd is level-triggered in both reactors (EV_PERSIST | EV_READ
 * in platform_linux.c, POLLIN in harness_pump above). */
TEST(mqvpn_tcp_uplink_relay_stops_at_budget)
{
    /* echo=0: the sink accepts and then never touches the connection, so
     * this test body owns the accepted fd and is the only thing writing to
     * it. Nothing is echoed, so the server's egress socket holds exactly
     * what this test puts there and not a byte more. */
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* The accept has to have happened before anything can be written back
     * down the connection (the 200 can beat it: the kernel completes the
     * handshake from the listen backlog, accept() is the sink's own tick). */
    for (int i = 0; i < 200 && sink.conn_fd < 0; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
    }
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* The flow's egress socket: exactly one is registered at this point (one
     * flow, one fd), and its fd_ctx is what the reactor dispatches with. */
    int egress_fd = -1;
    void *egress_ctx = NULL;
    int egress_slots = 0;
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h.egress_fds[i].active) continue;
        egress_slots++;
        egress_fd = h.egress_fds[i].fd;
        egress_ctx = h.egress_fds[i].fd_ctx;
    }
    ASSERT_EQ(egress_slots, 1);
    ASSERT_EQ(h.egress_fds[0].want_read, 1);

    /* One budget plus a little, and deliberately no more: it all has to fit
     * in the egress socket's receive queue with the sink's own send queue
     * left empty, or bytes still in flight would trickle in DURING the
     * dispatch below and the count would measure the kernel instead of the
     * loop. 72 KiB, against a loopback receive queue that defaults to well
     * over that; if some platform's is smaller the two ASSERT_EQs below fail
     * rather than mismeasuring. */
    const size_t flood = (size_t)TCP_EGRESS_RELAY_BUDGET + 8192;
    uint8_t *blob = (uint8_t *)malloc(flood);
    ASSERT_EQ(blob != NULL, 1);
    memset(blob, 0xA5, flood);

    /* NO harness_pump from here to the measurement below: pumping would
     * dispatch the readable event itself and there would be nothing left to
     * count. The bytes reach the egress socket's receive queue through the
     * kernel, which needs no help from the test loop. */
    size_t off = 0;
    for (int i = 0; i < 2000 && off < flood; i++) {
        ssize_t k =
            send(sink.conn_fd, blob + off, flood - off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (k > 0) {
            off += (size_t)k;
            continue;
        }
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(1000);
            continue;
        }
        break;
    }
    ASSERT_EQ(off, flood);

    int q0 = 0;
    for (int i = 0; i < 2000; i++) {
        if (ioctl(egress_fd, FIONREAD, &q0) == 0 && (size_t)q0 >= flood) break;
        usleep(1000);
    }
    /* Everything arrived and nothing is still in flight, so the receive queue
     * is the whole population this one dispatch can draw from. */
    ASSERT_EQ((size_t)q0, flood);

    /* Exactly one readable event, which is what the reactor delivers. */
    mqvpn_server_on_egress_fd_ready(h.svr, egress_fd, egress_ctx, /*readable=*/1,
                                    /*writable=*/0);

    int q1 = 0;
    ASSERT_EQ(ioctl(egress_fd, FIONREAD, &q1), 0);
    size_t consumed = (size_t)q0 - (size_t)q1;

    /* THE ASSERTION. Without the budget this is `flood` — the loop drains the
     * socket — and 73728 > 65536 fails here. */
    if (consumed > (size_t)TCP_EGRESS_RELAY_BUDGET) {
        printf("FAIL\n    %s:%d: one readable event relayed %zu bytes, "
               "budget is %d\n",
               __FILE__, __LINE__, consumed, (int)TCP_EGRESS_RELAY_BUDGET);
        exit(1);
    }

    /* A yield, not a stall. want_read stays armed: the flow is out of budget,
     * not uplink_withheld — the interest helper computes want_read from
     * uplink_withheld, so a 0 here would mean xquic refused the body and the
     * number above measured backpressure rather than the budget. */
    ASSERT_EQ(h.egress_fds[0].want_read, 1);
    /* And the budget was actually spent, so the count above is the budget
     * binding rather than an early exit on a short read. */
    ASSERT_EQ(consumed, (size_t)TCP_EGRESS_RELAY_BUDGET);

    /* The remainder is still there and the next event takes it: a
     * level-triggered fd with bytes left is reported again, with no re-arm. */
    mqvpn_server_on_egress_fd_ready(h.svr, egress_fd, egress_ctx, /*readable=*/1,
                                    /*writable=*/0);
    int q2 = 0;
    ASSERT_EQ(ioctl(egress_fd, FIONREAD, &q2), 0);
    ASSERT_EQ(q2, 0);

    free(blob);
    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Test 2: egress EOF -> pure H3 FIN. The sink closes right after echoing,
 * so the server's egress recv() sees EOF and must map it to
 * send_body(NULL, 0, 1) rather than silently going quiet or resetting the
 * stream. */
TEST(mqvpn_tcp_egress_eof_becomes_h3_fin)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);
    sink.close_after_first_echo = 1;

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "goodbye";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    int fin_seen = 0;
    for (int i = 0; i < 500 && !fin_seen; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        fin_seen = h.probe.raw_recv_fin;
    }
    ASSERT_EQ(fin_seen, 1);
    /* The echoed bytes must have arrived too — the sink closes AFTER
     * echoing, so a correct FIN mapping never truncates them. */
    ASSERT_EQ(h.probe.raw_recv_len, msg_len);
    ASSERT_EQ(memcmp(h.probe.raw_recv_buf, msg, msg_len), 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Test 3: H3 fin (client's send half) -> shutdown(fd, SHUT_WR). The probe
 * fins its OWN send direction after its bytes; the sink must observe a
 * clean half-close (read()==0) only once every byte has arrived (never a
 * premature/truncating shutdown), while the uplink direction (the sink's
 * echoed reply) still completes independently of that half-close. */
TEST(mqvpn_tcp_h3_fin_becomes_shut_wr)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "half close me";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);

    /* Wait for the echo to complete BEFORE fin'ing, proving the uplink
     * direction fully works ahead of (and thus independent of) the
     * downlink half-close below. */
    int got_echo = 0;
    for (int i = 0; i < 500 && !got_echo; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_echo = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_echo, 1);

    ASSERT_EQ(probe_send_fin_retry(&h, &h.probe, 500), 0);

    int eof_seen = 0;
    for (int i = 0; i < 500 && !eof_seen; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        eof_seen = sink.eof_seen;
    }
    ASSERT_EQ(eof_seen, 1);
    /* Not truncated: the sink saw every byte before EOF. */
    ASSERT_EQ((size_t)sink.echoed_bytes, msg_len);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* C1 regression: standalone READ_EMPTY_FIN dispatch.
 *
 * mqvpn_tcp_h3_fin_becomes_shut_wr above sends real body bytes before its
 * fin, so xquic's h3 layer resolves that fin through the ordinary
 * XQC_REQ_NOTIFY_READ_BODY path (recv_body's *fin out-param) — it never
 * proves the OTHER wire shape exists. And critically, probe_send_fin_retry's
 * xqc_h3_request_send_body(req, NULL, 0, 1) does NOT produce that other
 * shape either: traced through xqc_h3_stream_send_data_frame
 * (third_party/xquic/src/http3/xqc_h3_stream.c), a fin-only send_body call
 * still emits a 2-byte H3 DATA frame header (type + zero-length varint)
 * carrying the transport fin — never a truly empty (0-byte) QUIC STREAM
 * frame — so xqc_h3_stream_process_request always sees data_len==2, not 0,
 * and resolves through the ordinary DATA-frame/READ_BODY path regardless of
 * how it's timed relative to prior body bytes (confirmed empirically by
 * instrumenting xqc_h3_stream_process_request while writing this test).
 *
 * The one API that produces a genuinely bare QUIC-level fin with NO H3
 * framing at all is xqc_h3_request_finish (-> xqc_h3_stream_send_finish),
 * which appends a true zero-length var_buf with only the fin bit set — no
 * DATA frame header, nothing else queued. That is what
 * xqc_h3_request_on_recv_empty_fin's data_len==0 branch is actually for, and
 * it's used here (via probe_send_finish_retry) instead of
 * probe_send_fin_retry specifically to hit XQC_REQ_NOTIFY_READ_EMPTY_FIN
 * standalone (verified: read_flag is back to XQC_REQ_NOTIFY_READ_NULL by
 * this point since the header notify already drained via recv_headers and
 * no body was ever sent, satisfying on_recv_empty_fin's "notify only if
 * nothing is still pending application consumption" guard). This is the
 * exact standalone notify C1 fixes mqvpn_server.c's cb_request_read to
 * dispatch (previously only CONNECT_TCP's READ_BODY case was wired, so this
 * notify hit the dispatcher's blanket `if (flag & XQC_REQ_NOTIFY_READ_BODY)`
 * miss and fell all the way to the trailing `return 0`, and
 * shutdown(fd, SHUT_WR) was never issued — the sink would hang waiting for
 * EOF forever). mqvpn's own production code (both client and server) always
 * uses send_body(NULL,0,1) for its uplink/downlink fin, never
 * xqc_h3_request_finish — so this test exercises the dispatch branch
 * directly at the xquic-notify level rather than reproducing a real client
 * wire trace; the de-coalesced e2e half-close test below covers the
 * production send_body(NULL,0,1) shape. */
static int
probe_send_finish_retry(harness_t *h, probe_conn_t *p, int iter_budget)
{
    for (int i = 0; i < iter_budget; i++) {
        ssize_t sent = xqc_h3_request_finish(p->req);
        if (sent >= 0) return 0;
        if (sent != -XQC_EAGAIN) return -1;
        int never = 0;
        harness_pump(h, &never, 20);
    }
    return -1;
}

TEST(mqvpn_tcp_bodiless_fin_becomes_shut_wr)
{
    tcp_sink_t sink;
    /* echo=1, not 0: tcp_sink_pump only latches eof_seen in echo mode (sink
     * mode's accept-only tick never inspects the fd for EOF — see its
     * docstring). No data is ever sent either direction here regardless. */
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* Not a single downlink byte sent before this — the bare finish() below
     * is the ENTIRE downlink content of the stream. */
    ASSERT_EQ(probe_send_finish_retry(&h, &h.probe, 500), 0);

    int eof_seen = 0;
    for (int i = 0; i < 500 && !eof_seen; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        eof_seen = sink.eof_seen;
    }
    ASSERT_EQ(eof_seen, 1);
    ASSERT_EQ((size_t)sink.echoed_bytes, 0); /* nothing was ever sent */

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* The egress socket the server opened for the (single) flow, or NULL. */
static const harness_egress_fd_t *
bp_egress_slot(const harness_t *h)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++)
        if (h->egress_fds[i].active) return &h->egress_fds[i];
    return NULL;
}

/* One slice of the loop every wait below runs: sink accept tick, then pump. */
static void
bp_pump(harness_t *h, tcp_sink_t *sink, int ms)
{
    tcp_sink_pump(sink);
    int never = 0;
    harness_pump(h, &never, ms);
}

/* Test 4: downlink backpressure pause/resume + deferred-shutdown ordering.
 * The sink accepts but NEVER reads and has a 16 KiB receive buffer; the
 * server's egress socket gets a 16 KiB send buffer. The probe sends 2 MiB,
 * far more than the two socket buffers hold, so send()'s EWOULDBLOCK in
 * svr_tcp_egress_drain_body is hit for real and the flow pauses
 * (want_write armed; asserted before the FIN). The 2 MiB fits in the
 * stream window, so the probe can send it all and the FIN while the flow
 * is still paused (before the sink ever drains), exercising the "fin
 * arrives during pause must not shutdown ahead of the still-stashed
 * bytes" ordering. The sink then starts draining and must receive every byte,
 * in order, with nothing lost — which is only possible if the deferred
 * shutdown really waited for the stash to fully flush first. */
TEST(mqvpn_tcp_downlink_backpressure_pause_resume)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */
    /* Inherited by the accepted socket, so set before the server connects. */
    int small_buf = 16 * 1024;
    ASSERT_EQ(
        setsockopt(sink.listen_fd, SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf)),
        0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    /* tcp_sink_pump's accept-only branch (echo=0) still needs to run so the
     * server's egress connect() actually completes. */
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    ASSERT_EQ(setsockopt(slot->fd, SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf)),
              0);

    size_t payload_len = 2 * 1024 * 1024;
    uint8_t *payload = malloc(payload_len);
    ASSERT_EQ(payload != NULL, 1);
    for (size_t i = 0; i < payload_len; i++)
        payload[i] = (uint8_t)(i & 0xFF);

    /* Pumps via harness_pump_with_sink so the sink keeps accept()ing (it's
     * already accepted by now) without ever reading — this is what forces
     * real EWOULDBLOCK on the server's egress send(). iter_budget is
     * generous: each retry slice is 20ms and this may need many while the
     * flow is genuinely paused. */
    int sent_ok = 0;
    {
        size_t off = 0;
        for (int i = 0; i < 5000 && off < payload_len; i++) {
            while (off < payload_len) {
                ssize_t sent = xqc_h3_request_send_body(
                    h.probe.req, (unsigned char *)(payload + off), payload_len - off, 0);
                if (sent == -XQC_EAGAIN) break;
                ASSERT_EQ(sent > 0, 1);
                off += (size_t)sent;
            }
            if (off >= payload_len) break;
            tcp_sink_pump(&sink);
            int never = 0;
            harness_pump(&h, &never, 20);
        }
        sent_ok = (off == payload_len);
    }
    ASSERT_EQ(sent_ok, 1);

    /* The flow must really be paused (send() hit EWOULDBLOCK), with the sink
     * not yet reading: a bounded wait for the want_write interest. */
    for (int i = 0; i < 500 && !slot->want_write; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(slot->want_write, 1);

    /* Fin while the flow is paused — the point of this test. */
    ASSERT_EQ(probe_send_fin_retry(&h, &h.probe, 500), 0);

    /* Now start draining the sink and keep pumping until every byte has
     * arrived (or the budget is exhausted, which fails the length assert
     * below rather than hanging). */
    uint8_t *received = malloc(payload_len);
    ASSERT_EQ(received != NULL, 1);
    size_t received_len = 0;
    for (int i = 0; i < 10000 && received_len < payload_len; i++) {
        tcp_sink_pump(&sink); /* no-op past accept in sink mode */
        if (sink.conn_fd >= 0) {
            uint8_t buf[65536];
            ssize_t n;
            while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
                if (received_len + (size_t)n <= payload_len) {
                    memcpy(received + received_len, buf, (size_t)n);
                }
                received_len += (size_t)n;
            }
        }
        int never = 0;
        harness_pump(&h, &never, 5);
    }

    ASSERT_EQ(received_len, payload_len);
    ASSERT_EQ(memcmp(received, payload, payload_len), 0);

    /* Deferred SHUT_WR must actually land: the fin above was sent while
     * the flow was paused, so the shutdown was deferred until the stash
     * drained — after the last payload byte, the sink must observe a clean
     * half-close (recv()==0). Without this, a broken deferred-shutdown
     * path (or a lost sticky-fin re-report feeding it) would leak the flow
     * half-open while every byte-count assertion above still passed. */
    int shutdown_seen = 0;
    for (int i = 0; i < 500 && !shutdown_seen; i++) {
        if (sink.conn_fd >= 0) {
            uint8_t buf[4096];
            ssize_t n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT);
            if (n == 0) shutdown_seen = 1;
        }
        if (!shutdown_seen) {
            int never = 0;
            harness_pump(&h, &never, 20);
        }
    }
    ASSERT_EQ(shutdown_seen, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(payload);
    free(received);
    free(h.probe.raw_recv_buf);
}

/* 1 if any egress fd the server registered currently asks for writable
 * events — tcp_egress.c only does that for a downlink-paused ACTIVE flow
 * (svr_tcp_egress_update_fd_interest), so this is the harness-visible
 * "the relay hit send() backpressure" signal. */
static int
harness_egress_wants_write(const harness_t *h)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++)
        if (h->egress_fds[i].active && h->egress_fds[i].want_write) return 1;
    return 0;
}

/* Relay-error busy loop (test server, 2026-10-03: ~64k "relay I/O error
 * (errno=32)" lines in under two seconds). A downlink-paused flow keeps
 * want_write armed; when the upstream RSTs the egress socket, a reset
 * socket is level-triggered writable forever, so unless the relay error
 * drops fd interest, every reactor pass re-runs flush_downlink_retry ->
 * send() EPIPE -> on_relay_error until the H3 close notify finally destroys
 * the flow — one round trip to the client away in production, never in
 * this test (the probe is frozen after the RST). The flow must be
 * dispatched exactly once after the RST: the first pass reaches the relay
 * error (the slot is armed, the reset socket is writable, the send fails),
 * and the teardown it triggers must leave nothing to dispatch again. */
TEST(mqvpn_tcp_relay_error_stops_fd_dispatch)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */
    /* A small receive buffer (inherited by the accepted socket, so it must
     * be set before the server connects) makes the server's send() block
     * after a few KiB instead of after loopback's multi-MiB autotuned
     * buffers. */
    int rcvbuf = 4096;
    ASSERT_EQ(setsockopt(sink.listen_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)),
              0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* Upload until the server's send() blocks and it parks the flow with
     * want_write=1 (the same forcing as the backpressure test above, but
     * open-ended: the same chunk is resent until the pause shows up). */
    uint8_t chunk[16384];
    memset(chunk, 0xA5, sizeof(chunk));
    for (int i = 0; i < 2000 && !harness_egress_wants_write(&h); i++) {
        ssize_t sent = xqc_h3_request_send_body(h.probe.req, chunk, sizeof(chunk), 0);
        ASSERT_EQ(sent > 0 || sent == -XQC_EAGAIN, 1);
        int never = 0;
        harness_pump(&h, &never, 20);
    }
    ASSERT_EQ(harness_egress_wants_write(&h), 1);

    /* RST the egress socket: SO_LINGER{on, 0} turns the close into a reset
     * (unread data in the receive buffer would too — this makes it
     * explicit). Freeze the probe first so the server's RESET_STREAM is
     * never answered and the close notify cannot rescue the flow. */
    h.freeze_probe = 1;
    struct linger lg = {.l_onoff = 1, .l_linger = 0};
    ASSERT_EQ(setsockopt(sink.conn_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)), 0);
    close(sink.conn_fd);
    sink.conn_fd = -1;

    h.egress_dispatches = 0;
    for (int i = 0; i < 50; i++) {
        int never = 0;
        harness_pump(&h, &never, 1);
    }
    ASSERT_EQ(h.egress_dispatches, 1);

    h.freeze_probe = 0;
    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Upload-direction backlog cap (test server, 2026-10-03 speedtest: one
 * upload flow's client had handed xquic 11.1 MB while the server had
 * received 1.78 MB, and the speedtest server reset the connection). A stream
 * write frames data as far as flow control allows, and the stock windows are
 * 16 MiB, so without a cap that much can wait unsent in the sender. Here no
 * harness_pump runs after the 200, so no ACK reaches the probe: what it
 * sends is held to its initial congestion window (32 packets under BBR2),
 * and the rest of what send_body accepts is unsent backlog, which must stop
 * at MQVPN_STREAM_UNSENT_PACKETS packets. */
TEST(mqvpn_tcp_uplink_backlog_stops_at_unsent_cap)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    /* No harness_pump from here on. The 24 MiB stop is above the stock
     * stream window, so an uncapped stream ends the loop instead of hanging
     * the test. */
    static uint8_t chunk[65536];
    memset(chunk, 0xA5, sizeof(chunk));
    size_t accepted = 0;
    while (accepted < 24u * 1024 * 1024) {
        ssize_t sent = xqc_h3_request_send_body(h.probe.req, chunk, sizeof(chunk), 0);
        if (sent == -XQC_EAGAIN) break;
        ASSERT_EQ(sent > 0, 1);
        accepted += (size_t)sent;
    }
    /* The cap plus two initial windows: room for the packets already sent
     * and for any cwnd growth from handshake ACKs. */
    const size_t cap_bytes = (size_t)MQVPN_STREAM_UNSENT_PACKETS * MQVPN_MAX_PKT_OUT_SIZE;
    const size_t bound = cap_bytes + 64u * MQVPN_MAX_PKT_OUT_SIZE;
    size_t over_bound = accepted > bound ? accepted : 0;
    ASSERT_EQ(over_bound, 0); /* on failure, prints what was accepted */
    /* ...and it is the cap that stopped it, not something smaller. */
    ASSERT_EQ(accepted > cap_bytes / 2, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* Closing-notify idempotency. (Uplink -XQC_EAGAIN coverage note: the
 * stash-WRITE half of that path — send_body backpressure parking the flow
 * via svr_tcp_egress_stash_uplink — IS exercised by
 * mqvpn_tcp_parked_flow_idle_eviction below, with real H3 window
 * exhaustion, no syscall interposition. What remains uncovered black-box
 * is the stash-FLUSH/resume half: on_h3_writable draining the stash and
 * re-arming want_read once the client reopens its window — the same
 * forcing technique never reopens the window by construction, and the
 * idle sweep collects the flow instead. The e2e/netem chunk owns that
 * resume path.) The probe RESETs its own request mid-relay; the server
 * must tear the flow down exactly once (verified indirectly — a
 * double-destroy would double-free/double-close and show up under the
 * ASan run) and must actually close its egress socket as part of that
 * teardown, which the sink observes as EOF. */
TEST(mqvpn_tcp_closing_notify_idempotent)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    ASSERT_EQ(xqc_h3_request_close(h.probe.req), 0);

    int gone = 0;
    for (int i = 0; i < 500 && !gone; i++) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        gone = sink.eof_seen;
    }
    ASSERT_EQ(gone, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
    free(h.probe.raw_recv_buf);
}

/* ── Limits (Step 2): ACTIVE-flow idle timeout eviction ──
 *
 * TcpIdleTimeoutSec=1. A roundtrip proves the flow is genuinely ACTIVE and
 * refreshes last_activity_us (the idle clock must start counting from the
 * LAST byte moved, not from connect time); then the flow goes quiet. Once
 * idle for longer than the configured timeout, svr_tcp_egress_tick's sweep
 * must close the H3 stream (never a 5xx — a 200 already went out) AND the
 * destroy funnel must actually close() the egress socket, which the sink
 * observes as a clean EOF. */
TEST(mqvpn_tcp_active_idle_timeout_evicts)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/1), 0);

    char path[64];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_idle_timeout_1),
              0);
    h.probe.path = path;
    h.probe.raw_capture = 1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);

    harness_pump_with_sink(&h, &sink, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    const char *msg = "still alive";
    size_t msg_len = strlen(msg);
    ASSERT_EQ(probe_send_body_retry(&h, &h.probe, (const uint8_t *)msg, msg_len, 500), 0);
    int got_echo = 0;
    for (int i = 0; i < 500 && !got_echo; i++) {
        int never = 0;
        harness_pump_with_sink(&h, &sink, &never, 20);
        got_echo = h.probe.raw_recv_len >= msg_len;
    }
    ASSERT_EQ(got_echo, 1);

    /* Now go quiet for longer than the 1s idle timeout. Bound on REAL
     * wall-clock, NOT pump-iteration count: harness_pump credits its budget
     * in intended poll-timeout ms (elapsed += wait_ms), which decouples from
     * real time whenever poll returns early — exactly what QUIC-timer churn
     * on a loaded sanitizer-CI runner produces. The idle sweep is gated on
     * real time (svr_now_us), so this wait must be too, or the
     * iteration budget can expire in <1s of real time and the sweep never
     * fires. 4s real ceiling: a working sweep fires ~1s in; a broken one is
     * still bounded so the suite can't hang. */
    int evicted = 0;
    uint64_t wait_start_us = test_now_us();
    while (!evicted && test_now_us() - wait_start_us < 4000000ull) {
        tcp_sink_pump(&sink);
        int never = 0;
        harness_pump(&h, &never, 20);
        evicted = h.probe.request_closed && sink.eof_seen;
    }
    ASSERT_EQ(h.probe.request_closed, 1);
    ASSERT_EQ(sink.eof_seen, 1);

    /* Regression, same shape as the connect-timeout/global-cap tests: the
     * evicted flow's counters must not be stuck elevated — a fresh
     * connect-tcp request on the same H3 connection still succeeds. */
    tcp_sink_t sink2;
    ASSERT_EQ(tcp_sink_open(&sink2, /*echo=*/1), 0);
    char path2[64];
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink2.port);
    h.probe.path = path2;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink2, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    tcp_sink_close(&sink);
    tcp_sink_close(&sink2);
    free(h.probe.raw_recv_buf);
}

/* Two co-resident ACTIVE flows on the SAME H3 connection, idle clocks
 * ALIGNED to within one pump slice (one byte echoed on each, back-to-back
 * — see below), so both deadlines land inside the same 1s-timeout window
 * and one sweep pass evicts BOTH in the same walk. Walk order is
 * deterministic: the D3 list head-inserts, so the walk visits flow 2 (head)
 * then flow 1 — evicting the head with a LIVE successor is exactly the
 * mid-walk-unlink case the save-next discipline in svr_tcp_egress_tick
 * exists for (on_idle_evict's xqc_h3_request_close can synchronously
 * re-enter the close-notify funnel and unlink+free the flow mid-walk).
 * Honest caveat on "same pass": alignment is to microseconds against a >=1s
 * sweep period, so a tick landing between the two deadlines is vanishingly
 * unlikely but not impossible — what this test pins HARD is head-eviction
 * with a live successor plus both-evicted cleanliness; same-pass
 * co-eviction is the overwhelmingly common execution. Asserts both streams
 * close, both egress sockets really close (sink EOFs), and the CONNECTION
 * itself survives — a subsequent connect-tcp request on it is still
 * serviced with a 200, which also re-pins that both flows' counters were
 * released. The ASan run of this binary covers the no-UAF/no-double-free
 * half of the claim. */
TEST(mqvpn_tcp_two_flow_same_conn_idle_eviction)
{
    tcp_sink_t sink1, sink2;
    ASSERT_EQ(tcp_sink_open(&sink1, /*echo=*/1), 0);
    ASSERT_EQ(tcp_sink_open(&sink2, /*echo=*/1), 0);

    char path1[64], path2[64];
    snprintf(path1, sizeof(path1), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink1.port);
    snprintf(path2, sizeof(path2), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink2.port);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                            harness_cfg_allow_127_idle_timeout_1),
              0);
    h.probe.path = path1;

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    /* Flow 1 (h.probe) and flow 2 (a second request-scoped probe_conn_t on
     * the SAME engine/connection — the global-cap test's idiom). Both reach
     * ACTIVE (200 received ⇒ svr_tcp_egress_on_connected ran). */
    h.probe.raw_capture = 1; /* echoed bytes below bypass the capsule decoder */
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink1, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    probe_conn_t second;
    memset(&second, 0, sizeof(second));
    second.engine = h.probe.engine;
    memcpy(&second.cid, &h.probe.cid, sizeof(second.cid));
    second.protocol = h.probe.protocol;
    second.protocol_len = h.probe.protocol_len;
    snprintf(second.authority, sizeof(second.authority), "%s", h.probe.authority);
    second.path = path2;
    second.raw_capture = 1;
    ASSERT_EQ(probe_open_request_with_body(&second), 0);
    harness_pump_with_sink(&h, &sink2, &second.response_done, 10000);
    ASSERT_EQ(second.response_done, 1);
    ASSERT_STREQ(second.status, "200");

    /* Align the two idle clocks: one byte on EACH flow, submitted
     * back-to-back with no pump in between — the server relays both in the
     * same engine pass, so both last_activity_us stamps land microseconds
     * apart (the two 200s above, by contrast, are a full pump roundtrip
     * apart). A fresh post-200 stream window always accepts 1 byte. */
    ASSERT_EQ(xqc_h3_request_send_body(h.probe.req, (unsigned char *)"x", 1, 0), 1);
    ASSERT_EQ(xqc_h3_request_send_body(second.req, (unsigned char *)"y", 1, 0), 1);
    {
        int both_echoed = 0;
        for (int i = 0; i < 500 && !both_echoed; i++) {
            tcp_sink_pump(&sink1);
            tcp_sink_pump(&sink2);
            int never = 0;
            harness_pump(&h, &never, 20);
            both_echoed = sink1.echoed_bytes >= 1 && sink2.echoed_bytes >= 1;
        }
        ASSERT_EQ(both_echoed, 1); /* both flows refreshed, now aligned */
    }

    /* Quiet from here on; both deadlines expire together, so the sweep
     * evicts the head (flow 2) and then its live walk-successor (flow 1)
     * in the same pass. Wait for all four observables; keep pumping both
     * sinks so their EOFs land. Real-wall-clock bound, not iteration count
     * — see the idle-timeout-evicts test for why (harness_pump's budget
     * accounting decouples from real time under CI poll churn). */
    int all_gone = 0;
    uint64_t wait_start_us = test_now_us();
    while (!all_gone && test_now_us() - wait_start_us < 4000000ull) {
        tcp_sink_pump(&sink1);
        tcp_sink_pump(&sink2);
        int never = 0;
        harness_pump(&h, &never, 20);
        all_gone = h.probe.request_closed && second.request_closed && sink1.eof_seen &&
                   sink2.eof_seen;
    }
    ASSERT_EQ(h.probe.request_closed, 1);
    ASSERT_EQ(second.request_closed, 1);
    ASSERT_EQ(sink1.eof_seen, 1);
    ASSERT_EQ(sink2.eof_seen, 1);

    /* Connection survives the double eviction: a fresh request on it is
     * still serviced end-to-end. */
    tcp_sink_t sink3;
    ASSERT_EQ(tcp_sink_open(&sink3, /*echo=*/1), 0);
    char path3[64];
    snprintf(path3, sizeof(path3), "/.well-known/mqvpn/tcp/127.0.0.1/%d/", sink3.port);
    h.probe.path = path3;
    h.probe.response_done = 0;
    h.probe.status[0] = '\0';
    h.probe.request_closed = 0;
    ASSERT_EQ(probe_open_request_with_body(&h.probe), 0);
    harness_pump_with_sink(&h, &sink3, &h.probe.response_done, 10000);
    ASSERT_EQ(h.probe.response_done, 1);
    ASSERT_STREQ(h.probe.status, "200");

    harness_stop(&h);
    tcp_sink_close(&sink1);
    tcp_sink_close(&sink2);
    tcp_sink_close(&sink3);
    free(h.probe.raw_recv_buf);
    free(second.raw_recv_buf);
}

/* ── Limits: parked-flow eviction ──
 *
 * A flow parked by UPLINK backpressure (uplink_withheld=1: the server's
 * send_body() to the client is -XQC_EAGAIN'ing because the client's H3
 * receive window is full AND the client never reads to reopen it) has no
 * recovery path of its own — want_read is dropped for the egress fd, so the
 * server never even looks at that socket again. The ACTIVE idle sweep is
 * its ONLY collector, which is exactly what last_activity_us's "no bytes
 * moved, no refresh" rule (see that field's comment in tcp_egress.c) is for.
 *
 * Forced black-box, no syscall interposition needed: the probe opens its
 * request with a per-stream receive rate (so the stream window is small,
 * not the 16 MiB default) and never reads, so xquic never sends a
 * MAX_STREAM_DATA update and the window never reopens. The sink floods the
 * egress connection until the relay's send_body() returns a real -XQC_EAGAIN
 * and the flow parks (want_read dropped, asserted before the idle check).
 * What a parked flow holds is bounded by the H3 receive-buffer limit plus
 * that stream window. */
TEST(mqvpn_tcp_parked_flow_idle_eviction)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* we drive sends manually below */

    harness_t h;
    harness_probe_opts_t opts = {.recv_rate_bytes_per_sec = 125000000};
    ASSERT_EQ(harness_start_opts(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                                 harness_cfg_allow_127_idle_timeout_1, &opts),
              0);

    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    r.reading = 0; /* the probe never reads the body */
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    /* Flood from the sink's side until the relay parks the flow (read
     * interest dropped), bounded in real time. */
    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    uint8_t junk[65536];
    memset(junk, 0x5a, sizeof(junk));
    uint64_t t0 = test_now_us();
    while (slot->want_read && test_now_us() - t0 < 5000000ull) {
        (void)send(sink.conn_fd, junk, sizeof(junk), MSG_DONTWAIT | MSG_NOSIGNAL);
        bp_pump(&h, &sink, 5);
    }
    ASSERT_EQ(slot->want_read, 0);

    /* Quiet now: no more sink sends, no probe reads. Bounded wait for the
     * idle sweep, the flow's only collector. Checks both sides: the sink's
     * real fd close AND the probe's H3 stream close (a server-initiated
     * stream close/reset is a control-frame operation, not subject to the
     * stream-data flow control that's stuck full here). */
    /* Real-wall-clock bound, not iteration count — the idle sweep fires on
     * real time (svr_now_us), while harness_pump's budget accounting can run
     * ahead of real time under CI poll churn (see idle-timeout-evicts). */
    int sink_eof = 0;
    uint64_t wait_start_us = test_now_us();
    while (!(sink_eof && r.closed) && test_now_us() - wait_start_us < 4000000ull) {
        int never = 0;
        harness_pump(&h, &never, 20);
        if (!sink_eof) {
            uint8_t buf[4096];
            ssize_t n;
            while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {}
            if (n == 0) sink_eof = 1;
        }
    }
    ASSERT_EQ(sink_eof, 1);
    ASSERT_EQ(r.closed, 1);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Uplink: the destination never reads, so the sender must stop. The bytes
 * xquic accepts are bounded by what the path can hold (stream window, the
 * H3 body buffer, one relay stash, the two socket queues); once the
 * destination reads, everything accepted arrives intact. */
TEST(mqvpn_tcp_uplink_stalled_destination_is_bounded)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0); /* never reads */

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    enum { CHUNK = 65536 };
    const uint64_t total = 64ull << 20;
    uint8_t chunk[CHUNK];
    uint64_t off = 0, since_pump = 0;
    uint64_t eagain_since = 0, t0 = test_now_us();
    int stalled = 0;
    /* No time limit, which a slow build would hit: the loop ends on a stall,
     * or once all of `total` is accepted, which fails the bound below. */
    while (off < total) {
        size_t n = (size_t)(total - off < CHUNK ? total - off : CHUNK);
        for (size_t i = 0; i < n; i++)
            chunk[i] = bp_pat(off + i);
        ssize_t sent = xqc_h3_request_send_body(r.req, chunk, n, 0);
        if (sent > 0) {
            off += (uint64_t)sent;
            since_pump += (uint64_t)sent;
            eagain_since = 0;
            if (since_pump >= 256 * 1024) {
                since_pump = 0;
                int never = 0;
                harness_pump(&h, &never, 1);
            }
            continue;
        }
        ASSERT_EQ(sent, -XQC_EAGAIN);
        uint64_t now = test_now_us();
        if (!eagain_since) eagain_since = now;
        if (now - eagain_since >= 2000000ull) {
            stalled = 1;
            break;
        }
        bp_pump(&h, &sink, 5);
    }

    const harness_egress_fd_t *slot = bp_egress_slot(&h);
    ASSERT_EQ(slot != NULL, 1);
    uint64_t bound = (16ull << 20) + 64 * 1024 + 4096 + 16384 +
                     (uint64_t)bp_queue_bytes(sink.conn_fd, SIOCINQ) +
                     (uint64_t)bp_queue_bytes(slot->fd, SIOCOUTQ) + (1ull << 20);
    ASSERT_EQ(off <= bound, 1);
    ASSERT_EQ(stalled, 1);

    /* The destination starts reading: everything accepted arrives, intact. */
    uint64_t got = 0;
    int bad = 0;
    uint8_t buf[65536];
    t0 = test_now_us();
    while (got < off && test_now_us() - t0 < 30000000ull) {
        ssize_t n;
        while ((n = recv(sink.conn_fd, buf, sizeof(buf), MSG_DONTWAIT)) > 0) {
            for (ssize_t i = 0; i < n; i++)
                if (buf[i] != bp_pat(got + (uint64_t)i)) bad = 1;
            got += (uint64_t)n;
        }
        bp_pump(&h, &sink, 5);
    }
    ASSERT_EQ(got, off);
    ASSERT_EQ(bad, 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* Downlink: the probe stops reading, so the server must stop reading the
 * destination and the destination's send() must block. Resuming the read
 * from outside any callback must wake the engine at once and finish the
 * transfer. */
TEST(mqvpn_tcp_downlink_stalled_probe_resumes)
{
    tcp_sink_t sink;
    ASSERT_EQ(tcp_sink_open(&sink, /*echo=*/0), 0);

    harness_t h;
    ASSERT_EQ(harness_start(&h, "mqvpn-tcp", 9, /*auto_open=*/0, harness_cfg_allow_127),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    probe_req_t r;
    ASSERT_EQ(probe_open_tcp_request(&h, &r, (uint16_t)sink.port), 0);
    r.reading = 0; /* the probe never reads the body */
    r.check_pattern = 1;
    for (int i = 0; i < 500 && !r.status[0]; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_STREQ(r.status, "200");
    for (int i = 0; i < 100 && sink.conn_fd < 0; i++)
        bp_pump(&h, &sink, 20);
    ASSERT_EQ(sink.conn_fd >= 0, 1);

    const uint64_t total = 64ull << 20;
    uint64_t sent = 0;
    uint8_t chunk[65536];

    /* A sustained stall: read interest off for 500 ms straight while the
     * destination's send() is blocked (a momentarily full send queue turns
     * interest back on; exhausted flow-control credit does not). */
    uint64_t t0 = test_now_us(), off_since = 0;
    int stalled = 0, dst_blocked = 0;
    while (!stalled && test_now_us() - t0 < 10000000ull) {
        dst_blocked = 0;
        while (sent < total) {
            size_t n =
                (size_t)(total - sent < sizeof(chunk) ? total - sent : sizeof(chunk));
            for (size_t i = 0; i < n; i++)
                chunk[i] = bp_pat(sent + i);
            ssize_t w = send(sink.conn_fd, chunk, n, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w > 0) {
                sent += (uint64_t)w;
                continue;
            }
            ASSERT_EQ(errno == EAGAIN || errno == EWOULDBLOCK, 1);
            dst_blocked = 1;
            break;
        }
        bp_pump(&h, &sink, 2);
        const harness_egress_fd_t *slot = bp_egress_slot(&h);
        if (slot && !slot->want_read) {
            if (!off_since) off_since = test_now_us();
            if (dst_blocked && test_now_us() - off_since >= 500000ull) stalled = 1;
        } else {
            off_since = 0;
        }
    }
    ASSERT_EQ(stalled, 1);
    ASSERT_EQ(r.body_rcvd, 0);
    ASSERT_EQ(harness_held_bytes(&h, &sink, (size_t)sent) > 0, 1);

    /* Resume outside any callback: the engine must ask to run right away. */
    uint64_t wakes = h.probe_wake_count;
    uint8_t buf[4096];
    unsigned char fin = 0;
    ssize_t n;
    while ((n = xqc_h3_request_recv_body(r.req, buf, sizeof(buf), &fin)) > 0) {
        for (ssize_t i = 0; i < n; i++)
            if (buf[i] != bp_pat(r.body_rcvd + (uint64_t)i)) {
                printf("FAIL\n    %s:%d: body pattern broken at %llu\n", __FILE__,
                       __LINE__, (unsigned long long)(r.body_rcvd + (uint64_t)i));
                exit(1);
            }
        r.body_rcvd += (size_t)n;
    }
    ASSERT_EQ(n, -XQC_EAGAIN);
    ASSERT_EQ(h.probe_wake_count > wakes, 1);
    ASSERT_EQ(h.probe_last_wake_us <= 1000, 1);
    r.reading = 1;

    /* Fail on a stall, not on a slow build: the deadline restarts on progress. */
    size_t last_rcvd = r.body_rcvd;
    t0 = test_now_us();
    while (r.body_rcvd < total && test_now_us() - t0 < 10000000ull) {
        if (r.body_rcvd != last_rcvd) {
            last_rcvd = r.body_rcvd;
            t0 = test_now_us();
        }
        while (sent < total) {
            size_t m =
                (size_t)(total - sent < sizeof(chunk) ? total - sent : sizeof(chunk));
            for (size_t i = 0; i < m; i++)
                chunk[i] = bp_pat(sent + i);
            ssize_t w = send(sink.conn_fd, chunk, m, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w <= 0) break;
            sent += (uint64_t)w;
        }
        bp_pump(&h, &sink, 2);
    }
    ASSERT_EQ(sent, total);
    ASSERT_EQ(r.body_rcvd, total);
    ASSERT_EQ(r.bad_pattern, 0);

    harness_stop(&h);
    tcp_sink_close(&sink);
}

/* The head-of-line tests measure time, which MSan stretches about 100x, so
 * an MSan build leaves them out. */
#define MQVPN_TEST_MSAN 0
#ifdef __has_feature /* nested: gcc 13 has no __has_feature and cannot parse it */
#  if __has_feature(memory_sanitizer)
#    undef MQVPN_TEST_MSAN
#    define MQVPN_TEST_MSAN 1
#  endif
#endif

#if !MQVPN_TEST_MSAN
/* Head-of-line blocking: with a connection receive-rate limit the connection
 * window is small, and every flow's share of it is a quarter. Flows whose
 * reader stalled must not stop a flow that keeps reading. */
#  define HOL_MAX_FLOWS 4

typedef struct {
    tcp_sink_t sink;
    probe_req_t r;
    uint64_t sent;
} hol_flow_t;

static void
hol_pump(harness_t *h, hol_flow_t *f, int nf, int ms)
{
    for (int i = 0; i < nf; i++)
        tcp_sink_pump(&f[i].sink);
    int never = 0;
    harness_pump(h, &never, ms);
}

static const harness_egress_fd_t *
hol_egress_slot(const harness_t *h, const tcp_sink_t *sink)
{
    for (int i = 0; i < HARNESS_MAX_EGRESS_FDS; i++) {
        if (!h->egress_fds[i].active) continue;
        struct sockaddr_in a;
        socklen_t al = sizeof(a);
        if (getpeername(h->egress_fds[i].fd, (struct sockaddr *)&a, &al) == 0 &&
            ntohs(a.sin_port) == sink->port)
            return &h->egress_fds[i];
    }
    return NULL;
}

/* Opens flow f[i] (a sink and a request to it) and waits until it is ACTIVE. */
static void
hol_open(harness_t *h, hol_flow_t *f, int i)
{
    hol_flow_t *x = &f[i];
    x->sent = 0;
    if (tcp_sink_open(&x->sink, /*echo=*/0) != 0 ||
        probe_open_tcp_request(h, &x->r, (uint16_t)x->sink.port) != 0) {
        printf("FAIL\n    %s:%d: cannot open flow %d\n", __FILE__, __LINE__, i + 1);
        exit(1);
    }
    for (int k = 0; k < 500 && !x->r.status[0]; k++)
        hol_pump(h, f, i + 1, 20);
    ASSERT_STREQ(x->r.status, "200");
    for (int k = 0; k < 100 && x->sink.conn_fd < 0; k++)
        hol_pump(h, f, i + 1, 20);
    ASSERT_EQ(x->sink.conn_fd >= 0, 1);
}

/* The sink offers pattern bytes up to `total`; returns once nothing more fits. */
static void
hol_sink_send(hol_flow_t *x, uint64_t total, int *blocked)
{
    uint8_t chunk[65536];
    *blocked = 0;
    while (x->sent < total) {
        size_t n =
            (size_t)(total - x->sent < sizeof(chunk) ? total - x->sent : sizeof(chunk));
        for (size_t k = 0; k < n; k++)
            chunk[k] = bp_pat(x->sent + k);
        ssize_t w = send(x->sink.conn_fd, chunk, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w <= 0) {
            ASSERT_EQ(errno == EAGAIN || errno == EWOULDBLOCK, 1);
            *blocked = 1;
            return;
        }
        x->sent += (uint64_t)w;
    }
}

/* Flow f[i], whose probe never reads, stalls: its egress fd keeps read
 * interest off for 500 ms straight while the sink's send() is blocked. */
static void
hol_stall(harness_t *h, hol_flow_t *f, int i)
{
    hol_flow_t *x = &f[i];
    x->r.reading = 0;
    uint64_t t0 = test_now_us(), off_since = 0;
    int stalled = 0;
    while (!stalled && test_now_us() - t0 < 10000000ull) {
        int blocked;
        hol_sink_send(x, 64ull << 20, &blocked);
        hol_pump(h, f, i + 1, 2);
        const harness_egress_fd_t *slot = hol_egress_slot(h, &x->sink);
        if (slot && !slot->want_read) {
            if (!off_since) off_since = test_now_us();
            if (blocked && test_now_us() - off_since >= 500000ull) stalled = 1;
        } else {
            off_since = 0;
        }
    }
    ASSERT_EQ(stalled, 1);
    ASSERT_EQ(x->r.body_rcvd, 0);
    ASSERT_EQ(harness_held_bytes(h, &x->sink, (size_t)x->sent) > 0, 1);
}

/* `nstall` flows stall (with s2c delay `delay_us`, lowered to `drop_to_us`
 * afterwards when non-zero); the next flow then downloads 4 MiB, intact,
 * within `limit_us`. */
static void
hol_run(int nstall, uint32_t delay_us, uint32_t drop_to_us, uint64_t limit_us)
{
    harness_probe_opts_t opts = {.recv_rate_bytes_per_sec = 125000000,
                                 .s2c_delay_us = delay_us};
    harness_t h;
    ASSERT_EQ(harness_start_opts(&h, "mqvpn-tcp", 9, /*auto_open=*/0,
                                 harness_cfg_allow_127, &opts),
              0);
    harness_pump(&h, &h.probe.handshake_done, 10000);
    ASSERT_EQ(h.probe.handshake_done, 1);

    hol_flow_t f[HOL_MAX_FLOWS];
    for (int i = 0; i < nstall; i++) {
        hol_open(&h, f, i);
        hol_stall(&h, f, i);
    }
    if (drop_to_us) {
        h.s2c_delay_us = drop_to_us;
        uint64_t t0 = test_now_us();
        while (test_now_us() - t0 < 2000000ull)
            hol_pump(&h, f, nstall, 5);
    }

    const uint64_t total = 4ull << 20;
    hol_flow_t *m = &f[nstall];
    hol_open(&h, f, nstall);
    m->r.check_pattern = 1;
    uint64_t t0 = test_now_us();
    while (m->r.body_rcvd < total && test_now_us() - t0 < limit_us) {
        int blocked;
        hol_sink_send(m, total, &blocked);
        hol_pump(&h, f, nstall + 1, 2);
    }
    ASSERT_EQ(m->r.body_rcvd, total);
    ASSERT_EQ(m->r.bad_pattern, 0);

    /* The stalled flows were held the whole time, not reset or closed. */
    for (int i = 0; i < nstall; i++) {
        ASSERT_EQ(f[i].r.closed, 0);
        ASSERT_EQ(f[i].r.body_rcvd, 0);
        const harness_egress_fd_t *slot = hol_egress_slot(&h, &f[i].sink);
        ASSERT_EQ(slot != NULL, 1);
        ASSERT_EQ(slot->want_read, 0);
    }

    harness_stop(&h);
    for (int i = 0; i <= nstall; i++)
        tcp_sink_close(&f[i].sink);
}

TEST(mqvpn_tcp_hol_one_stalled_flow)
{
    hol_run(1, 30000, 0, 5000000ull);
}

TEST(mqvpn_tcp_hol_three_stalled_flows)
{
    hol_run(3, 30000, 0, 10000000ull);
}

TEST(mqvpn_tcp_hol_rtt_drop)
{
    hol_run(1, 60000, 2000, 5000000ull);
}

#endif /* !MQVPN_TEST_MSAN */

/* ── svr_tcp_egress_errno_to_status — pure function ── */

TEST(errno_to_status_maps_known_codes)
{
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ECONNREFUSED), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ETIMEDOUT), 504);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(ENETUNREACH), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(EHOSTUNREACH), 502);
    ASSERT_EQ(svr_tcp_egress_errno_to_status(EACCES), 502); /* default bucket */
}

/* Regression: a non-tunnel stream closing on the SAME H3 connection as an
 * established CONNECT-IP tunnel must NOT clear tunnel_established (the
 * hybrid client multiplexes per-flow mqvpn-tcp requests onto the tunnel
 * connection, and 501'd unknown requests close promptly too). Guards the
 * role gate in mqvpn_server.c's cb_request_close. */
TEST(non_tunnel_close_keeps_tunnel_established)
{
    harness_t h;
    ASSERT_EQ(harness_start(&h, "something-bogus", strlen("something-bogus"),
                            /*auto_open=*/0, NULL),
              0);
    probe_conn_t *p = &h.probe;

    /* 1. Handshake, then a genuine CONNECT-IP tunnel (200 + ADDRESS_ASSIGN). */
    harness_pump(&h, &p->handshake_done, 10000);
    ASSERT_EQ(p->handshake_done, 1);
    ASSERT_EQ(probe_open_connect_ip(p), 0);
    harness_pump(&h, &p->tunnel_ready, 10000);
    ASSERT_EQ(p->tunnel_ready, 1);
    ASSERT_STREQ(p->status, "200");

    /* 2. Baseline: the tunnel forwards inner-IP datagrams to tun_output. */
    g_tun_output_count = 0;
    int forwarded = 0;
    for (int i = 0; i < 40 && !forwarded; i++) {
        ASSERT_EQ(probe_send_inner_ipv4(p), 0);
        harness_pump(&h, &g_tun_output_count, 50);
        forwarded = g_tun_output_count > 0;
    }
    ASSERT_EQ(forwarded, 1);

    /* 3. Bogus request on the SAME connection → 501, fin both ways; wait
     * for the client-side close of that request, then pump a little more
     * so the server-side stream close definitely lands too. */
    p->response_done = 0;
    p->status[0] = '\0';
    p->request_closed = 0;
    ASSERT_EQ(probe_open_request(p), 0);
    harness_pump(&h, &p->request_closed, 10000);
    ASSERT_EQ(p->request_closed, 1);
    ASSERT_STREQ(p->status, "501");
    int never = 0;
    harness_pump(&h, &never, 200);

    /* 4. The tunnel must still forward. */
    g_tun_output_count = 0;
    forwarded = 0;
    for (int i = 0; i < 40 && !forwarded; i++) {
        ASSERT_EQ(probe_send_inner_ipv4(p), 0);
        harness_pump(&h, &g_tun_output_count, 50);
        forwarded = g_tun_output_count > 0;
    }
    ASSERT_EQ(forwarded, 1);

    harness_stop(&h);
}

/* The IPv6 ADDRESS_ASSIGN must be this client's own /128 — see the comment
 * at the capsule byte in mqvpn_server.c (RFC 9484 §4.7.1). */
TEST(connect_ip_v6_address_assign_is_slash_128)
{
    harness_t h;
    ASSERT_EQ(harness_start(&h, "unused-protocol", strlen("unused-protocol"),
                            /*auto_open=*/0, harness_cfg_subnet6),
              0);
    probe_conn_t *p = &h.probe;

    harness_pump(&h, &p->handshake_done, 10000);
    ASSERT_EQ(p->handshake_done, 1);
    ASSERT_EQ(probe_open_connect_ip(p), 0);
    harness_pump(&h, &p->assigned6_seen, 10000);
    ASSERT_EQ(p->tunnel_ready, 1);
    ASSERT_STREQ(p->status, "200");
    ASSERT_EQ(p->assigned6_seen, 1);
    ASSERT_EQ(p->assigned_prefix6, 128);

    harness_stop(&h);
}

/* ── ACL decision core (pure, no live mqvpn_server_t) ── */

/* Builds a 16-byte network-order address (v4 in [0..3], rest zero) — the
 * same layout svr_tcp_egress_acl_decide's `addr` param and
 * mqvpn_cidr_entry_t.net both use, so no host-order round trip is needed
 * anywhere in these tests. */
static void
ipv4_addr(unsigned a, unsigned b, unsigned c, unsigned d, uint8_t out[16])
{
    memset(out, 0, 16);
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
}

/* TEST-NET-2 (RFC 5737), 198.51.100.0/24: a neutral stand-in tunnel subnet
 * that never overlaps the default-deny ranges or the public/RFC1918 IPs
 * used below — isolates each ACL branch under test from the others. */
static const mqvpn_cidr_entry_t NEUTRAL_TUNNEL = {4, 24, {198, 51, 100}};

TEST(acl_blocks_rfc1918)
{
    uint8_t addr[16];
    ipv4_addr(10, 0, 0, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_blocks_loopback)
{
    uint8_t addr[16];
    ipv4_addr(127, 0, 0, 1, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_allow_punches_hole)
{
    mqvpn_cidr_entry_t allow[1] = {{4, 8, {10}}};
    uint8_t addr[16];
    ipv4_addr(10, 0, 0, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, allow, 1, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_blocks_own_tunnel_subnet)
{
    /* TEST-NET-3 (RFC 5737) as the tunnel subnet this time — outside every
     * DEFAULT_DENY_V4 entry, so a deny here can only be the tunnel-subnet
     * check, not an incidental default-deny match. No egress_deny at all. */
    mqvpn_cidr_entry_t tunnel = {4, 24, {203, 0, 113}};
    uint8_t addr[16];
    ipv4_addr(203, 0, 113, 5, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &tunnel);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_default_allows_public_ip)
{
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_blocks_this_network)
{
    /* 0.0.0.0 is not a dead address: Linux connect() to it reaches
     * localhost, so it must hit the 0.0.0.0/8 default-deny row or the
     * loopback protection is bypassable. */
    uint8_t addr[16];
    ipv4_addr(0, 0, 0, 0, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_blocks_reserved_240)
{
    uint8_t addr[16];
    ipv4_addr(240, 0, 0, 1, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_deny_blocks_public_ip)
{
    /* egress_deny must be reachable past the default-deny table: a target
     * OUTSIDE every built-in range is denied only by the configured list. */
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {8, 8, 8, 8}}};
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, NULL, 0, deny, 1, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_allow_beats_deny)
{
    /* Precedence pin: the SAME range in both lists resolves to allowed,
     * because allow is checked before both the default-deny table and the
     * configured deny list (spec'd order — see acl_decide's docstring). */
    mqvpn_cidr_entry_t allow[1] = {{4, 32, {8, 8, 8, 8}}};
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {8, 8, 8, 8}}};
    uint8_t addr[16];
    ipv4_addr(8, 8, 8, 8, addr);
    int allowed = svr_tcp_egress_acl_decide(4, addr, allow, 1, deny, 1, &NEUTRAL_TUNNEL);
    ASSERT_EQ(allowed, 1);
}

/* ── ACL decision core, IPv6 (Task 6.1 — family-aware acl_decide +
 * DEFAULT_DENY_V6) ── */

/* Builds a 16-byte network-order v6 address via inet_pton — the v6
 * counterpart of ipv4_addr() above. */
static void
ipv6_addr(const char *literal, uint8_t out[16])
{
    struct in6_addr a6;
    ASSERT_EQ(inet_pton(AF_INET6, literal, &a6), 1);
    memcpy(out, a6.s6_addr, 16);
}

/* RFC 3849 documentation prefix (2001:db8::/32): a neutral stand-in tunnel
 * subnet that never overlaps DEFAULT_DENY_V6 or the public GUAs used below
 * — the v6 counterpart of NEUTRAL_TUNNEL (TEST-NET-2) above. */
static const mqvpn_cidr_entry_t NEUTRAL_TUNNEL_V6 = {6, 32, {0x20, 0x01, 0x0d, 0xb8}};

TEST(acl_v6_blocks_loopback)
{
    uint8_t addr[16];
    ipv6_addr("::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_link_local)
{
    uint8_t addr[16];
    ipv6_addr("fe80::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_link_local)
{
    /* fe80::/10 covers byte[1] in [0x80,0xBF] (top 2 bits == '10'); 0xC0 is
     * one bit past the boundary and must NOT be denied by this row —
     * exercises the /10 (non-byte-aligned) mask precisely. */
    uint8_t addr[16];
    ipv6_addr("fec0::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_ula_fc00)
{
    uint8_t addr[16];
    ipv6_addr("fc00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_ula_fd00)
{
    /* fc00::/7 (not /8) must cover BOTH halves RFC 4193 splits ULA into —
     * pins the /7 width specifically. */
    uint8_t addr[16];
    ipv6_addr("fd00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_ula)
{
    /* fc00::/7's covered top-7-bit pattern is 0xFC/0xFD only; 0xFE is one
     * bit past the boundary (and doesn't collide with ff00::/8 multicast
     * either) — must NOT be denied by the ULA row. */
    uint8_t addr[16];
    ipv6_addr("fe00::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_multicast)
{
    uint8_t addr[16];
    ipv6_addr("ff02::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_unspecified)
{
    uint8_t addr[16];
    ipv6_addr("::", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_blocks_v4_mapped)
{
    uint8_t addr[16];
    ipv6_addr("::ffff:1.2.3.4", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allows_just_outside_v4_mapped)
{
    /* ::ffff:0:0/96 keys off bytes[10..11] == 0xff,0xff; one byte off (0xfe
     * instead of 0xff at byte 11) must NOT be denied by this row. */
    uint8_t addr[16];
    ipv6_addr("::fffe:1.2.3.4", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_default_allows_public_gua)
{
    /* Default-*allow* parity with v4: a public GUA outside every
     * DEFAULT_DENY_V6 row is reachable with no config at all. */
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr); /* Cloudflare GUA */
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_allow_punches_hole)
{
    mqvpn_cidr_entry_t allow[1] = {{6, 7, {0xfc}}}; /* fc00::/7 */
    uint8_t addr[16];
    ipv6_addr("fc00::5", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, allow, 1, NULL, 0, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_blocks_own_tunnel_subnet)
{
    /* A distinct docs sub-range (2001:db8:dead::/48), separate from
     * NEUTRAL_TUNNEL_V6 (2001:db8::/32) — mirrors the v4
     * acl_blocks_own_tunnel_subnet test's use of a dedicated `tunnel` var
     * distinct from NEUTRAL_TUNNEL. */
    mqvpn_cidr_entry_t tunnel = {6, 48, {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad}};
    uint8_t addr[16];
    ipv6_addr("2001:db8:dead::5", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &tunnel);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_deny_blocks_public_ip)
{
    /* egress_deny must be reachable past the default-deny table: a target
     * OUTSIDE every built-in v6 range is denied only by the configured
     * list. */
    mqvpn_cidr_entry_t deny[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, NULL, 0, deny, 1, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 0);
}

TEST(acl_v6_allow_beats_deny)
{
    /* Precedence pin (v6): the SAME range in both lists resolves to
     * allowed, same order as the v4 acl_allow_beats_deny test. */
    mqvpn_cidr_entry_t allow[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    mqvpn_cidr_entry_t deny[1] = {{6, 32, {0x26, 0x06, 0x47, 0x00}}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed =
        svr_tcp_egress_acl_decide(6, addr, allow, 1, deny, 1, &NEUTRAL_TUNNEL_V6);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_tunnel_unset_allows_public_gua)
{
    /* The has_v6-gate regression (spec's central concern): when Subnet6 is
     * unconfigured, svr_get_egress_policy emits tunnels[1] with family == 0
     * (see mqvpn_server.c). Mirror that EXACT shape here directly against
     * acl_decide and confirm a v6 GUA egress target is allowed, not
     * silently denied by an ungated tunnel-match. */
    mqvpn_cidr_entry_t tunnel_unset;
    memset(&tunnel_unset, 0, sizeof(tunnel_unset)); /* family == 0: unset sentinel */
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &tunnel_unset);
    ASSERT_EQ(allowed, 1);
}

TEST(acl_v6_ungated_prefix0_would_deny_all_regression)
{
    /* Contrast case, kept as a tripwire: if svr_get_egress_policy's "Subnet6
     * unset" branch ever regressed to emitting {family=6, prefix_len=0}
     * instead of {family=0}, mqvpn_cidr_match would treat it as ::/0 —
     * matching EVERY v6 address and silently denying ALL v6 egress. Pinned
     * here so a future refactor of that branch trips this test instead of a
     * production incident. */
    mqvpn_cidr_entry_t bad_tunnel = {6, 0, {0}};
    uint8_t addr[16];
    ipv6_addr("2606:4700::1", addr);
    int allowed = svr_tcp_egress_acl_decide(6, addr, NULL, 0, NULL, 0, &bad_tunnel);
    ASSERT_EQ(allowed, 0); /* demonstrates the bug this gate prevents */
}

/* ── svr_tcp_egress_acl_decide_target — the whole target, embedded IPv4 included ── */

/* Decides `literal` (v4 or v6 text) as the request path does: tunnels[0] is
 * `tunnel_v4`, tunnels[1] is NEUTRAL_TUNNEL_V6, and is_local carries the
 * platform's answers for the target and for the IPv4 address inside it. */
static int
decide_target_as(const char *literal, const mqvpn_cidr_entry_t *allow, int n_allow,
                 const mqvpn_cidr_entry_t *deny, int n_deny,
                 const mqvpn_cidr_entry_t *tunnel_v4, const uint8_t is_local[2])
{
    const mqvpn_cidr_entry_t tunnels[2] = {*tunnel_v4, NEUTRAL_TUNNEL_V6};
    uint8_t addr[16] = {0};
    uint8_t family = strchr(literal, ':') ? 6 : 4;
    if (family == 6)
        ipv6_addr(literal, addr);
    else
        ASSERT_EQ(inet_pton(AF_INET, literal, addr), 1);
    return svr_tcp_egress_acl_decide_target(family, addr, allow, n_allow, deny, n_deny,
                                            tunnels, is_local);
}

static const uint8_t NOT_LOCAL[2] = {0, 0};

static int
decide_target(const char *literal, const mqvpn_cidr_entry_t *allow, int n_allow,
              const mqvpn_cidr_entry_t *deny, int n_deny,
              const mqvpn_cidr_entry_t *tunnel_v4)
{
    return decide_target_as(literal, allow, n_allow, deny, n_deny, tunnel_v4, NOT_LOCAL);
}

TEST(acl_target_translated_v4_meets_default_deny)
{
    /* NAT64 well-known prefix: IPv4 in the last 32 bits (RFC 6052 §2.2).
     * 6to4: IPv4 in bits 16-47 (RFC 3056 §2); 2002:c0a8:101:: is 192.168.1.1
     * only when read from byte 2, so a wrong offset lets it through. */
    ASSERT_EQ(decide_target("64:ff9b::7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("64:ff9b::a00:5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:c0a8:101::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    /* Public IPv4 behind either prefix stays reachable. */
    ASSERT_EQ(decide_target("64:ff9b::808:808", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2002:808:808::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_translated_v4_meets_deny_and_tunnel)
{
    /* EgressDeny and the v4 tunnel subnet use TEST-NET-3, outside every
     * default-deny row, so only the embedded-address check can deny. The
     * neighbour .8 pins the offset. */
    mqvpn_cidr_entry_t deny[1] = {{4, 32, {203, 0, 113, 7}}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7107", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2002:cb00:7107::1", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("64:ff9b::cb00:7108", NULL, 0, deny, 1, &NEUTRAL_TUNNEL), 1);

    mqvpn_cidr_entry_t tunnel_v4 = {4, 24, {203, 0, 113}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7105", NULL, 0, NULL, 0, &tunnel_v4), 0);
    ASSERT_EQ(decide_target("2002:cb00:7105::1", NULL, 0, NULL, 0, &tunnel_v4), 0);
    /* The tunnel subnet is checked before EgressAllow, so no allow reopens it. */
    mqvpn_cidr_entry_t allow_tunnel[1] = {{4, 24, {203, 0, 113}}};
    ASSERT_EQ(decide_target("64:ff9b::cb00:7105", allow_tunnel, 1, NULL, 0, &tunnel_v4),
              0);
}

TEST(acl_target_allow_and_deny_follow_each_destination)
{
    /* EgressAllow for the IPv4 range opens its translated forms too (the
     * restore path for the compatibility change), and the direct target... */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 8, {10}}};
    ASSERT_EQ(decide_target("64:ff9b::a00:5", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2002:a00:5::1", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("10.0.0.5", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
    /* ...but an allow that covers only the IPv6 form does not open the IPv4
     * address behind it, as IPV6_V6ONLY does for v4-mapped. */
    mqvpn_cidr_entry_t allow_all_v6[1] = {{6, 0, {0}}};
    ASSERT_EQ(decide_target("64:ff9b::7f00:1", allow_all_v6, 1, NULL, 0, &NEUTRAL_TUNNEL),
              0);
    mqvpn_cidr_entry_t allow_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(decide_target("64:ff9b::a00:5", allow_nat64, 1, NULL, 0, &NEUTRAL_TUNNEL),
              0);
    /* A rule on the IPv6 form still applies to it. */
    mqvpn_cidr_entry_t deny_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(decide_target("64:ff9b::808:808", NULL, 0, deny_nat64, 1, &NEUTRAL_TUNNEL),
              0);
}

TEST(acl_target_ipv6_rules_still_bind_the_translated_form)
{
    /* An IPv4 EgressAllow for the embedded address does not override an
     * IPv6 EgressDeny on the translated form: both destinations must pass. */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 24, {10, 0, 5}}};
    mqvpn_cidr_entry_t deny_nat64[1] = {{6, 96, {0x00, 0x64, 0xff, 0x9b}}};
    ASSERT_EQ(
        decide_target("64:ff9b::a00:505", allow_v4, 1, deny_nat64, 1, &NEUTRAL_TUNNEL),
        0);

    /* A translated target inside the IPv6 tunnel subnet (Subnet6) is refused
     * like any other address in it, although its IPv4 address passes. */
    const mqvpn_cidr_entry_t tunnels[2] = {
        NEUTRAL_TUNNEL, {6, 112, {0x20, 0x02, 0xcb, 0x00, 0x71, 0x05}}};
    uint8_t addr[16];
    ipv6_addr("2002:cb00:7105::5", addr);
    ASSERT_EQ(
        svr_tcp_egress_acl_decide_target(6, addr, NULL, 0, NULL, 0, tunnels, NOT_LOCAL),
        0);
}

TEST(acl_target_teredo_is_plain_ipv6)
{
    /* Teredo 2001:0::/32 has no default-deny row: judged as plain IPv6. */
    ASSERT_EQ(decide_target("2001:0:cb00:7101::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_ipv4_is_never_read_as_6to4)
{
    /* 32.2.192.168 starts with the bytes 0x20 0x02, like 2002::/16. Read as
     * 6to4 it would yield 192.168.0.0 and be refused; as the IPv4 address it
     * is, it is public and allowed. */
    ASSERT_EQ(decide_target("32.2.192.168", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_prefix_neighbours_are_plain_ipv6)
{
    /* Just outside each translated prefix, with 127.0.0.1 where a too-wide
     * prefix would read it: plain IPv6, allowed by default. 2003:7f00:1::
     * falls inside 2002::/16 widened to /15, 2001:7f00:1:: inside /14,
     * 64:ff9b::1:7f00:1 inside 64:ff9b::/96 widened to /95, and
     * 64:ff9b:1::7f00:1 inside /47. */
    ASSERT_EQ(decide_target("2003:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("2001:7f00:1::", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("64:ff9b::1:7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("64:ff9b:1::7f00:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_other_targets_unchanged)
{
    /* Outside every translated prefix the target-level decision is exactly
     * svr_tcp_egress_acl_decide with the family's tunnel. */
    ASSERT_EQ(decide_target("2606:4700::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("8.8.8.8", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 1);
    ASSERT_EQ(decide_target("10.0.0.5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("198.51.100.5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(decide_target("2001:db8::5", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    /* v4-mapped: denied by default, and an allow covering it still lets it
     * through to IPV6_V6ONLY, as before. */
    mqvpn_cidr_entry_t allow_mapped[1] = {{6, 96, {[10] = 0xff, [11] = 0xff}}};
    ASSERT_EQ(decide_target("::ffff:127.0.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL), 0);
    ASSERT_EQ(
        decide_target("::ffff:127.0.0.1", allow_mapped, 1, NULL, 0, &NEUTRAL_TUNNEL), 1);
}

TEST(acl_target_own_address_refused_unless_allowed)
{
    static const uint8_t local[2] = {1, 0};
    /* A public address of the server itself is refused like a default-deny
     * row (198.18.0.0/15 and 2606:4700::/32 pass every static rule)... */
    ASSERT_EQ(decide_target_as("198.18.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local),
              0);
    ASSERT_EQ(decide_target_as("2606:4700::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local),
              0);
    /* ...and an EgressAllow covering it opens it. */
    mqvpn_cidr_entry_t allow[2] = {{4, 24, {198, 18, 0}},
                                   {6, 32, {0x26, 0x06, 0x47, 0x00}}};
    ASSERT_EQ(decide_target_as("198.18.0.1", allow, 2, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
    ASSERT_EQ(decide_target_as("2606:4700::1", allow, 2, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
    /* The tunnel subnet still comes first: the server's tunnel address
     * stays refused with an allow. */
    mqvpn_cidr_entry_t tunnel_v4 = {4, 24, {198, 18, 0}};
    ASSERT_EQ(decide_target_as("198.18.0.1", allow, 2, NULL, 0, &tunnel_v4, local), 0);
    /* Loopback: the default-deny row and this rule agree, and one
     * EgressAllow opens both. */
    mqvpn_cidr_entry_t allow_lo[1] = {{4, 32, {127, 0, 0, 1}}};
    ASSERT_EQ(decide_target_as("127.0.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local), 0);
    ASSERT_EQ(decide_target_as("127.0.0.1", allow_lo, 1, NULL, 0, &NEUTRAL_TUNNEL, local),
              1);
}

TEST(acl_target_own_address_inside_translated_v4)
{
    static const uint8_t local_v4[2] = {0, 1};
    /* 64:ff9b::c612:1 and 2002:c612:1:: lead to 198.18.0.1: refused when
     * that address is the server's own... */
    ASSERT_EQ(
        decide_target_as("64:ff9b::c612:1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
        0);
    ASSERT_EQ(
        decide_target_as("2002:c612:1::1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
        0);
    /* ...opened by an IPv4 allow for it, not by an IPv6 one. */
    mqvpn_cidr_entry_t allow_v4[1] = {{4, 24, {198, 18, 0}}};
    mqvpn_cidr_entry_t allow_all_v6[1] = {{6, 0, {0}}};
    ASSERT_EQ(decide_target_as("64:ff9b::c612:1", allow_v4, 1, NULL, 0, &NEUTRAL_TUNNEL,
                               local_v4),
              1);
    ASSERT_EQ(decide_target_as("64:ff9b::c612:1", allow_all_v6, 1, NULL, 0,
                               &NEUTRAL_TUNNEL, local_v4),
              0);
    /* The answer for an embedded address is not read when there is none. */
    ASSERT_EQ(decide_target_as("198.18.0.1", NULL, 0, NULL, 0, &NEUTRAL_TUNNEL, local_v4),
              1);
}

/* ── svr_get_egress_policy — has_v6 gate (Task 6.2) ──
 *
 * Direct unit tests of the real function (not just a stand-in shape passed
 * to acl_decide above): builds a genuine mqvpn_server_t via the public API
 * and inspects tunnels[1] straight out of svr_get_egress_policy. No socket
 * bind/start/live dispatch needed — this function only reads s->config and
 * s->pool, both fully populated by mqvpn_server_new() alone. Available here
 * because hybrid/tcp_egress.h already pulls in mqvpn_server_internal.h. */

TEST(egress_dst_is_local_null_callback_means_not_local)
{
    /* The rule is off without the callback: the passthrough answers "not
     * local", never "cannot tell" (which would refuse everything EgressAllow
     * does not cover). With the callback, its answer comes through as is. */
    for (int with_cb = 0; with_cb < 2; with_cb++) {
        mqvpn_config_t *cfg = mqvpn_config_new();
        mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
        mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
        mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
        mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);
        mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
        cbs.tun_output = counting_tun_output;
        cbs.tunnel_config_ready = noop_tunnel_config_ready;
        if (with_cb) cbs.egress_dst_is_local = fake_egress_dst_is_local;
        mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
        mqvpn_config_free(cfg);
        ASSERT_EQ(svr != NULL, 1);

        memset(&g_fake_local, 0, sizeof(g_fake_local));
        g_fake_local.answer4 = -1;
        const uint8_t addr[16] = {192, 0, 2, 1};
        ASSERT_EQ(svr_egress_dst_is_local(svr, 4, addr), with_cb ? -1 : 0);
        ASSERT_EQ(g_fake_local.calls, with_cb);
        mqvpn_server_destroy(svr);
    }
}

TEST(get_egress_policy_v6_tunnel_unset_without_subnet6)
{
    /* Subnet6 left unconfigured: tunnels[1] must stay family==0 (unset
     * sentinel), NOT {family=6, prefix_len=0} — the exact shape the
     * acl_v6_ungated_prefix0_would_deny_all_regression test above shows
     * would silently deny ALL v6 egress. */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = counting_tun_output;
    cbs.tunnel_config_ready = noop_tunnel_config_ready;
    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(svr != NULL, 1);

    const mqvpn_cidr_entry_t *allow = NULL, *deny = NULL;
    int n_allow = 0, n_deny = 0;
    mqvpn_cidr_entry_t tunnels[2];
    svr_get_egress_policy(svr, &allow, &n_allow, &deny, &n_deny, tunnels);

    ASSERT_EQ(tunnels[1].family, 0);

    mqvpn_server_destroy(svr);
}

TEST(get_egress_policy_v6_tunnel_set_when_subnet6_configured)
{
    /* Subnet6 configured: tunnels[1] must mirror the v6 pool, premasked. */
    mqvpn_config_t *cfg = mqvpn_config_new();
    mqvpn_config_set_listen(cfg, "0.0.0.0", 443);
    mqvpn_config_set_subnet(cfg, "10.0.0.0/24");
    ASSERT_EQ(mqvpn_config_set_subnet6(cfg, "2001:db8:abcd::/112"), MQVPN_OK);
    mqvpn_config_set_tls_cert(cfg, TEST_CERT_FILE, TEST_KEY_FILE);
    mqvpn_config_set_log_level(cfg, MQVPN_LOG_ERROR);

    mqvpn_server_callbacks_t cbs = MQVPN_SERVER_CALLBACKS_INIT;
    cbs.tun_output = counting_tun_output;
    cbs.tunnel_config_ready = noop_tunnel_config_ready;
    mqvpn_server_t *svr = mqvpn_server_new(cfg, &cbs, NULL);
    mqvpn_config_free(cfg);
    ASSERT_EQ(svr != NULL, 1);

    const mqvpn_cidr_entry_t *allow = NULL, *deny = NULL;
    int n_allow = 0, n_deny = 0;
    mqvpn_cidr_entry_t tunnels[2];
    svr_get_egress_policy(svr, &allow, &n_allow, &deny, &n_deny, tunnels);

    ASSERT_EQ(tunnels[1].family, 6);
    ASSERT_EQ(tunnels[1].prefix_len, 112);

    uint8_t expect_net[16];
    ASSERT_EQ(inet_pton(AF_INET6, "2001:db8:abcd::", expect_net), 1);
    mqvpn_cidr_premask(expect_net, 112);
    ASSERT_EQ(memcmp(tunnels[1].net, expect_net, 16), 0);

    mqvpn_server_destroy(svr);
}

/* ── svr_tcp_egress_parse_path — fully attacker-controlled H3 :path bytes ── */

TEST(parse_path_accepts_valid)
{
    const char *path = "/.well-known/mqvpn/tcp/192.168.1.1/8080/";
    char host[16] = {0};
    uint16_t port = 0;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(host, "192.168.1.1");
    ASSERT_EQ(port, 8080);
}

TEST(parse_path_rejects_oversized_host)
{
    /* "255.255.255.255" is 15 chars + NUL = exactly fills a 16-byte
     * buffer; one more digit must not fit (and must not truncate). */
    const char *path = "/.well-known/mqvpn/tcp/1255.255.255.255/80/";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_missing_port)
{
    const char *path = "/.well-known/mqvpn/tcp/1.2.3.4/";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);

    const char *path2 = "/.well-known/mqvpn/tcp/1.2.3.4/notanumber/";
    rc = svr_tcp_egress_parse_path(path2, strlen(path2), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_port_out_of_range)
{
    char host[16];
    uint16_t port;

    /* Port 0 is not a connectable port. */
    const char *p0 = "/.well-known/mqvpn/tcp/1.2.3.4/0/";
    ASSERT_EQ(svr_tcp_egress_parse_path(p0, strlen(p0), host, sizeof(host), &port) == 0,
              0);

    /* One past the max — must be rejected, not wrapped to 0. */
    const char *p65536 = "/.well-known/mqvpn/tcp/1.2.3.4/65536/";
    ASSERT_EQ(
        svr_tcp_egress_parse_path(p65536, strlen(p65536), host, sizeof(host), &port) == 0,
        0);
}

TEST(parse_path_rejects_trailing_bytes)
{
    /* The trailing '/' must be the LAST byte — extra segments/bytes after
     * it break the byte-for-byte template match. */
    const char *path = "/.well-known/mqvpn/tcp/1.2.3.4/443/x";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_wrong_prefix)
{
    const char *path = "/probe";
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_rejects_empty)
{
    char host[16];
    uint16_t port;
    int rc = svr_tcp_egress_parse_path("", 0, host, sizeof(host), &port);
    ASSERT_EQ(rc == 0, 0);
}

TEST(parse_path_accepts_v6_literal_45_chars)
{
    /* Longest textual IPv6 form (the "x:x:x:x:x:x:d.d.d.d" v4-mapped
     * notation) is exactly 45 chars — pins that an out_host_cap of
     * INET6_ADDRSTRLEN (46) is enough, unlike the old 16-byte target_host
     * that rejected every v6 literal outright (host_len >= out_host_cap).
     * The host/port split itself needs no v6-specific logic: it's a plain
     * memchr on '/', unaffected by embedded colons. */
    const char *host_literal = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
    ASSERT_EQ(strlen(host_literal), 45);

    char path[128];
    snprintf(path, sizeof(path), "/.well-known/mqvpn/tcp/%s/443/", host_literal);

    char host[INET6_ADDRSTRLEN];
    uint16_t port = 0;
    int rc = svr_tcp_egress_parse_path(path, strlen(path), host, sizeof(host), &port);
    ASSERT_EQ(rc, 0);
    ASSERT_STREQ(host, host_literal);
    ASSERT_EQ(port, 443);
}

int
main(void)
{
    printf("test_tcp_egress: server mqvpn-tcp dispatch tests\n");

    run_unrecognized_protocol_gets_501();
    run_mqvpn_tcp_bad_path_gets_400();
    run_mqvpn_tcp_acl_denied_gets_403();
    run_mqvpn_tcp_v6_loopback_denied_gets_403();
    run_mqvpn_tcp_v6_tunnel_subnet_denied_gets_403();
    run_mqvpn_tcp_translated_v4_denied_gets_403();
    run_mqvpn_tcp_acl_refusal_is_logged();
    run_mqvpn_tcp_acl_refusal_names_the_user();
    run_hybrid_disabled_gets_501();
    run_mqvpn_tcp_acl_allow_hole_reaches_real_connect();
    run_mqvpn_tcp_own_address_denied_gets_403();
    run_mqvpn_tcp_own_address_old_struct_size_ignores_callback();
    run_mqvpn_tcp_own_address_allow_hole_reaches_real_connect();
    run_mqvpn_tcp_allowed_flow_logs_no_refusal();
    run_mqvpn_tcp_connect_timeout_gets_504();
    run_mqvpn_tcp_global_cap_gets_503();
    run_mqvpn_tcp_invalid_hybrid_field_sanitized_acl_survives();
    run_mqvpn_tcp_echo_roundtrip();
    run_mqvpn_tcp_uplink_relay_stops_at_budget();
    run_mqvpn_tcp_egress_eof_becomes_h3_fin();
    run_mqvpn_tcp_h3_fin_becomes_shut_wr();
    run_mqvpn_tcp_bodiless_fin_becomes_shut_wr();
    run_mqvpn_tcp_downlink_backpressure_pause_resume();
    run_mqvpn_tcp_relay_error_stops_fd_dispatch();
    run_mqvpn_tcp_uplink_backlog_stops_at_unsent_cap();
    run_mqvpn_tcp_closing_notify_idempotent();
    run_mqvpn_tcp_active_idle_timeout_evicts();
    run_mqvpn_tcp_two_flow_same_conn_idle_eviction();
    run_mqvpn_tcp_parked_flow_idle_eviction();
    run_mqvpn_tcp_uplink_stalled_destination_is_bounded();
    run_mqvpn_tcp_downlink_stalled_probe_resumes();
#if !MQVPN_TEST_MSAN
    run_mqvpn_tcp_hol_one_stalled_flow();
    run_mqvpn_tcp_hol_three_stalled_flows();
    run_mqvpn_tcp_hol_rtt_drop();
#endif
    run_errno_to_status_maps_known_codes();
    run_non_tunnel_close_keeps_tunnel_established();
    run_connect_ip_v6_address_assign_is_slash_128();
    run_acl_blocks_rfc1918();
    run_acl_blocks_loopback();
    run_acl_allow_punches_hole();
    run_acl_blocks_own_tunnel_subnet();
    run_acl_default_allows_public_ip();
    run_acl_blocks_this_network();
    run_acl_blocks_reserved_240();
    run_acl_deny_blocks_public_ip();
    run_acl_allow_beats_deny();
    run_acl_v6_blocks_loopback();
    run_acl_v6_blocks_link_local();
    run_acl_v6_allows_just_outside_link_local();
    run_acl_v6_blocks_ula_fc00();
    run_acl_v6_blocks_ula_fd00();
    run_acl_v6_allows_just_outside_ula();
    run_acl_v6_blocks_multicast();
    run_acl_v6_blocks_unspecified();
    run_acl_v6_blocks_v4_mapped();
    run_acl_v6_allows_just_outside_v4_mapped();
    run_acl_v6_default_allows_public_gua();
    run_acl_v6_allow_punches_hole();
    run_acl_v6_blocks_own_tunnel_subnet();
    run_acl_v6_deny_blocks_public_ip();
    run_acl_v6_allow_beats_deny();
    run_acl_v6_tunnel_unset_allows_public_gua();
    run_acl_v6_ungated_prefix0_would_deny_all_regression();
    run_acl_target_translated_v4_meets_default_deny();
    run_acl_target_translated_v4_meets_deny_and_tunnel();
    run_acl_target_allow_and_deny_follow_each_destination();
    run_acl_target_ipv6_rules_still_bind_the_translated_form();
    run_acl_target_teredo_is_plain_ipv6();
    run_acl_target_ipv4_is_never_read_as_6to4();
    run_acl_target_prefix_neighbours_are_plain_ipv6();
    run_acl_target_other_targets_unchanged();
    run_acl_target_own_address_refused_unless_allowed();
    run_acl_target_own_address_inside_translated_v4();
    run_egress_dst_is_local_null_callback_means_not_local();
    run_get_egress_policy_v6_tunnel_unset_without_subnet6();
    run_get_egress_policy_v6_tunnel_set_when_subnet6_configured();
    run_parse_path_accepts_valid();
    run_parse_path_rejects_oversized_host();
    run_parse_path_rejects_missing_port();
    run_parse_path_rejects_port_out_of_range();
    run_parse_path_rejects_trailing_bytes();
    run_parse_path_rejects_wrong_prefix();
    run_parse_path_rejects_empty();
    run_parse_path_accepts_v6_literal_45_chars();

    printf("\n  %d/%d tests passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
