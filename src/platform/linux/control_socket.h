// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * control_socket.h — TCP control API for mqvpn server
 *
 * Listens on a TCP port (default: 127.0.0.1 only) and accepts JSON commands.
 * All I/O is driven by the same libevent loop as the VPN — no locking needed.
 *
 * Protocol: one JSON object per connection (newline-terminated or EOF).
 * Response: one JSON object followed by a newline, then connection closes.
 *
 * Example:
 *   echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' \
 *       | nc 127.0.0.1 9090
 */

#ifndef MQVPN_CONTROL_SOCKET_H
#define MQVPN_CONTROL_SOCKET_H

#include "libmqvpn.h"

/* Forward-decl so consumers that only want CTRL_MAX_RESP_BYTES (e.g.
 * a standalone test or tool) don't transitively pull libevent
 * headers. The control_socket.c implementation itself includes
 * <event2/event.h> directly. */
struct event_base;

/* Maximum response size. Worst-case get_status with MQVPN_ADDR_POOL_MAX=254
 * clients and MQVPN_MAX_PATHS=8 produces ~853 KiB; round up to 1 MiB, the
 * most --status reads (STATUS_BUF_MAX in src/platform/posix/status.c). The
 * exact bound is verified by tests/test_control_socket.c — if either limit
 * grows, raise both constants. */
#define CTRL_MAX_RESP_BYTES (1024 * 1024)

typedef struct ctrl_socket_s ctrl_socket_t;

/* Receive-side UDP offload counters are owned by the platform's transport
 * ctx (mqvpn_bind_posix), so the control socket asks for them at request
 * time through this getter instead of borrowing pointers. rx_ctx is
 * opaque; fn may be NULL (reported as 0). No synchronization: the getter
 * runs on the same libevent loop as the RX path. */
typedef void (*ctrl_rx_stats_fn)(void *rx_ctx, uint64_t *receives, uint64_t *datagrams,
                                 uint64_t *queue_drops);

/* addr defaults to "127.0.0.1" when NULL.
 *
 * rx_stats reports the live receive-side UDP offload counters, emitted by
 * get_stats as udp_rx_*. They come in as a callback rather than through
 * mqvpn_stats_t because RX offload is a transport-implementation detail
 * (mqvpn_bind_posix), not a library concept: the library's mqvpn_stats_t
 * carries the transport-agnostic TX pair only. The transmit-side pair does
 * cross that ABI (mqvpn_stats_t.udp_tx_*) precisely because the library
 * issues those sends itself. */
ctrl_socket_t *ctrl_socket_create(struct event_base *eb, const char *addr, int port,
                                  mqvpn_server_t *server, ctrl_rx_stats_fn rx_stats,
                                  void *rx_ctx);

void ctrl_socket_destroy(ctrl_socket_t *cs);

#endif /* MQVPN_CONTROL_SOCKET_H */
