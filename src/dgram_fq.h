// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors
/*
 * dgram_fq.h — per-flow fair queue for DATAGRAMs xquic cannot take yet.
 * Pure logic (no xquic, no sockets): the caller frames the packet and sends it.
 *
 * While xquic accepts datagrams, nothing is queued. Once a send returns
 * -XQC_EAGAIN, packets wait here in one FIFO per flow, and are sent round
 * robin across flows (deficit round robin, one quantum of bytes per flow per
 * round) when xquic can take them again. When the flow holding the most bytes
 * has had its oldest packet waiting longer than max_wait, or the queue is over
 * its byte limit, packets are dropped from the head of that flow, so a flow
 * sending more than the paths carry loses its own packets, and a small flow
 * only waits for one round. mp0rta/mqvpn#447.
 *
 * The wait limit, not the byte limit, sets the queue's length: it allows as
 * many bytes as the paths send in max_wait, so a fast path gets room for a
 * TCP flow's bursts and a slow one does not get seconds of queue. The byte
 * limit only bounds memory.
 */
#ifndef MQVPN_DGRAM_FQ_H
#define MQVPN_DGRAM_FQ_H

#include <stddef.h>
#include <stdint.h>

/* What the client and the server use: how long the largest flow's oldest
 * packet may wait, bytes queued at most, and the bytes a flow sends per round
 * (one full packet).
 *
 * 40 ms, measured with one TCP flow through the tunnel on one netem path:
 * at 1 Gbit/s and 20 ms RTT, 256 KiB dropped 450-1300 packets a run and
 * carried 738-744 Mbit/s, 20 ms still dropped 160-270 (837-842), 40 ms none
 * (854-859, as without any limit). At 100 Mbit/s and 100 ms RTT 40 ms gave
 * 84-86 Mbit/s, and at 50 Mbit/s every limit gave the same 44. Under a
 * 100 Mbit/s UDP flood over 50 + 20 Mbit/s the tunnel ping stayed at 43 ms
 * with every limit: other flows do not wait behind the flood's queue. 4 MiB
 * is 40 ms at ~840 Mbit/s; above that the byte limit is the one that holds. */
#ifndef MQVPN_DGRAM_FQ_MAX_WAIT_US
#  define MQVPN_DGRAM_FQ_MAX_WAIT_US 40000
#endif
#ifndef MQVPN_DGRAM_FQ_MAX_BYTES
#  define MQVPN_DGRAM_FQ_MAX_BYTES (4 * 1024 * 1024)
#endif
#define MQVPN_DGRAM_FQ_QUANTUM 1500

typedef struct mqvpn_dgram_fq_s mqvpn_dgram_fq_t;

/* max_bytes: framed bytes the queue may hold; max_wait_us: how long the
 * largest flow's oldest packet may wait (0: no limit, max_bytes only);
 * quantum: bytes a flow may send per round (at least one full packet). NULL on
 * allocation failure. */
mqvpn_dgram_fq_t *mqvpn_dgram_fq_new(size_t max_bytes, uint64_t max_wait_us,
                                     size_t quantum);
/* Safe from inside a drain's send (a send can end the tunnel): the queue then
 * sends nothing more and is released when that drain returns. */
void mqvpn_dgram_fq_free(mqvpn_dgram_fq_t *q);

int mqvpn_dgram_fq_empty(const mqvpn_dgram_fq_t *q);
size_t mqvpn_dgram_fq_bytes(const mqvpn_dgram_fq_t *q);
size_t mqvpn_dgram_fq_packets(const mqvpn_dgram_fq_t *q);
/* Packets dropped to stay within max_wait and max_bytes (or because a copy
 * failed). */
uint64_t mqvpn_dgram_fq_dropped(const mqvpn_dgram_fq_t *q);

/* Copy one framed packet, queued at now_us, into the FIFO of flow_key.
 * flow_hash is kept with the packet and passed back on send (the hint xquic
 * schedules by, which can be the same for many flows), as is stamp_off: where
 * the reorder header sits in the frame, 0 when it has none. Then drop from the
 * head of the flow with the most bytes (possibly this one): one packet when
 * that head has waited longer than max_wait, and more until the queue is
 * within max_bytes. Returns the number of packets dropped, 0 when none. */
int mqvpn_dgram_fq_enqueue(mqvpn_dgram_fq_t *q, uint64_t now_us, uint32_t flow_key,
                           uint32_t flow_hash, size_t stamp_off, const uint8_t *frame,
                           size_t len);

/* Send one framed packet. The frame is the queue's copy: send may rewrite it,
 * and after MQVPN_DGRAM_FQ_AGAIN gets it as it left it. Return 0 when it was
 * taken, MQVPN_DGRAM_FQ_AGAIN when xquic cannot take it now (it stays queued
 * and draining stops), any other value when it failed for good (it is
 * dropped). */
#define MQVPN_DGRAM_FQ_AGAIN 1
typedef int (*mqvpn_dgram_fq_send_fn)(void *ctx, uint32_t flow_hash, size_t stamp_off,
                                      uint8_t *frame, size_t len);

/* Send queued packets in round-robin order until the queue is empty or send
 * returns MQVPN_DGRAM_FQ_AGAIN. Returns the number of packets taken. */
size_t mqvpn_dgram_fq_drain(mqvpn_dgram_fq_t *q, mqvpn_dgram_fq_send_fn send, void *ctx);

#endif /* MQVPN_DGRAM_FQ_H */
