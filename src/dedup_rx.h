// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * dedup_rx.h — sliding-window duplicate filter over 32-bit sequence numbers.
 * Pure logic: no clock, no I/O, no logging.
 */
#ifndef MQVPN_DEDUP_RX_H
#define MQVPN_DEDUP_RX_H

#include <stdint.h>

#define MQVPN_DEDUP_WINDOW 262144u /* packets; a power of two */

typedef struct mqvpn_dedup_rx_s mqvpn_dedup_rx_t;

typedef enum {
    MQVPN_DEDUP_PASS = 0, /* first copy: forward */
    MQVPN_DEDUP_DUP,      /* seen before: drop */
    MQVPN_DEDUP_TOO_OLD,  /* behind the window, or exactly 2^31 away: drop */
} mqvpn_dedup_verdict_t;

mqvpn_dedup_rx_t *mqvpn_dedup_rx_new(void);     /* NULL on OOM */
void mqvpn_dedup_rx_free(mqvpn_dedup_rx_t *rx); /* NULL ok */

/* Classify `seq` and, on PASS, record it. The first packet sets the window head;
 * later sequence numbers compare modulo 2^32 against the highest one passed. */
mqvpn_dedup_verdict_t mqvpn_dedup_rx_check(mqvpn_dedup_rx_t *rx, uint32_t seq);

#endif /* MQVPN_DEDUP_RX_H */
