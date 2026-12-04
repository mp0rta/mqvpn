// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "dedup_rx.h"

#include <stdlib.h>
#include <string.h>

#define MASK   (MQVPN_DEDUP_WINDOW - 1u)
#define NWORDS (MQVPN_DEDUP_WINDOW / 64u)

struct mqvpn_dedup_rx_s {
    uint64_t bits[NWORDS]; /* bit (seq & MASK) set = seq passed */
    uint32_t head;         /* highest sequence number passed */
    int started;
};

mqvpn_dedup_rx_t *
mqvpn_dedup_rx_new(void)
{
    return calloc(1, sizeof(mqvpn_dedup_rx_t));
}

void
mqvpn_dedup_rx_free(mqvpn_dedup_rx_t *rx)
{
    free(rx);
}

static int
bit_get(const mqvpn_dedup_rx_t *rx, uint32_t seq)
{
    uint32_t i = seq & MASK;
    return (int)((rx->bits[i >> 6] >> (i & 63u)) & 1u);
}

static void
bit_set(mqvpn_dedup_rx_t *rx, uint32_t seq)
{
    uint32_t i = seq & MASK;
    rx->bits[i >> 6] |= (uint64_t)1 << (i & 63u);
}

/* Clear the bits of positions from..from+n-1 (n <= WINDOW, indices wrap):
 * partial edge words bit by bit, whole words with memset. */
static void
clear_range(mqvpn_dedup_rx_t *rx, uint32_t from, uint32_t n)
{
    while (n > 0) {
        uint32_t i = from & MASK;
        if ((i & 63u) == 0 && n >= 64u) {
            /* whole words up to the end of the array or of the range */
            uint32_t words = n / 64u;
            if (words > NWORDS - (i >> 6)) words = NWORDS - (i >> 6);
            memset(&rx->bits[i >> 6], 0, words * sizeof(uint64_t));
            from += words * 64u;
            n -= words * 64u;
        } else {
            rx->bits[i >> 6] &= ~((uint64_t)1 << (i & 63u));
            from++;
            n--;
        }
    }
}

mqvpn_dedup_verdict_t
mqvpn_dedup_rx_check(mqvpn_dedup_rx_t *rx, uint32_t seq)
{
    if (!rx->started) {
        rx->started = 1;
        rx->head = seq;
        bit_set(rx, seq);
        return MQVPN_DEDUP_PASS;
    }

    uint32_t d = seq - rx->head;
    if (d == 0) return MQVPN_DEDUP_DUP;
    if (d == 0x80000000u) return MQVPN_DEDUP_TOO_OLD;

    if (d < 0x80000000u) { /* new: advance the head */
        if (d >= MQVPN_DEDUP_WINDOW)
            memset(rx->bits, 0, sizeof(rx->bits));
        else
            clear_range(rx, rx->head + 1u, d);
        bit_set(rx, seq);
        rx->head = seq;
        return MQVPN_DEDUP_PASS;
    }

    uint32_t back = rx->head - seq;
    if (back >= MQVPN_DEDUP_WINDOW) return MQVPN_DEDUP_TOO_OLD;
    if (bit_get(rx, seq)) return MQVPN_DEDUP_DUP;
    bit_set(rx, seq);
    return MQVPN_DEDUP_PASS;
}
