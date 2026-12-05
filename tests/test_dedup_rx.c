// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_dedup_rx.c — unit tests for the sliding-window duplicate filter.
 */

/* Keep assert() live even in Release builds (CI-checked). */
#undef NDEBUG
#include <assert.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dedup_rx.h"

static int g_run = 0;
#define RUN(fn)                  \
    do {                         \
        printf("  %-40s ", #fn); \
        fn();                    \
        g_run++;                 \
        printf("PASS\n");        \
    } while (0)

#define W MQVPN_DEDUP_WINDOW

static mqvpn_dedup_rx_t *
fresh(void)
{
    mqvpn_dedup_rx_t *rx = mqvpn_dedup_rx_new();
    assert(rx);
    return rx;
}

static void
first_packet_any_seq_passes(void)
{
    mqvpn_dedup_rx_t *a = fresh();
    assert(mqvpn_dedup_rx_check(a, 0) == MQVPN_DEDUP_PASS);
    mqvpn_dedup_rx_free(a);
    mqvpn_dedup_rx_t *b = fresh();
    assert(mqvpn_dedup_rx_check(b, 0xFFFFFFF0u) == MQVPN_DEDUP_PASS);
    mqvpn_dedup_rx_free(b);
}

static void
duplicate_dropped(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    assert(mqvpn_dedup_rx_check(rx, 5) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 5) == MQVPN_DEDUP_DUP);
    mqvpn_dedup_rx_free(rx);
}

static void
out_of_order_within_window(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    assert(mqvpn_dedup_rx_check(rx, 10) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 8) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 9) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 8) == MQVPN_DEDUP_DUP);
    mqvpn_dedup_rx_free(rx);
}

static void
window_edges(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    uint32_t head = 300000;
    assert(mqvpn_dedup_rx_check(rx, head) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, head - (W - 1)) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, head - (W - 1)) == MQVPN_DEDUP_DUP);
    assert(mqvpn_dedup_rx_check(rx, head - W) == MQVPN_DEDUP_TOO_OLD);
    mqvpn_dedup_rx_free(rx);
}

static void
advance_clears_skipped(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    /* 599995 aliases 599995 - 2 * W in the bitmap: set that bit first, so the
     * check below passes only if the jump cleared it. */
    assert(mqvpn_dedup_rx_check(rx, 599995u - 2u * W) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 600000) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 599995) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 599995) == MQVPN_DEDUP_DUP);
    assert(mqvpn_dedup_rx_check(rx, 0) == MQVPN_DEDUP_TOO_OLD);
    mqvpn_dedup_rx_free(rx);
}

/* A small advance (< W) whose cleared range crosses the end of the bitmap
 * array: it starts on a word boundary with more whole words than remain. */
static void
advance_crosses_bitmap_end(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    uint32_t head = W - 129u;
    assert(mqvpn_dedup_rx_check(rx, head) == MQVPN_DEDUP_PASS);
    /* stale bits at index W - 100 (previous lap) and 50, both in the range */
    assert(mqvpn_dedup_rx_check(rx, 0u - 100u) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 50) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, head + 300u) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, head + 300u) == MQVPN_DEDUP_DUP);
    assert(mqvpn_dedup_rx_check(rx, W - 100u) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, W + 50u) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, W + 50u) == MQVPN_DEDUP_DUP);
    mqvpn_dedup_rx_free(rx);
}

static void
wrap(void)
{
    mqvpn_dedup_rx_t *rx = fresh();
    assert(mqvpn_dedup_rx_check(rx, 0xFFFFFFFEu) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 0xFFFFFFFFu) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 0) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 1) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(rx, 0xFFFFFFFFu) == MQVPN_DEDUP_DUP);
    mqvpn_dedup_rx_free(rx);
}

static void
half_range(void)
{
    mqvpn_dedup_rx_t *a = fresh();
    assert(mqvpn_dedup_rx_check(a, 100) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(a, 100u + 0x7FFFFFFFu) == MQVPN_DEDUP_PASS);
    mqvpn_dedup_rx_free(a);

    mqvpn_dedup_rx_t *b = fresh();
    assert(mqvpn_dedup_rx_check(b, 100) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(b, 100u + 0x80000000u) == MQVPN_DEDUP_TOO_OLD);
    mqvpn_dedup_rx_free(b);

    mqvpn_dedup_rx_t *c = fresh();
    assert(mqvpn_dedup_rx_check(c, 100) == MQVPN_DEDUP_PASS);
    assert(mqvpn_dedup_rx_check(c, 100u + 0x80000001u) == MQVPN_DEDUP_TOO_OLD);
    mqvpn_dedup_rx_free(c);
}

/* Reference: absolute (non-wrapping) 64-bit positions and a byte per position. */
static void
random_against_reference(void)
{
    enum { STEPS = 2000000 };
    const int64_t start = 0xFFFF0000LL; /* crosses the 32-bit wrap */
    const int64_t base = start - 300000;
    const size_t cap = 64u << 20;
    uint8_t *seen = calloc(cap, 1);
    assert(seen);

    mqvpn_dedup_rx_t *rx = fresh();
    int64_t head = start;
    seen[start - base] = 1;
    assert(mqvpn_dedup_rx_check(rx, (uint32_t)start) == MQVPN_DEDUP_PASS);
    srand(12345);

    for (int i = 0; i < STEPS; i++) {
        int64_t cand;
        int r = rand() % 20000;
        if (r == 0)
            cand = head + 1 + rand() % 300000; /* jump, may exceed the window */
        else if (r < 50)
            cand = head - (int64_t)W + (rand() % 3) - 1; /* around the edge */
        else
            cand = head + (rand() % 40) - 25;
        if (cand < base) continue;
        assert((size_t)(cand - base) < cap);

        mqvpn_dedup_verdict_t want;
        if (cand > head)
            want = MQVPN_DEDUP_PASS;
        else if (head - cand >= (int64_t)W)
            want = MQVPN_DEDUP_TOO_OLD;
        else
            want = seen[cand - base] ? MQVPN_DEDUP_DUP : MQVPN_DEDUP_PASS;

        mqvpn_dedup_verdict_t got = mqvpn_dedup_rx_check(rx, (uint32_t)cand);
        if (got != want) {
            fprintf(stderr, "step %d cand=%lld head=%lld got=%d want=%d\n", i,
                    (long long)cand, (long long)head, got, want);
            assert(0);
        }
        if (want == MQVPN_DEDUP_PASS) {
            seen[cand - base] = 1;
            if (cand > head) head = cand;
        }
    }
    mqvpn_dedup_rx_free(rx);
    free(seen);
}

int
main(void)
{
    printf("test_dedup_rx:\n");
    RUN(first_packet_any_seq_passes);
    RUN(duplicate_dropped);
    RUN(out_of_order_within_window);
    RUN(window_edges);
    RUN(advance_clears_skipped);
    RUN(advance_crosses_bitmap_end);
    RUN(wrap);
    RUN(half_range);
    RUN(random_against_reference);
    printf("%d tests passed\n", g_run);
    return 0;
}
