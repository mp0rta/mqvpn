// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * reorder_rx.c — receiver-side engine for the flow-aware reorder-only datagram
 * shim (design spec v2.5 §11, §12, §13).
 *
 * This translation unit owns:
 *   - the elastic seq-indexed ring (§13), file-local;
 *   - (part B/C) the reorder_flow table, dispatch, process, timeout, eviction.
 *
 * TX and RX are zero-coupled: only reorder.h is shared. No tx header is included.
 *
 * The ring is a private detail of the engine: its functions are file-local and
 * only reachable from this TU. Unit tests exercise it by #include-ing this .c.
 */

#include "reorder_rx.h"

#include <stdlib.h>
#include <string.h>

/* ───────────────────────────── §13: elastic ring ──────────────────────────
 *
 * Receive buffer is always within the window [expected, expected + cap). A
 * seq-indexed ring makes contains/insert/remove O(1). The ring grows by SPAN
 * (not count): when (seq - expected) >= size it doubles + rehashes, capped at
 * cap (§13.1). slots is lazily allocated on the first out-of-order insert; until
 * then slots==NULL and the ring reports empty / not-contains (§13.2).
 */

struct slot {
    uint64_t seq;        /* sequence number occupying this slot */
    uint16_t len;        /* inner packet length */
    void *pkt;           /* shared-pool packet reference (caller-owned) */
    uint64_t enqueue_us; /* admit time; residence = deliver_us - enqueue_us */
};

/* added-latency histogram bucket upper bounds (µs): smallest i with
 * residence_us <= bound[i]. bound[0]==0 captures in-order pass-through;
 * bound[11]==UINT64_MAX is the >512ms overflow bucket. */
static const uint64_t reorder_lat_bound_us[MQVPN_REORDER_LAT_BUCKETS] = {
    0, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, UINT64_MAX};
_Static_assert(sizeof(reorder_lat_bound_us) / sizeof(reorder_lat_bound_us[0]) ==
                   MQVPN_REORDER_LAT_BUCKETS,
               "lat bound table size must match bucket count");

struct ring {
    struct slot *slots; /* `size` entries, lazily allocated */
    uint32_t size;      /* power of two; grows to cover span, up to cap */
    uint32_t cap;       /* upper bound (power of two); window = [expected, +cap) */
    uint32_t count;     /* occupied slots */
    uint64_t bytes;     /* sum of buffered packet lengths */
};

#define RING_IDX(r, s) ((uint32_t)((s) & ((uint64_t)((r)->size) - 1)))

/* Initialize a ring from config cap (§13.2): cap pinned, slots lazy. cap is
 * assumed a non-zero power of two (validated by mqvpn_reorder_config_validate). */
static void
ring_init(struct ring *r, uint32_t cap)
{
    r->slots = NULL;
    r->size = 0;
    r->cap = cap;
    r->count = 0;
    r->bytes = 0;
}

/* Release the slots array (does NOT free the referenced packets — those are
 * caller/pool owned). After free the ring is empty and slots==NULL. */
static void
ring_free(struct ring *r)
{
    free(r->slots);
    r->slots = NULL;
    r->size = 0;
    r->count = 0;
    r->bytes = 0;
}

/* §13.2: slots==NULL (never grown) is treated as empty. */
static int
ring_empty(const struct ring *r)
{
    return r->count == 0;
}

/* §13.4 off-by-one: window is [expected, expected+cap); seq is far-ahead (the
 * window slides to take it in, see slide_window_to) when (seq - expected) >= cap. Works
 * with slots==NULL (pure cap arithmetic, §24.9 "seq - expected >= cap still works before
 * lazy allocation"). Callers gate this before insert; ahead packets only (seq >=
 * expected). */
static int
ring_far_ahead(const struct ring *r, uint64_t seq, uint64_t expected)
{
    return (seq - expected) >= r->cap;
}

/* §13: O(1) membership test. slots==NULL → not present. */
static int
ring_contains(const struct ring *r, uint64_t seq)
{
    if (r->slots == NULL) {
        return 0;
    }
    const struct slot *s = &r->slots[RING_IDX(r, seq)];
    return s->pkt != NULL && s->seq == seq;
}

/* Allocate a fresh slots array of `new_size` (power of two). Returns 0/-1. */
static int
ring_alloc_slots(struct ring *r, uint32_t new_size)
{
    struct slot *ns = (struct slot *)calloc(new_size, sizeof(struct slot));
    if (ns == NULL) {
        return -1;
    }
    r->slots = ns;
    r->size = new_size;
    return 0;
}

/* Grow the ring so size > span (i.e. (seq-expected) < size), doubling and
 * rehashing, capped at cap. Returns 0 on success, -1 on OOM. The caller has
 * already ensured the seq is in-window (span < cap), so a fitting size <= cap
 * always exists. */
static int
ring_grow_to_cover(struct ring *r, uint64_t span)
{
    /* smallest power of two strictly greater than span, but never below 1 and
     * never above cap. */
    uint32_t want = r->size ? r->size : 1;
    while (want <= span && want < r->cap) {
        want <<= 1;
    }
    if (want < r->size) {
        want = r->size; /* never shrink */
    }
    if (want == r->size && r->slots != NULL) {
        return 0; /* already big enough */
    }

    struct slot *old = r->slots;
    uint32_t old_size = r->size;
    if (ring_alloc_slots(r, want) != 0) {
        r->slots = old;
        r->size = old_size;
        return -1;
    }
    /* rehash occupied entries into the new array. */
    if (old != NULL) {
        for (uint32_t i = 0; i < old_size; i++) {
            if (old[i].pkt != NULL) {
                r->slots[RING_IDX(r, old[i].seq)] = old[i];
            }
        }
        free(old);
    }
    return 0;
}

/* Insert (seq, pkt, len) into the ring (§13.1). Grows by span when needed.
 * Caller guarantees seq is in-window (ring_far_ahead == 0) and not a duplicate.
 * `expected` defines the window origin for span computation. Returns 0 on
 * success, -1 on OOM. */
static int
ring_insert(struct ring *r, uint64_t seq, void *pkt, uint16_t len, uint64_t expected,
            uint64_t enqueue_us)
{
    uint64_t span = seq - expected;
    /* grow when slots unallocated or span >= size (§13.1). */
    if (r->slots == NULL || span >= r->size) {
        if (ring_grow_to_cover(r, span) != 0) {
            return -1;
        }
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    s->seq = seq;
    s->len = len;
    s->pkt = pkt;
    s->enqueue_us = enqueue_us;
    r->count++;
    r->bytes += len;
    return 0;
}

/* Remove the exact seq and return its packet pointer (or NULL if absent).
 * On success *out_len receives the stored length. */
static void *
ring_remove(struct ring *r, uint64_t seq, uint16_t *out_len, uint64_t *out_enqueue_us)
{
    if (r->slots == NULL) {
        return NULL;
    }
    struct slot *s = &r->slots[RING_IDX(r, seq)];
    if (s->pkt == NULL || s->seq != seq) {
        return NULL;
    }
    void *pkt = s->pkt;
    if (out_len != NULL) {
        *out_len = s->len;
    }
    if (out_enqueue_us != NULL) {
        *out_enqueue_us = s->enqueue_us;
    }
    s->pkt = NULL;
    s->seq = 0;
    r->count--;
    r->bytes -= s->len;
    s->len = 0;
    s->enqueue_us = 0;
    return pkt;
}

/* §13.3: bounded forward scan from `expected`, returns the lowest occupied seq.
 * The window guarantees lowest < expected + size, so the scan is bounded by
 * size. Caller must ensure the ring is non-empty. */
static uint64_t
ring_lowest_seq(const struct ring *r, uint64_t expected)
{
    if (r->slots == NULL) {
        return expected; /* self-defensive: never grown → empty (match contains/remove) */
    }
    for (uint32_t i = 0; i < r->size; i++) {
        uint64_t seq = expected + i;
        const struct slot *s = &r->slots[RING_IDX(r, seq)];
        if (s->pkt != NULL && s->seq == seq) {
            return seq;
        }
    }
    return expected; /* defensive: empty ring (caller should not reach here) */
}

/* ─────────────────────── §11.2: reorder_flow + stats ──────────────────────
 *
 * Per-flow receiver state. Buffered packets are heap-copied on admit (the
 * caller's datagram buffer is reused after on_packet returns) and owned by the
 * ring until delivered or discarded. A real shared pool with byte accounting is
 * part B; for part A each buffered slot owns its own malloc'd copy.
 */

/* §17 RX statistics: mqvpn_reorder_stats_t now lives in reorder.h so the public
 * snapshot accessor can return it across the TU boundary. */

typedef struct mqvpn_reorder_flow {
    mqvpn_flow_key_t key;
    uint64_t expected;
    int initialized;
    struct ring buffer; /* §13 elastic ring */

    int gap_timer_active;
    uint64_t gap_deadline_us;
    uint64_t gap_armed_us;
    uint32_t wait_ms; /* receiver-local; v1 = max_wait_ms (§16.3) */
    /* §12.2 reordering mark (3GPP TS 38.323 t-Reordering, RX_NEXT / RX_REORD).
     * rx_next: highest seq buffered in this epoch + 1; written only on a
     * successful ring_insert (so reord-1 is always a buffered seq) and cleared
     * by FLOW_RESET. reord: the mark of the armed period — the timeout skips
     * every gap below it and leaves gaps at or above it to the next period.
     * Meaningful only while gap_timer_active. */
    uint64_t rx_next;
    uint64_t reord;

    uint64_t last_seen_us;     /* observation time (stats) */
    uint64_t last_progress_us; /* deliver/buffer/advance time (eviction) */

    /* ACK-direction demotion (§11.6). pass_through: demoted → reorder bypassed,
     * deliver immediately (ring freed). classify_seen/large: rolling count over
     * the first classify_window real-traffic packets. */
    int pass_through;
    uint16_t classify_seen;
    uint16_t classify_large;

    mqvpn_reorder_stats_t stats;
    struct mqvpn_reorder_flow *next; /* hash chain */
} mqvpn_reorder_flow_t;

/* §11.3 process result enum (source of truth: spec §11.3). */
typedef enum {
    REORDER_DELIVERED,     /* in-order / cold-start: delivered immediately */
    REORDER_BUFFERED,      /* ahead: buffered */
    REORDER_DROPPED_LATE,  /* seq < expected */
    REORDER_DROPPED_LIMIT, /* per-flow limit / pool exhaustion / duplicate */
} reorder_process_result;

struct mqvpn_reorder_rx {
    mqvpn_reorder_config_t cfg;
    uint64_t hash_seed;
    mqvpn_reorder_deliver_fn deliver;
    void *deliver_ctx;

    mqvpn_reorder_flow_t **buckets;
    uint32_t n_buckets;
    uint32_t n_flows;

    /* Lower bounds that let mqvpn_reorder_rx_tick skip its sweeps over every
     * bucket: no armed gap timer expires before next_gap_us, and no flow can
     * become idle before next_idle_us. Arming a timer or creating a flow
     * lowers them, each sweep recomputes its own exactly, and everything else
     * only moves the real values later (progress, a stopped timer), so the
     * sweeps still run on the first tick that has something to do. (A clock
     * that steps back could only delay an eviction by that step.) */
    uint64_t next_gap_us;
    uint64_t next_idle_us;

    /* §13.2 shared packet pool: a global byte budget enforced across all flows.
     * Buffered packets are still individually heap-allocated, but every admit is
     * charged against this counter and rejected when it would exceed
     * cfg.global_max_buffer_bytes (pool exhaustion). */
    uint64_t pool_bytes_used;

    /* §17 stats of flows that have been destroyed (idle eviction / teardown).
     * Folded in here so mqvpn_reorder_rx_get_stats reports lifetime totals that
     * survive eviction, not just the stats of currently-live flows. */
    mqvpn_reorder_stats_t evicted_stats;
};

/* Accumulate every §17 counter of `src` into `dst` (used to fold an evicted
 * flow's stats into the rx-level lifetime accumulator, to aggregate live flows
 * into a snapshot, AND by the server-side cross-conn aggregator). Public so the
 * server reuses ONE accumulation path — a newly added stats field can't silently
 * fall off a hand-rolled field-by-field copy (cf. mqvpn_server_get_reorder_stats,
 * where the residence histogram originally did). */
void
mqvpn_reorder_stats_accumulate(mqvpn_reorder_stats_t *dst,
                               const mqvpn_reorder_stats_t *src)
{
    dst->delivered_count += src->delivered_count;
    dst->too_late_drop_count += src->too_late_drop_count;
    dst->too_far_ahead_drop_count += src->too_far_ahead_drop_count;
    dst->duplicate_drop_count += src->duplicate_drop_count;
    dst->per_flow_limit_drop_count += src->per_flow_limit_drop_count;
    dst->pool_drop_count += src->pool_drop_count;
    dst->reset_discard_count += src->reset_discard_count;
    dst->gap_count += src->gap_count;
    dst->gap_filled_count += src->gap_filled_count;
    dst->gap_timeout_count += src->gap_timeout_count;
    dst->gap_overflow_count += src->gap_overflow_count;
    dst->gap_demote_count += src->gap_demote_count;
    dst->gap_reset_count += src->gap_reset_count;
    dst->ack_demote_count += src->ack_demote_count;
    for (unsigned i = 0; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        dst->residence_bucket[i] += src->residence_bucket[i];
    if (src->residence_max_us > dst->residence_max_us)
        dst->residence_max_us = src->residence_max_us;
    dst->window_slide_count += src->window_slide_count;
}

/* ─────────────────────────── flow table (§14.1) ───────────────────────────
 *
 * 5-tuple-keyed hash table with chaining. LRU eviction + idle sweep are part B;
 * part A only creates and looks up flows.
 */

#define MQVPN_RX_BUCKETS 1024 /* power of two */

static mqvpn_reorder_flow_t *
flow_lookup(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key, uint32_t *out_idx)
{
    uint64_t h = mqvpn_flow_key_hash(key, rx->hash_seed);
    uint32_t idx = (uint32_t)(h & (rx->n_buckets - 1));
    if (out_idx) {
        *out_idx = idx;
    }
    for (mqvpn_reorder_flow_t *f = rx->buckets[idx]; f; f = f->next) {
        if (mqvpn_flow_key_eq(&f->key, key)) {
            return f;
        }
    }
    return NULL;
}

static void flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f);

/* §13.5: bound the RX flow table. Evict the LRU flow (oldest last_progress_us)
 * so a peer flooding distinct inner 5-tuples cannot grow the table without bound
 * (the per-flow structs live outside the packet-pool byte budget). An evicted RX
 * flow simply re-inits first-observed on its next packet, so eviction is free —
 * unlike the TX side, which must never force-evict an active flow. Linear scan;
 * only walked on the rare at-cap creation path. */
static void
evict_lru_flow(mqvpn_reorder_rx_t *rx)
{
    mqvpn_reorder_flow_t **victim_pp = NULL;
    uint64_t oldest = UINT64_MAX;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        for (mqvpn_reorder_flow_t **pp = &rx->buckets[i]; *pp; pp = &(*pp)->next) {
            if ((*pp)->last_progress_us <= oldest) {
                oldest = (*pp)->last_progress_us;
                victim_pp = pp;
            }
        }
    }
    if (victim_pp != NULL) {
        mqvpn_reorder_flow_t *victim = *victim_pp;
        *victim_pp = victim->next; /* unlink before destroy */
        flow_destroy(rx, victim);
        rx->n_flows--;
    }
}

/* Find or create the reorder_flow for `key`. New flows have ring.cap initialized
 * from config (§13.2) but uninitialized seq state (cold-start on first packet,
 * §11.3). Returns NULL on OOM. */
static mqvpn_reorder_flow_t *
flow_get_or_create(mqvpn_reorder_rx_t *rx, const mqvpn_flow_key_t *key)
{
    uint32_t idx = 0;
    mqvpn_reorder_flow_t *f = flow_lookup(rx, key, &idx);
    if (f) {
        return f;
    }
    /* §13.5: enforce the flow-table cap before creating (idx stays valid — it is
     * the hash bucket for `key`, unaffected by which flow is evicted; the prepend
     * below re-reads rx->buckets[idx] after eviction). max_flows == 0 = no cap. */
    if (rx->cfg.max_flows > 0 && rx->n_flows >= rx->cfg.max_flows) {
        evict_lru_flow(rx);
    }
    f = (mqvpn_reorder_flow_t *)calloc(1, sizeof(*f));
    if (!f) {
        return NULL;
    }
    f->key = *key;
    f->initialized = 0;
    /* Per-rule (wait,cap): resolve from the SAME matcher the wait==0 pass-through
     * check uses, so the two never disagree. resolved_* are filled by
     * mqvpn_reorder_config_finalize in rx_new; fall back to the global config when
     * no rule matches. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, key);
        uint32_t cap = r ? r->resolved_cap : rx->cfg.cap_packets_per_flow;
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        ring_init(&f->buffer, cap);
        f->wait_ms = wait_ms;
    }
    f->next = rx->buckets[idx];
    rx->buckets[idx] = f;
    rx->n_flows++;
    /* last_progress_us is still 0 here: let the next tick sweep. */
    rx->next_idle_us = 0;
    return f;
}

/* ─────────────────────────── timer helpers (§12) ──────────────────────────
 *
 * Maintains the §11.1 invariant: gap_timer_active is set exactly when the buffer
 * is non-empty. One armed timer = one "period" (§17): it waits for the cohort of
 * gaps present when it was armed (every missing seq below `reord`), stays
 * anchored while the cohort is incomplete, ends when expected reaches `reord`
 * (filled / overflow) or the deadline passes (timeout), and restarts with a
 * fresh mark if anything is still buffered (§12.2). The invariants below hold at
 * operation boundaries (after a packet, a tick, a reset or a demote is fully
 * processed), not in the middle of a drain:
 *
 *   gap_timer_active  ⟺  !ring_empty
 *   gap_timer_active  ⟹  expected < reord <= rx_next  ∧  ring_contains(reord-1)
 */

static void
arm_gap_timer(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us,
              uint32_t wait_ms)
{
    f->gap_timer_active = 1;
    f->gap_armed_us = now_us;
    f->gap_deadline_us = now_us + (uint64_t)wait_ms * 1000ULL;
    if (f->gap_deadline_us < rx->next_gap_us) rx->next_gap_us = f->gap_deadline_us;
}

static void
stop_gap_timer(mqvpn_reorder_flow_t *f)
{
    f->gap_timer_active = 0;
}

/* §12.2: called after expected advanced. If the armed period's cohort is done
 * (expected reached the mark, or the buffer drained), end it on the caller's
 * §17 counter and stop the timer. ring_empty implies expected >= reord (reord-1
 * is buffered until delivered) but is spelled out to keep §11.1 self-evident. */
static void
period_end_if_done(mqvpn_reorder_flow_t *f, uint64_t *end_counter)
{
    if (f->gap_timer_active && (ring_empty(&f->buffer) || f->expected >= f->reord)) {
        (*end_counter)++;
        stop_gap_timer(f);
    }
}

/* §12.2: with the timer stopped and packets still buffered, start a new period
 * whose cohort is everything missing below rx_next. */
static void
period_start_if_needed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (!f->gap_timer_active && !ring_empty(&f->buffer)) {
        f->reord = f->rx_next;
        arm_gap_timer(rx, f, now_us, f->wait_ms);
        f->stats.gap_count++;
    }
}

/* ───────────────── deliver helpers + contiguous drain (§11.3) ──────────────
 */

/* Added-latency histogram: record one delivered packet's residence time (the
 * latency the reorder buffer imposed: 0 for in-order pass-through, deliver_us -
 * enqueue_us for a buffered packet). Pure observability — never affects delivery
 * or ordering. */
static void
record_residence(mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    /* wrap-safe: a backwards-clock blip (now_us < enq_us) must not produce a
     * garbage residence that corrupts the histogram / max (cf. the idle-grace
     * guard in this file). */
    uint64_t residence_us = (now_us > enq_us) ? (now_us - enq_us) : 0;
    unsigned i = 0;
    while (i < MQVPN_REORDER_LAT_BUCKETS - 1 && residence_us > reorder_lat_bound_us[i])
        i++;
    f->stats.residence_bucket[i]++;
    if (residence_us > f->stats.residence_max_us)
        f->stats.residence_max_us = residence_us;
}

/* qth percentile (in ms) over the residence histogram, scanning from
 * `lo_bucket` (0 = all packets; 1 = buffered-only, skipping the residence-0
 * in-order packets). The bucket's upper bound is reported, except the overflow
 * bucket which reports the exact tracked max. */
static double
lat_percentile(const mqvpn_reorder_stats_t *st, double q, unsigned lo_bucket)
{
    uint64_t total = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++)
        total += st->residence_bucket[i];
    if (total == 0) return 0.0;
    /* approximate ceil; exact integer precision not required for a coarse
     * histogram percentile */
    uint64_t target = (uint64_t)(q * (double)total + 0.999999);
    if (target == 0) target = 1; /* guards q==0 callers */
    uint64_t cum = 0;
    for (unsigned i = lo_bucket; i < MQVPN_REORDER_LAT_BUCKETS; i++) {
        cum += st->residence_bucket[i];
        if (cum >= target) {
            if (i == MQVPN_REORDER_LAT_BUCKETS - 1)
                return (double)st->residence_max_us / 1000.0;
            return (double)reorder_lat_bound_us[i] / 1000.0;
        }
    }
    return (double)st->residence_max_us / 1000.0;
}

double
mqvpn_reorder_latency_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 0);
}

double
mqvpn_reorder_latency_buffered_percentile(const mqvpn_reorder_stats_t *st, double q)
{
    return lat_percentile(st, q, 1);
}

uint64_t
mqvpn_reorder_stats_layout_id(void)
{
    return MQVPN_REORDER_STATS_LAYOUT_ID;
}

static void
deliver_pkt(mqvpn_reorder_rx_t *rx, const uint8_t *pkt, size_t len,
            mqvpn_reorder_flow_t *f, uint64_t now_us, uint64_t enq_us)
{
    rx->deliver(pkt, len, rx->deliver_ctx);
    f->stats.delivered_count++;
    record_residence(f, now_us, enq_us);
}

/* §13.2 pool accounting: a buffered heap copy is leaving the ring (delivered or
 * discarded). Uncharge its bytes from the shared pool and free the copy. */
static void
pool_release(mqvpn_reorder_rx_t *rx, void *pkt, uint16_t len)
{
    if (rx->pool_bytes_used >= len) {
        rx->pool_bytes_used -= len;
    } else {
        rx->pool_bytes_used = 0; /* defensive: never underflow */
    }
    free(pkt);
}

/* Release all resources owned by a reorder_flow (buffered copies + slots), then
 * free the flow itself. Pool bytes are uncharged via pool_release. Used by both
 * idle eviction (§14) and teardown. */
static void
flow_destroy(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    mqvpn_reorder_stats_accumulate(&rx->evicted_stats,
                                   &f->stats); /* §17: preserve lifetime totals */
    if (f->buffer.slots != NULL) {
        for (uint32_t j = 0; j < f->buffer.size; j++) {
            if (f->buffer.slots[j].pkt != NULL) {
                pool_release(rx, f->buffer.slots[j].pkt, f->buffer.slots[j].len);
            }
        }
    }
    ring_free(&f->buffer);
    free(f);
}

/* Deliver every contiguously-buffered packet starting at flow->expected,
 * advancing expected and releasing each delivered heap copy (§11.3 drain). */
static void
drain_contiguous(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint16_t len = 0;
    uint64_t enq = 0;
    void *pkt;
    while ((pkt = ring_remove(&f->buffer, f->expected, &len, &enq)) != NULL) {
        deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
        pool_release(rx, pkt, len);
        f->expected++;
    }
}

/* ───────────────── §12: timeout handler + overflow flush ───────────────────
 *
 * Both deliver buffered packets ascending and skip missing seqs; they differ in
 * how far they skip and which §17 counter they charge. The timeout skips the
 * whole cohort (everything below `reord`); the overflow flush skips one head gap
 * to free space and lets period_end_if_done decide whether that reached the mark.
 */

/* Skip the current gap: advance expected to the lowest buffered seq, then drain
 * the contiguous run from there. Caller guarantees buffer non-empty. */
static void
skip_to_lowest_and_drain(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
    if (lowest > f->expected) {
        f->expected = lowest; /* O(1) skip past the missing seq(s) */
    }
    drain_contiguous(rx, f, now_us);
    f->last_progress_us = now_us;
}

/* §12.1 gap-timeout handler. Precondition: timer armed (⟺ buffer non-empty,
 * §11.1). Deliver every buffered packet below the mark, skipping each missing
 * seq, then whatever is contiguous from the mark on. While expected < reord the
 * seq reord-1 is still buffered, so each iteration delivers at least one packet
 * and the scan is bounded by the ring size (§13.3). The period ended by timeout;
 * a new one starts if anything (above the old mark) is still waiting (§12.2). */
static void
on_gap_timeout(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (ring_empty(&f->buffer)) { /* §12.1: invariant says unreachable; defensive */
        stop_gap_timer(f);
        return;
    }
    f->stats.gap_timeout_count++; /* §17: this period ends by timeout */

    while (!ring_empty(&f->buffer) && f->expected < f->reord) {
        f->expected =
            ring_lowest_seq(&f->buffer, f->expected); /* < reord: reord-1 is buffered */
        drain_contiguous(rx, f, now_us);              /* may run on past reord */
    }
    f->last_progress_us = now_us;

    stop_gap_timer(f);
    period_start_if_needed(rx, f, now_us);
}

/* §12.3 overflow_flush: force-skip the current head gap to free buffer space
 * without halting processing. Precondition: buffer non-empty (§11.3/§13.5 —
 * empty-buffer limit/pool exhaustion is a drop, never a flush). The head gap is
 * always inside the cohort (reord-1 is buffered, so lowest <= reord-1).
 *
 * §17 accounting: the flush ends the period as overflow only if it carried
 * expected to the mark; a partial flush that stops at a lower gap keeps the same
 * anchored period alive (no rearm, no terminator). Either way the mark for any
 * new period is taken NOW — before the arriving packet that triggered the flush
 * is classified and inserted — so a gap that packet opens belongs to the next
 * cohort (bounded by 2W like every deferred gap, §12.2). */
static void
overflow_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    skip_to_lowest_and_drain(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* §13.4 window slide: an arrival at or beyond expected + cap proves the sender
 * is a whole window past `expected`, so nothing below `origin` can be waited
 * for any longer. Dropping the arrival instead left the window where it was,
 * and only a timeout or a flush of BUFFERED packets moves it: a flow that lost
 * cap or more packets in a row with nothing buffered then dropped everything
 * it received until idle eviction reset it (ingress_idle_timeout_sec, 30 s by
 * default), and so did a flow whose packet rate times the time a gap is held
 * reached cap.
 *
 * Move the window just far enough that the arrival is its last slot (the
 * caller passes origin = seq - cap + 1), so packets still in flight behind it
 * keep their place: deliver what is buffered below `origin` in ascending
 * order, giving up the gaps as a timeout does, then the run that starts at
 * `origin`. Every buffered seq lies in [expected, expected + size), which
 * bounds the scan by the ring size however far the window moves. Period
 * accounting is overflow_flush's: the slide ends the armed period only if it
 * carried `expected` to the mark. */
static void
slide_window_to(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t origin,
                uint64_t now_us)
{
    uint64_t delivered = f->stats.delivered_count;
    uint64_t end = origin;
    if (end - f->expected > f->buffer.size) {
        end = f->expected + f->buffer.size;
    }
    for (uint64_t s = f->expected; s < end && !ring_empty(&f->buffer); s++) {
        uint16_t len = 0;
        uint64_t enq = 0;
        void *pkt = ring_remove(&f->buffer, s, &len, &enq);
        if (pkt != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, len, f, now_us, enq);
            pool_release(rx, pkt, len);
        }
    }
    f->expected = origin;
    drain_contiguous(rx, f, now_us);
    f->stats.window_slide_count++;
    /* Progress is a delivery, not the move itself: if the arrival is then
     * refused (a byte limit below one packet, or a failed allocation), the
     * flow must still idle out and cold-start instead of sliding forever. */
    if (f->stats.delivered_count != delivered) {
        f->last_progress_us = now_us;
    }
    period_end_if_done(f, &f->stats.gap_overflow_count);
    period_start_if_needed(rx, f, now_us);
}

/* ─────────────────── §11.6: FLOW_RESET buffer discard + reset ──────────────
 *
 * FLOW_RESET is a seq-space discontinuity: the old epoch's buffered packets must
 * NOT be delivered (their seqs are meaningless in the new epoch). This is
 * distinct from overflow_flush (same seq space, advances one period) and from
 * the part-C demote flush (delivers ascending then stops reordering). Here we
 * DISCARD (drop + free) the old buffer.
 */

/* §11.6 discard_buffer_for_reset: drop every old-epoch buffered packet (count
 * them via reset_discard_count), charging gap_reset_count if an armed period is
 * being ended, then free the ring and stop the timer. Normally the buffer is
 * already empty at a genuine reset (the gap timer drained it long ago), so this
 * usually does nothing beyond stopping an inactive timer. */
static void
discard_buffer_for_reset(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    if (f->gap_timer_active) {
        f->stats.gap_reset_count++; /* §17: armed period ended by reset (usually 0) */
    }
    if (f->buffer.slots != NULL) {
        for (uint32_t i = 0; i < f->buffer.size; i++) {
            struct slot *s = &f->buffer.slots[i];
            if (s->pkt != NULL) {
                pool_release(rx, s->pkt, s->len); /* drop, NOT deliver (§11.6) */
                f->stats.reset_discard_count++;
                s->pkt = NULL;
            }
        }
    }
    stop_gap_timer(f);
    f->rx_next = 0; /* §12.2: the new epoch's seqs may be far below the old ones */
    f->reord = 0;
    ring_free(&f->buffer); /* frees slots, zeroes size/count/bytes; cap preserved */
}

/* §11.6 reset_reorder_flow: discard the old epoch buffer and reinitialize the
 * classifier / pass_through state (reused 5-tuple / epoch reset re-classify).
 * expected / initialized are set by the caller (§11.3 step 1). */
static void
reset_reorder_flow(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f)
{
    discard_buffer_for_reset(rx, f);
    f->pass_through = 0;
    f->classify_seen = 0;
    f->classify_large = 0;
}

/* ───────────────── §11.6: ACK-direction demotion classifier ───────────────
 *
 * A cheap rolling classifier observes the first `classify_window` real-traffic
 * packets of a flow. The judgment length is the INNER UDP PAYLOAD length (§11.6
 * "udp_payload_len" / should-fix 2): IP + UDP headers excluded, so IPv4/IPv6
 * header-length differences and the 8-byte UDP header do not skew the verdict.
 * After the window, large <= ack_demote_max_large_packets (a COUNT threshold,
 * tolerating 1-2 client-Initial large packets) ⇒ ACK direction ⇒ demote.
 */

typedef enum {
    CLASSIFY_UNCHANGED,
    CLASSIFY_DEMOTED, /* demote decided; pass_through/flush handled by caller (§11.3 step
                         4) */
} classify_result;

/* §11.6 udp_payload_len: inner UDP payload length of a bare inner IP packet
 * (IP header + 8-byte UDP header excluded). The packet has already been
 * 5-tuple-parsed (so it is a well-formed IPv4/IPv6 UDP packet); we recompute the
 * header span here to subtract it. Returns 0 if the packet is too short for a
 * UDP payload (defensive — should not happen post-parse). */
static uint32_t
inner_udp_payload_len(const uint8_t *pkt, uint16_t len)
{
    if (len < 1) {
        return 0;
    }
    uint8_t version = (uint8_t)(pkt[0] >> 4);
    size_t hdr = 0;
    if (version == 4) {
        if (len < 20) {
            return 0;
        }
        hdr = (size_t)(pkt[0] & 0x0f) * 4; /* IHL words → bytes */
    } else if (version == 6) {
        /* The 5-tuple parser already walked any extension headers; for the
         * classifier we use the fixed 40-byte IPv6 header. Extension headers are
         * rare on inner UDP and would only make the payload appear slightly
         * larger, never flipping a small ACK to large. */
        hdr = 40;
    } else {
        return 0;
    }
    size_t l4 = hdr + 8; /* + UDP header */
    if ((size_t)len <= l4) {
        return 0;
    }
    return (uint32_t)((size_t)len - l4);
}

/* §11.6 classify_update: JUDGMENT ONLY. Observes one real-traffic packet, counts
 * it as large iff its inner UDP payload >= small_packet_threshold_bytes, and on
 * the window-closing packet returns CLASSIFY_DEMOTED iff the large count is at or
 * below ack_demote_max_large_packets. Never touches pass_through or the buffer —
 * the caller (step 4) owns that. A no-op once the window has closed, and when the
 * eval force-no-demotion knob is set (§24 determinism). */
static classify_result
classify_update(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                uint16_t len)
{
    if (rx->cfg.eval_force_no_demotion) {
        return CLASSIFY_UNCHANGED; /* §24 eval determinism: never demote */
    }
    if (f->classify_seen >= rx->cfg.classify_window) {
        return CLASSIFY_UNCHANGED; /* already judged */
    }
    f->classify_seen++;
    if (inner_udp_payload_len(pkt, len) >= rx->cfg.small_packet_threshold_bytes) {
        f->classify_large++;
    }
    if (f->classify_seen == rx->cfg.classify_window) {
        if (f->classify_large <= rx->cfg.ack_demote_max_large_packets) {
            return CLASSIFY_DEMOTED; /* nearly all small → ACK direction */
        }
    }
    return CLASSIFY_UNCHANGED;
}

/* §11.6 flush_buffer_for_demote: the flow has been judged ACK-direction; move to
 * pass-through within the SAME seq space. Deliver every remaining buffered packet
 * in ascending seq order (skipping gaps — we no longer wait), then free the ring
 * and stop the timer. Distinct from overflow_flush (advances one period) and from
 * discard_buffer_for_reset (drops, new epoch). The current packet was already
 * handled by step 3, so this flushes only the REMAINING buffer.
 *
 * §17 accounting: charge gap_demote_count only when this ends an ACTIVE armed
 * period (gap_timer_active), keeping the §17 identity exact. */
static void
flush_buffer_for_demote(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t now_us)
{
    if (f->gap_timer_active) {
        f->stats.gap_demote_count++; /* §17: armed period ended by demote flush */
    }
    while (!ring_empty(&f->buffer)) {
        uint64_t lowest = ring_lowest_seq(&f->buffer, f->expected);
        f->expected = lowest; /* skip the gap; ascending delivery from here */
        uint16_t plen = 0;
        uint64_t enq = 0;
        void *pkt;
        while ((pkt = ring_remove(&f->buffer, f->expected, &plen, &enq)) != NULL) {
            deliver_pkt(rx, (const uint8_t *)pkt, plen, f, now_us, enq);
            pool_release(rx, pkt, plen);
            f->expected++;
        }
    }
    f->last_progress_us = now_us;
    stop_gap_timer(f);
    ring_free(&f->buffer); /* pass-through: ring no longer needed */
}

/* ─────────────────────── §11.3 buffer_admit + process ─────────────────────
 */

/* §13.5 per-flow limit predicate: would admitting `len` more bytes push the flow
 * past its packet-count cap or byte budget? count == cap is the §13.5 packet
 * limit (the window already bounds span via the far-ahead gate; this bounds
 * occupancy). bytes is checked against max_buffer_bytes_per_flow. */
static int
would_exceed_per_flow_limits(const mqvpn_reorder_rx_t *rx, const mqvpn_reorder_flow_t *f,
                             uint16_t len)
{
    if (f->buffer.count >= f->buffer.cap) {
        return 1;
    }
    if (f->buffer.bytes + len > rx->cfg.max_buffer_bytes_per_flow) {
        return 1;
    }
    return 0;
}

/* §13.2 global pool: would charging `len` bytes exceed the shared byte budget? */
static int
pool_would_exhaust(const mqvpn_reorder_rx_t *rx, uint16_t len)
{
    return rx->pool_bytes_used + len > rx->cfg.global_max_buffer_bytes;
}

/* Commit an in-window, non-duplicate, within-limits ahead packet to the ring:
 * heap-copy, charge the pool, insert, advance rx_next, arm the gap timer on
 * empty→non-empty (§11.1/§12.2). Returns REORDER_BUFFERED, or REORDER_DROPPED_LIMIT on a
 * (defensive) copy/insert allocation failure. */
static reorder_process_result
buffer_insert_committed(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                        const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    void *copy = malloc(len);
    if (!copy) {
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    memcpy(copy, pkt, len);

    if (ring_insert(&f->buffer, seq, copy, len, f->expected, now_us) != 0) {
        free(copy);
        f->stats.pool_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    rx->pool_bytes_used += len; /* §13.2 charge after a successful insert */
    f->last_progress_us = now_us;
    /* §12.2: rx_next tracks the highest BUFFERED seq + 1, so it moves only after
     * a successful insert (a failed insert must not make reord point at a seq
     * that is not in the ring). Then arm if this made the buffer non-empty. */
    if (seq + 1 > f->rx_next) {
        f->rx_next = seq + 1;
    }
    period_start_if_needed(rx, f, now_us);
    return REORDER_BUFFERED;
}

/* The packet is the expected one: deliver it and whatever it makes contiguous.
 * §12.2: cohort complete → filled (+ restart if more is buffered); cohort
 * incomplete → the anchored timer keeps its deadline. */
static reorder_process_result
deliver_in_order(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, const uint8_t *pkt,
                 uint16_t len, uint64_t now_us)
{
    deliver_pkt(rx, pkt, len, f, now_us, now_us);
    f->expected++;
    f->last_progress_us = now_us;
    drain_contiguous(rx, f, now_us);
    period_end_if_done(f, &f->stats.gap_filled_count);
    period_start_if_needed(rx, f, now_us);
    return REORDER_DELIVERED;
}

/* §11.3 reclassify after an overflow_flush moved `expected`: the current packet
 * must be re-checked against the new window (late / in-order+drain /
 * duplicate; it was in the window before the flush, so it cannot be beyond the
 * window after it). Returns the post-flush result. Caller has already flushed. */
static reorder_process_result
reclassify_after_flush(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (seq < f->expected) {
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE;
    }
    if (seq == f->expected) {
        return deliver_in_order(rx, f, pkt, len, now_us);
    }
    if (ring_contains(&f->buffer, seq)) {
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT;
    }
    return REORDER_BUFFERED; /* caller falls through to a fresh limit/pool admit */
}

/* §11.3 buffer_admit: the current packet is ahead and in-window. Duplicate →
 * drop (no replace, §11.3). Otherwise enforce the per-flow limit and global pool
 * (§13.2/§13.5): on a limit/pool hit with a NON-empty buffer, overflow_flush to
 * free space then RECLASSIFY the packet against the advanced window; with an
 * EMPTY buffer there is nothing to flush, so drop (per_flow_limit / pool). */
static reorder_process_result
buffer_admit(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (ring_contains(&f->buffer, seq)) { /* duplicate */
        f->stats.duplicate_drop_count++;
        return REORDER_DROPPED_LIMIT; /* believe the first arrival; not classified */
    }

    /* --- per-flow limit (count / bytes), §13.5 --- */
    if (would_exceed_per_flow_limits(rx, f, len)) {
        if (ring_empty(&f->buffer)) { /* overflow_flush needs a non-empty buffer */
            f->stats.per_flow_limit_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us);
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r; /* late / in-order+drain / duplicate resolved it */
        }
        /* still an in-window ahead packet → fall through to pool + insert below */
    }

    /* --- global pool (§13.2) --- */
    if (pool_would_exhaust(rx, len)) {
        if (ring_empty(&f->buffer)) { /* no room to free by flushing self */
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
        overflow_flush(rx, f, now_us); /* collapse self to free pool → reclassify */
        reorder_process_result r = reclassify_after_flush(rx, f, seq, pkt, len, now_us);
        if (r != REORDER_BUFFERED) {
            return r;
        }
        if (pool_would_exhaust(rx, len)) { /* still no space → drop */
            f->stats.pool_drop_count++;
            return REORDER_DROPPED_LIMIT;
        }
    }

    return buffer_insert_committed(rx, f, seq, pkt, len, now_us);
}

/* §11.3 process_reorder_packet: cold-start init / in-order + drain / late drop /
 * ahead admit. Returns the result enum. */
static reorder_process_result
process_reorder_packet(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq,
                       const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    if (!f->initialized) { /* cold start (FLOW_RESET-all-loss fallback) */
        f->initialized = 1;
        f->expected = seq;
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->expected++;
        f->last_progress_us = now_us;
        return REORDER_DELIVERED;
    }

    if (seq == f->expected) { /* in-order */
        return deliver_in_order(rx, f, pkt, len, now_us);
    }

    if (seq < f->expected) { /* late */
        f->stats.too_late_drop_count++;
        return REORDER_DROPPED_LATE; /* last_progress NOT updated */
    }

    /* --- ahead --- §13.4 off-by-one; works even when slots==NULL (§24.9).
     * Beyond the window: slide it so seq is its last slot. With cap 1, or when
     * the drain ran up to seq, that makes seq the expected one. */
    if (ring_far_ahead(&f->buffer, seq, f->expected)) {
        slide_window_to(rx, f, seq - f->buffer.cap + 1, now_us);
        if (seq == f->expected) {
            return deliver_in_order(rx, f, pkt, len, now_us);
        }
    }
    return buffer_admit(rx, f, seq, pkt, len, now_us);
}

/* §11.3 on_reordered dispatch. Step ordering is fixed by the spec:
 *   1. FLOW_RESET honor       (idle-grace; reset_reorder_flow un-demotes + reclassifies)
 *   2. pass_through fast path  (ACK demotion mode B: deliver immediately, ring freed)
 *   3. process_reorder_packet  (cold-start / in-order+drain / late / ahead / dup)
 *   4. classify + demote       (real traffic only; judgment-only classifier)
 */
static void
on_reordered(mqvpn_reorder_rx_t *rx, mqvpn_reorder_flow_t *f, uint64_t seq, uint8_t flags,
             const uint8_t *pkt, uint16_t len, uint64_t now_us)
{
    f->last_seen_us = now_us;

    /* 1. FLOW_RESET honor (§11.3 step 1 / §14.2(a)). Honor only when the flow is
     *    uninitialized OR has been idle longer than the idle-grace window: a
     *    genuine sender-eviction reset arrives after egress_idle silence so the
     *    receiver's last_progress is stale; an intra-burst late packet of a fresh
     *    epoch (now - last_progress < grace) is NOT honored and falls through —
     *    becoming a late drop if seq < expected, with no rollback (§14.2(a)). */
    if (flags & MQVPN_REORDER_FLAG_RESET) {
        uint64_t grace_us = (uint64_t)rx->cfg.reset_idle_grace_ms * 1000ULL;
        /* wrap-safe: a backwards-clock blip (now_us < last_progress) must NOT
         * spuriously satisfy idle-grace and discard live data (§11.3). */
        if (!f->initialized ||
            (now_us > f->last_progress_us && (now_us - f->last_progress_us) > grace_us)) {
            reset_reorder_flow(rx, f); /* discard old buffer (NOT deliver) + reinit */
            f->initialized = 1;
            f->expected = seq;
            deliver_pkt(rx, pkt, len, f, now_us, now_us);
            f->expected++;
            f->last_progress_us = now_us;
            return;
        }
        /* idle-grace not met → ignore the flag and fall through to normal path. */
    }

    /* 2. pass_through (ACK demotion mode B, §11.5): demoted flows keep their
     *    struct (for FLOW_RESET un-demote above + idle eviction) but the ring is
     *    freed; deliver immediately without looking at seq. Evaluated AFTER step 1
     *    so an idle-grace reset un-demotes + reclassifies the flow. */
    if (f->pass_through) {
        deliver_pkt(rx, pkt, len, f, now_us, now_us);
        f->last_progress_us = now_us;
        return;
    }

    /* 3. process the current packet through the normal reorder logic. */
    reorder_process_result res = process_reorder_packet(rx, f, seq, pkt, len, now_us);

    /* 4. ACK demotion (§11.6). Only real traffic (delivered / buffered / late)
     *    feeds the classifier; anomalous drops (limit / pool /
     *    duplicate) neither count nor trigger demote (§24.9 line 1122).
     *    classify_update returns a JUDGMENT only; on CLASSIFY_DEMOTED the caller
     *    flushes the REMAINING buffer (the current packet was already handled by
     *    step 3, so a gap-filler current is delivered first and an ahead current
     *    is flushed in ascending order, §24.9 lines 1127-1128). */
    if (res == REORDER_DELIVERED || res == REORDER_BUFFERED ||
        res == REORDER_DROPPED_LATE) {
        if (classify_update(rx, f, pkt, len) == CLASSIFY_DEMOTED) {
            flush_buffer_for_demote(rx, f, now_us);
            f->pass_through = 1;
            f->stats.ack_demote_count++;
        }
    }
}

/* ───────────────────────────── public API ─────────────────────────────── */

mqvpn_reorder_rx_t *
mqvpn_reorder_rx_new(const mqvpn_reorder_config_t *cfg, uint64_t hash_seed,
                     mqvpn_reorder_deliver_fn deliver, void *deliver_ctx)
{
    if (!cfg || !deliver || mqvpn_reorder_config_validate(cfg) != 0) {
        return NULL;
    }
    mqvpn_reorder_rx_t *rx = (mqvpn_reorder_rx_t *)calloc(1, sizeof(*rx));
    if (!rx) {
        return NULL;
    }
    rx->cfg = *cfg;
    /* Resolve each rule's effective (wait,cap) AFTER the global validate above and
     * the cfg copy. validate is global-only and runs pre-finalize (it would see
     * resolved_cap==0 otherwise); finalize fills resolved_wait_ms/resolved_cap with
     * rule-explicit > global-explicit > preset > builtin precedence. This is the
     * single production finalize site — rx_new is always built (INI/JSON/builder
     * all flow through here), so per-flow resolution below can rely on it. */
    mqvpn_reorder_config_finalize(&rx->cfg);
    rx->hash_seed = hash_seed;
    rx->deliver = deliver;
    rx->deliver_ctx = deliver_ctx;
    rx->n_buckets = MQVPN_RX_BUCKETS;
    rx->buckets = (mqvpn_reorder_flow_t **)calloc(rx->n_buckets, sizeof(*rx->buckets));
    if (!rx->buckets) {
        free(rx);
        return NULL;
    }
    return rx;
}

void
mqvpn_reorder_rx_free(mqvpn_reorder_rx_t *rx)
{
    if (!rx) {
        return;
    }
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        mqvpn_reorder_flow_t *f = rx->buckets[i];
        while (f) {
            mqvpn_reorder_flow_t *next = f->next;
            flow_destroy(rx, f);
            f = next;
        }
    }
    free(rx->buckets);
    free(rx);
}

void
mqvpn_reorder_rx_on_packet(mqvpn_reorder_rx_t *rx, const uint8_t *payload, size_t len,
                           uint64_t now_us)
{
    uint8_t type = 0, flags = 0;
    uint64_t seq = 0;
    if (mqvpn_reorder_wire_decode(payload, len, &type, &flags, &seq) != 0) {
        return; /* datagram shorter than header (§21) */
    }
    if (type != MQVPN_REORDER_TYPE_V1) {
        return; /* not a reorder datagram (caller should route RAW elsewhere) */
    }
    const uint8_t *inner = payload + MQVPN_REORDER_HDR_LEN;
    size_t inner_len = len - MQVPN_REORDER_HDR_LEN;
    if (inner_len == 0 || inner_len > UINT16_MAX) {
        return; /* nothing to deliver / oversized */
    }

    /* §11.5 mode A: wait==0 → immediate pass-through, no flow state. Under
     * per-rule profiles this is a per-flow decision (a global MaxWaitMs=0 must
     * NOT pre-empt a rule whose resolved wait is non-zero). Keep the cheap
     * global short-circuit only when there are no rules to consult. */
    if (rx->cfg.max_wait_ms == 0 && rx->cfg.n_rules == 0) {
        rx->deliver(inner, inner_len, rx->deliver_ctx);
        return;
    }

    /* §6: flow key is the inner-IP 5-tuple. Parsed ONCE here and threaded through
     * to the per-flow wait decision AND flow_get_or_create (no double-parse). If
     * the inner packet is not a parseable UDP 5-tuple it should not have been
     * stamped REORDERED; drop.
     *
     * Behavior delta (intended, not a regression): with n_rules>0 and global
     * wait==0, a packet that fails this parse is now dropped here rather than
     * delivered by the old global short-circuit. An unparseable inner packet
     * should never have been REORDERED-stamped, so this is correct. */
    mqvpn_flow_key_t key;
    if (mqvpn_reorder_parse_5tuple(inner, inner_len, &key) != 0) {
        return;
    }

    /* §11.5 mode A, per-flow: resolve the effective wait from the matching rule
     * (resolved_wait_ms, filled by finalize in rx_new) or the global default, and
     * pass through immediately when it is 0 — consistent with the cap/wait
     * flow_get_or_create resolves below for non-zero waits. */
    {
        const mqvpn_reorder_rule_t *r = mqvpn_reorder_match_rule(&rx->cfg, &key);
        uint32_t wait_ms = r ? r->resolved_wait_ms : rx->cfg.max_wait_ms;
        if (wait_ms == 0) {
            rx->deliver(inner, inner_len, rx->deliver_ctx);
            return;
        }
    }

    mqvpn_reorder_flow_t *f = flow_get_or_create(rx, &key);
    if (!f) {
        return; /* OOM: drop */
    }
    on_reordered(rx, f, seq, flags, inner, (uint16_t)inner_len, now_us);
}

void
mqvpn_reorder_rx_tick(mqvpn_reorder_rx_t *rx, uint64_t now_us)
{
    /* Population early-return: both sweeps below walk all rx->n_buckets
     * (MQVPN_RX_BUCKETS = 1024) bucket heads every call, and the caller
     * (mqvpn_client_tick / mqvpn_server_tick) fires per event-loop iteration —
     * potentially thousands of times per second under load. With no flows
     * there is nothing to time out or evict, so skip the ungated sweeps
     * entirely. Same pattern as mqvpn_tcp_lane_tick's n_tcp_flows==0 gate.
     * (No cadence gate here: the gap-timeout sweep has sub-second deadlines,
     * so it must run every tick while flows exist.) */
    if (rx->n_flows == 0) {
        return;
    }

    /* §12.1: (a) fire gap timeouts for flows whose deadline has passed. The
     * sweep runs only once the earliest armed deadline may have passed (see
     * next_gap_us); it recomputes that bound, including timers it re-arms. */
    if (now_us >= rx->next_gap_us) {
        rx->next_gap_us = UINT64_MAX;
        for (uint32_t i = 0; i < rx->n_buckets; i++) {
            for (mqvpn_reorder_flow_t *f = rx->buckets[i]; f; f = f->next) {
                if (!f->gap_timer_active) continue;
                if (f->gap_deadline_us <= now_us) {
                    on_gap_timeout(rx, f, now_us); /* a re-arm lowers the bound */
                } else if (f->gap_deadline_us < rx->next_gap_us) {
                    rx->next_gap_us = f->gap_deadline_us;
                }
            }
        }
    }

    /* §14 / §14.2(c): (b) idle eviction sweep on last_progress_us. A flow that
     * makes no progress (e.g. all K reset packets lost → stuck blackhole) goes
     * stale and is evicted here; its next packet re-inits via cold-start
     * (first-observed). This is the guaranteed reset backstop. Like (a), it
     * runs only once the earliest flow may have gone idle (next_idle_us). */
    uint64_t idle_us = (uint64_t)rx->cfg.ingress_idle_timeout_sec * 1000000ULL;
    if (now_us < rx->next_idle_us) return;
    rx->next_idle_us = UINT64_MAX;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        mqvpn_reorder_flow_t **pp = &rx->buckets[i];
        while (*pp != NULL) {
            mqvpn_reorder_flow_t *f = *pp;
            /* wrap-safe: a backwards-clock blip must NOT spuriously evict a live
             * flow (§14 / §14.2(c)). */
            if (now_us > f->last_progress_us &&
                (now_us - f->last_progress_us) > idle_us) {
                *pp = f->next; /* unlink from the chain */
                flow_destroy(rx, f);
                rx->n_flows--;
            } else {
                /* Evicted on the first tick strictly after this. */
                uint64_t idle_at = f->last_progress_us + idle_us + 1;
                if (idle_at < rx->next_idle_us) rx->next_idle_us = idle_at;
                pp = &f->next;
            }
        }
    }
}

uint64_t
mqvpn_reorder_rx_next_deadline_us(const mqvpn_reorder_rx_t *rx)
{
    if (!rx || rx->n_flows == 0) return UINT64_MAX;
    return rx->next_gap_us;
}

void
mqvpn_reorder_rx_get_stats(const mqvpn_reorder_rx_t *rx, mqvpn_reorder_stats_t *out)
{
    if (!rx || !out) {
        return;
    }
    /* §17 lifetime snapshot: evicted-flow totals + every currently-live flow.
     * The §17 identity holds over the sum because it holds per-flow. */
    *out = rx->evicted_stats;
    for (uint32_t i = 0; i < rx->n_buckets; i++) {
        for (const mqvpn_reorder_flow_t *f = rx->buckets[i]; f; f = f->next) {
            mqvpn_reorder_stats_accumulate(out, &f->stats);
        }
    }
}

void
mqvpn_reorder_rx_set_force_no_demotion(mqvpn_reorder_rx_t *rx, int force)
{
    if (rx) {
        rx->cfg.eval_force_no_demotion = force ? 1 : 0; /* §24 eval determinism */
    }
}
