// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"
#include "json_stats.h"

#include <string.h>

static int
prov_rc(int rc)
{
    return rc == MGMT_PROV_UNSUPPORTED ? CMP_E_UNSUPPORTED : CMP_E_UNAVAILABLE;
}

static int
read_stats(mgmt_call_t *c, mqvpn_stats_t *st)
{
    const mgmt_provider_t *p = c->core->provider;
    if (!p || !p->stats) return CMP_E_UNAVAILABLE;
    memset(st, 0, sizeof(*st));
    st->struct_size = sizeof(*st);
    int rc = p->stats(p->ctx, st);
    return rc == MGMT_PROV_OK ? 0 : prov_rc(rc);
}

int
mgmt_stats_get(mgmt_call_t *c, yyjson_mut_val **result)
{
    mqvpn_stats_t st;
    int rc = read_stats(c, &st);
    if (rc) return rc;
    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *o = yyjson_mut_obj(d);
    if (!o || !mgmt_add_traffic(d, o, &st) ||
        !yyjson_mut_obj_add_sint(d, o, "srtt_ms", st.srtt_ms) ||
        !json_stats_add_udp_tx(d, o, &st))
        return CMP_E_INTERNAL_ERROR;
    *result = o;
    return 0;
}

int
mgmt_stats_hybrid(mgmt_call_t *c, yyjson_mut_val **result)
{
    mqvpn_stats_t st;
    int rc = read_stats(c, &st);
    if (rc) return rc;
    yyjson_mut_val *o = yyjson_mut_obj(c->doc);
    if (!o || !json_stats_add_hybrid(c->doc, o, &st)) return CMP_E_INTERNAL_ERROR;
    *result = o;
    return 0;
}

int
mgmt_stats_reorder(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_provider_t *p = c->core->provider;
    if (!p || !p->reorder_stats) return CMP_E_UNAVAILABLE;
    mgmt_reorder_stats_t rs;
    memset(&rs, 0, sizeof(rs));
    int rc = p->reorder_stats(p->ctx, &rs);
    if (rc != MGMT_PROV_OK) return prov_rc(rc);
    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *o = yyjson_mut_obj(d);
    if (!o) return CMP_E_INTERNAL_ERROR;
#define ADD(f) \
    if (!yyjson_mut_obj_add_uint(d, o, #f, rs.f)) return CMP_E_INTERNAL_ERROR
    ADD(delivered);
    ADD(too_late_drop);
    ADD(duplicate_drop);
    ADD(per_flow_limit_drop);
    ADD(pool_drop);
    ADD(reset_discard);
    ADD(gap);
    ADD(gap_filled);
    ADD(gap_timeout);
    ADD(gap_overflow);
    ADD(gap_demote);
    ADD(gap_reset);
    ADD(ack_demote);
    ADD(window_slide);
    ADD(residence_max_us);
#undef ADD
    if (!yyjson_mut_obj_add_real(d, o, "buffered_p50_ms", rs.buffered_p50_ms) ||
        !yyjson_mut_obj_add_real(d, o, "buffered_p99_ms", rs.buffered_p99_ms))
        return CMP_E_INTERNAL_ERROR;
    yyjson_mut_val *b =
        yyjson_mut_arr_with_uint64(d, rs.residence_bucket, MQVPN_REORDER_LAT_BUCKETS);
    if (!b || !yyjson_mut_obj_add_val(d, o, "residence_buckets", b))
        return CMP_E_INTERNAL_ERROR;
    *result = o;
    return 0;
}
