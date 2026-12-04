// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_events.h"

#include "cmp_error.h"

#include <stdlib.h>
#include <string.h>

#define LIST_LIMIT_MAX 100
#define LIST_TYPES_MAX 16

typedef struct {
    uint64_t sequence;
    char type[MGMT_EVENT_TYPE_MAX];
    char *json; /* the whole record, written once */
    size_t len;
} ev_entry_t;

struct mgmt_events {
    uint64_t latest; /* last sequence issued; sequence s lives in slot (s - 1) % RING */
    ev_entry_t ring[MGMT_EVENTS_RING];
};

mgmt_events_t *
mgmt_events_new(void)
{
    return calloc(1, sizeof(mgmt_events_t));
}

void
mgmt_events_free(mgmt_events_t *ev)
{
    if (!ev) return;
    for (size_t i = 0; i < MGMT_EVENTS_RING; i++)
        free(ev->ring[i].json);
    free(ev);
}

static const char *
sev_name(mgmt_severity_t s)
{
    return s == MGMT_SEV_ERROR ? "error" : s == MGMT_SEV_WARNING ? "warning" : "info";
}

uint64_t
mgmt_events_emit(mgmt_events_t *ev, uint64_t wall_ms, mgmt_severity_t sev,
                 const char *type, const char *message, yyjson_mut_doc *data_doc,
                 yyjson_mut_val *data)
{
    if (!ev) return 0;
    if (!type || !message || strlen(type) >= MGMT_EVENT_TYPE_MAX ||
        strlen(message) >= MGMT_EVENT_MSG_MAX || !mgmt_utf8_valid(type) ||
        !mgmt_utf8_valid(message))
        return 0;

    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    if (!d) return 0;
    uint64_t seq = ev->latest + 1;
    char ts[32];
    mgmt_fmt_utc_ms(wall_ms, ts, sizeof(ts));
    yyjson_mut_val *o = yyjson_mut_obj(d);
    yyjson_mut_val *dv =
        data && data_doc ? yyjson_mut_val_mut_copy(d, data) : yyjson_mut_obj(d);
    char *json = NULL;
    size_t len = 0;
    if (o && dv) {
        yyjson_mut_doc_set_root(d, o);
        if (yyjson_mut_obj_add_uint(d, o, "sequence", seq) &&
            yyjson_mut_obj_add_strcpy(d, o, "timestamp", ts) &&
            yyjson_mut_obj_add_str(d, o, "severity", sev_name(sev)) &&
            yyjson_mut_obj_add_strcpy(d, o, "type", type) &&
            yyjson_mut_obj_add_strcpy(d, o, "message", message) &&
            yyjson_mut_obj_add_val(d, o, "data", dv))
            json = yyjson_mut_write_opts(d, YYJSON_WRITE_NOFLAG, NULL, &len, NULL);
    }
    yyjson_mut_doc_free(d);
    if (!json) return 0;

    ev_entry_t *e = &ev->ring[(seq - 1) % MGMT_EVENTS_RING];
    free(e->json);
    e->sequence = seq;
    memcpy(e->type, type, strlen(type) + 1);
    e->json = json;
    e->len = len;
    ev->latest = seq;
    return seq;
}

int
mgmt_event_type_matches(const char *pattern, const char *type)
{
    size_t n = strlen(pattern);
    if (n == 0) return 0;
    if (strcmp(pattern, "*") == 0) return 1;
    if (n >= 2 && pattern[n - 2] == '.' && pattern[n - 1] == '*')
        return strncmp(pattern, type, n - 1) == 0;
    return strcmp(pattern, type) == 0;
}

/* types: absent = no filter; else 1..16 strings of 1..TYPE_MAX-1 bytes. */
static int
parse_types(mgmt_call_t *c, const char *pat[LIST_TYPES_MAX], size_t *n)
{
    yyjson_val *a = yyjson_obj_get(c->params, "types");
    *n = 0;
    if (!a) return 0;
    size_t cnt = yyjson_is_arr(a) ? yyjson_arr_size(a) : 0;
    int ok = cnt >= 1 && cnt <= LIST_TYPES_MAX;
    for (size_t i = 0; ok && i < cnt; i++) {
        yyjson_val *s = yyjson_arr_get(a, i);
        size_t l = yyjson_is_str(s) ? yyjson_get_len(s) : 0;
        ok = l >= 1 && l < MGMT_EVENT_TYPE_MAX && strlen(yyjson_get_str(s)) == l;
        if (ok) pat[i] = yyjson_get_str(s);
    }
    if (!ok) return mgmt_param_invalid(c, "types");
    *n = cnt;
    return 0;
}

int
mgmt_events_list(mgmt_call_t *c, yyjson_mut_val **result)
{
    mgmt_events_t *ev = c->core->events;
    if (!ev) return CMP_E_UNAVAILABLE;

    uint64_t since = 0;
    int64_t limit = LIST_LIMIT_MAX;
    const char *pat[LIST_TYPES_MAX];
    size_t npat;
    int rc = mgmt_param_u64(c, "since", 0, &since);
    if (!rc) rc = mgmt_param_i64(c, "limit", 0, &limit);
    if (!rc && (limit < 1 || limit > LIST_LIMIT_MAX)) rc = mgmt_param_invalid(c, "limit");
    if (!rc) rc = parse_types(c, pat, &npat);
    if (rc) return rc;

    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *o = yyjson_mut_obj(d), *arr = yyjson_mut_arr(d);
    if (!o || !arr) return CMP_E_INTERNAL_ERROR;
    uint64_t oldest = ev->latest > MGMT_EVENTS_RING ? ev->latest - MGMT_EVENTS_RING + 1
                                                    : (ev->latest ? 1 : 0);
    /* since >= latest: nothing newer (and since + 1 could wrap) */
    uint64_t first = since >= ev->latest ? ev->latest + 1
                     : since >= oldest   ? since + 1
                                         : oldest;
    int64_t out = 0;
    for (uint64_t s = first; ev->latest && s <= ev->latest && out < limit; s++) {
        const ev_entry_t *e = &ev->ring[(s - 1) % MGMT_EVENTS_RING];
        int hit = npat == 0;
        for (size_t i = 0; !hit && i < npat; i++)
            hit = mgmt_event_type_matches(pat[i], e->type);
        if (!hit) continue;
        yyjson_mut_val *r = yyjson_mut_rawncpy(d, e->json, e->len);
        if (!r || !yyjson_mut_arr_append(arr, r)) return CMP_E_INTERNAL_ERROR;
        out++;
    }
    if (!yyjson_mut_obj_add_val(d, o, "events", arr) ||
        !yyjson_mut_obj_add_uint(d, o, "oldest_sequence", oldest) ||
        !yyjson_mut_obj_add_uint(d, o, "latest_sequence", ev->latest))
        return CMP_E_INTERNAL_ERROR;
    *result = o;
    return 0;
}
