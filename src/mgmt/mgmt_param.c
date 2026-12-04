// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"

int
mgmt_param_invalid(mgmt_call_t *c, const char *key)
{
    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *extra = yyjson_mut_obj(d), *det = yyjson_mut_obj(d);
    if (extra && det && yyjson_mut_obj_add_strcpy(d, det, "param", key) &&
        yyjson_mut_obj_add_val(d, extra, "details", det))
        c->err_data = extra;
    return CMP_E_INVALID_PARAMS;
}

int
mgmt_param_i64(mgmt_call_t *c, const char *key, int required, int64_t *out)
{
    yyjson_val *v = yyjson_obj_get(c->params, key);
    if (!v) return required ? mgmt_param_invalid(c, key) : 0;
    if (yyjson_is_sint(v)) {
        *out = yyjson_get_sint(v);
        return 0;
    }
    if (yyjson_is_uint(v) && yyjson_get_uint(v) <= (uint64_t)INT64_MAX) {
        *out = (int64_t)yyjson_get_uint(v);
        return 0;
    }
    return mgmt_param_invalid(c, key);
}

int
mgmt_param_u64(mgmt_call_t *c, const char *key, int required, uint64_t *out)
{
    yyjson_val *v = yyjson_obj_get(c->params, key);
    if (!v) return required ? mgmt_param_invalid(c, key) : 0;
    if (!yyjson_is_uint(v)) return mgmt_param_invalid(c, key);
    *out = yyjson_get_uint(v);
    return 0;
}
