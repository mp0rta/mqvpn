// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"
#include "cmp_proto.h"

static yyjson_mut_val *
identity(mgmt_call_t *c, int with_role)
{
    yyjson_mut_doc *d = c->doc;
    yyjson_mut_val *r = yyjson_mut_obj(d);
    if (!r || !yyjson_mut_obj_add_str(d, r, "endpoint_name", CMP_ENDPOINT_NAME) ||
        !yyjson_mut_obj_add_strcpy(d, r, "endpoint_version", c->core->endpoint_version) ||
        !yyjson_mut_obj_add_str(d, r, "cmp_version", CMP_VERSION))
        return NULL;
    if (c->core->instance_id[0] &&
        !yyjson_mut_obj_add_strcpy(d, r, "instance_id", c->core->instance_id))
        return NULL;
    if (with_role && !yyjson_mut_obj_add_str(d, r, "role", mgmt_role_name(c->conn->role)))
        return NULL;
    return r;
}

static yyjson_mut_val *
caps_array(mgmt_call_t *c)
{
    size_t n = 0;
    const mgmt_method_t *t = mgmt_core_methods(c->core, &n);
    return mgmt_capabilities(c->doc, c->core, t, n);
}

int
mgmt_sys_hello(mgmt_call_t *c, yyjson_mut_val **result)
{
    yyjson_val *vers = yyjson_obj_get(c->params, "cmp_versions");
    if (!yyjson_is_arr(vers)) return CMP_E_INVALID_PARAMS;
    int found = 0;
    yyjson_arr_iter it = yyjson_arr_iter_with(vers);
    yyjson_val *v;
    while ((v = yyjson_arr_iter_next(&it)) != NULL) {
        if (!yyjson_is_str(v)) return CMP_E_INVALID_PARAMS;
        if (yyjson_equals_str(v, CMP_VERSION))
            found = 1; /* length-aware: no embedded NUL */
    }
    /* the first successful hello fixes the negotiation; repeats are idempotent */
    if (!found && !c->conn->handshake_done) {
        yyjson_mut_doc *d = c->doc;
        yyjson_mut_val *extra = yyjson_mut_obj(d), *det = yyjson_mut_obj(d),
                       *sup = yyjson_mut_arr(d);
        if (extra && det && sup && yyjson_mut_arr_add_str(d, sup, CMP_VERSION) &&
            yyjson_mut_obj_add_val(d, det, "supported", sup) &&
            yyjson_mut_obj_add_val(d, extra, "details", det))
            c->err_data = extra;
        return CMP_E_PROTOCOL_INCOMPATIBLE;
    }
    yyjson_mut_val *r = identity(c, 1);
    yyjson_mut_val *caps = caps_array(c);
    if (!r || !caps || !yyjson_mut_obj_add_val(c->doc, r, "capabilities", caps))
        return CMP_E_INTERNAL_ERROR;
    c->conn->handshake_done = 1;
    *result = r;
    return 0;
}

int
mgmt_sys_version(mgmt_call_t *c, yyjson_mut_val **result)
{
    *result = identity(c, 0);
    return *result ? 0 : CMP_E_INTERNAL_ERROR;
}

int
mgmt_sys_capabilities(mgmt_call_t *c, yyjson_mut_val **result)
{
    yyjson_mut_val *r = yyjson_mut_obj(c->doc);
    yyjson_mut_val *caps = caps_array(c);
    if (!r || !caps || !yyjson_mut_obj_add_val(c->doc, r, "capabilities", caps))
        return CMP_E_INTERNAL_ERROR;
    *result = r;
    return 0;
}

int
mgmt_sys_ping(mgmt_call_t *c, yyjson_mut_val **result)
{
    *result = yyjson_mut_obj(c->doc);
    return *result ? 0 : CMP_E_INTERNAL_ERROR;
}
