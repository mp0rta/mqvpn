// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "mgmt_dispatch.h"

#include "cmp_error.h"

#include <stdlib.h>

/* The table offers these rows only when core->control is set (mgmt_method_usable). */

static int
empty_result(mgmt_call_t *c, int rc, yyjson_mut_val **result)
{
    if (rc != 0) return rc;
    *result = yyjson_mut_obj(c->doc);
    return *result ? 0 : CMP_E_INTERNAL_ERROR;
}

/* {"session_generation": g}: the number of the start the request scheduled */
static int
generation_result(mgmt_call_t *c, int rc, uint64_t g, yyjson_mut_val **result)
{
    if (rc != 0) return rc;
    *result = yyjson_mut_obj(c->doc);
    return *result && yyjson_mut_obj_add_uint(c->doc, *result, "session_generation", g)
               ? 0
               : CMP_E_INTERNAL_ERROR;
}

int
mgmt_session_connect(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_control_t *ctl = c->core->control;
    yyjson_val *cfg = yyjson_obj_get(c->params, "config");
    char *cfg_json = NULL;
    if (cfg) {
        if (!yyjson_is_obj(cfg)) return mgmt_param_invalid(c, "config");
        cfg_json = yyjson_val_write(cfg, YYJSON_WRITE_NOFLAG, NULL);
        if (!cfg_json) return CMP_E_INTERNAL_ERROR;
    }
    c->errbuf[0] = '\0';
    uint64_t g = 0;
    int rc = ctl->connect(ctl->ctx, cfg_json, &g, c->errbuf, sizeof(c->errbuf));
    free(cfg_json);
    c->errbuf[sizeof(c->errbuf) - 1] = '\0';
    /* invalid UTF-8 (e.g. cut mid-character) would turn the reply into -32603 */
    if (rc != 0 && c->errbuf[0] && mgmt_utf8_valid(c->errbuf)) c->err_msg = c->errbuf;
    return generation_result(c, rc, g, result);
}

int
mgmt_session_disconnect(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_control_t *ctl = c->core->control;
    return empty_result(c, ctl->disconnect(ctl->ctx), result);
}

int
mgmt_session_reconnect(mgmt_call_t *c, yyjson_mut_val **result)
{
    const mgmt_control_t *ctl = c->core->control;
    uint64_t g = 0;
    int rc = ctl->reconnect(ctl->ctx, &g);
    return generation_result(c, rc, g, result);
}
