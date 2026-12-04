// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_endpoint.h"
#include "cmp_error.h"
#include "cmp_proto.h"

#include <stdio.h>
#include <stdlib.h>

/* {"error": ...} as one line, or NULL when it cannot be written: out of
 * memory, or a message that is not valid UTF-8. Caller frees. */
static char *
error_json(int code, const char *message, yyjson_val *remote_error)
{
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *err = NULL;
    if (root) {
        yyjson_mut_doc_set_root(d, root);
        if (remote_error) {
            err = yyjson_val_mut_copy(d, remote_error);
        } else {
            const char *name = cmp_error_name(code);
            err = yyjson_mut_obj(d);
            yyjson_mut_val *data = yyjson_mut_obj(d);
            if (!err || !data || !yyjson_mut_obj_add_int(d, err, "code", code) ||
                !yyjson_mut_obj_add_str(d, err, "message", message) ||
                !yyjson_mut_obj_add_str(d, data, "name", name ? name : "") ||
                !yyjson_mut_obj_add_val(d, err, "data", data))
                err = NULL;
        }
    }
    char *out = err && yyjson_mut_obj_add_val(d, root, "error", err)
                    ? yyjson_mut_write_opts(d, 0, NULL, NULL, NULL)
                    : NULL;
    yyjson_mut_doc_free(d);
    return out;
}

void
ctl_emit_error(const ctl_opts_t *o, int code, const char *message,
               yyjson_val *remote_error)
{
    const char *text = message;
    if (remote_error) {
        const char *m = yyjson_get_str(yyjson_obj_get(remote_error, "message"));
        if (m) text = m;
    }
    if (!o->json) {
        fprintf(stderr, "mqvpnctl: %s\n", text);
        return;
    }

    char *out = error_json(code, message, remote_error);
    if (!out) { /* the text carries a name that is not valid UTF-8: use the fixed one */
        const char *fixed = cmp_error_message(code);
        out = error_json(code, fixed ? fixed : "", NULL);
    }
    if (out)
        printf("%s\n", out);
    else
        fprintf(stderr, "mqvpnctl: %s\n", text); /* out of memory */
    free(out);
}

static const char *
str_of(yyjson_val *obj, const char *key)
{
    return yyjson_get_str(yyjson_obj_get(obj, key));
}

/* The caps array as "a, b" or "(none)". Caller frees. */
static char *
caps_text(yyjson_val *caps)
{
    size_t total = 8, idx, max;
    yyjson_val *v;
    yyjson_arr_foreach(caps, idx, max, v) total += yyjson_get_len(v) + 2;
    char *out = malloc(total);
    if (!out) return NULL;
    out[0] = '\0';
    yyjson_arr_foreach(caps, idx, max, v)
    {
        if (idx) strcat(out, ", ");
        strcat(out, yyjson_get_str(v));
    }
    if (!out[0]) strcpy(out, "(none)");
    return out;
}

static int
print_json(const ctl_opts_t *o, yyjson_val *hello)
{
    yyjson_mut_doc *d = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *cl = d ? yyjson_mut_obj(d) : NULL;
    yyjson_mut_val *ep = d ? yyjson_mut_obj(d) : NULL;
    int ok = root && cl && ep;
    if (ok) {
        yyjson_mut_doc_set_root(d, root);
        ok = yyjson_mut_obj_add_str(d, root, "schema_version", "1.0") &&
             yyjson_mut_obj_add_str(d, cl, "name", "mqvpnctl") &&
             yyjson_mut_obj_add_str(d, cl, "version", CTL_VERSION_STR) &&
             yyjson_mut_obj_add_val(d, root, "client", cl) &&
             yyjson_mut_obj_add_strcpy(d, ep, "name", str_of(hello, "endpoint_name")) &&
             yyjson_mut_obj_add_strcpy(d, ep, "version",
                                       str_of(hello, "endpoint_version")) &&
             yyjson_mut_obj_add_strcpy(d, ep, "cmp_version",
                                       str_of(hello, "cmp_version")) &&
             yyjson_mut_obj_add_strcpy(d, ep, "role", str_of(hello, "role")) &&
             yyjson_mut_obj_add_val(
                 d, ep, "capabilities",
                 yyjson_val_mut_copy(d, yyjson_obj_get(hello, "capabilities"))) &&
             yyjson_mut_obj_add_val(d, root, "endpoint", ep);
    }
    char *out = ok ? yyjson_mut_write_opts(d, 0, NULL, NULL, NULL) : NULL;
    yyjson_mut_doc_free(d);
    if (!out) {
        ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
        return 1;
    }
    printf("%s\n", out);
    free(out);
    return 0;
}

int
ctl_cmd_version(const ctl_opts_t *o, int argc, char **argv)
{
    (void)argv;
    if (argc != 0) return -1;
    ctl_sock_t s;
    ctl_reply_t hello;
    int rc = ctl_session_open(o, &s, &hello);
    if (rc != 0) return rc;

    yyjson_val *r = hello.result;
    yyjson_val *caps = yyjson_obj_get(r, "capabilities");
    if (o->json) {
        rc = print_json(o, r);
    } else {
        char *ct = caps_text(caps);
        if (!ct) {
            ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
            rc = 1;
        } else {
            printf("mqvpnctl %s\nendpoint: %s %s (CMP %s, role %s)\ncapabilities: %s\n",
                   CTL_VERSION_STR, str_of(r, "endpoint_name"),
                   str_of(r, "endpoint_version"), str_of(r, "cmp_version"),
                   str_of(r, "role"), ct);
            free(ct);
            rc = 0;
        }
    }
    ctl_reply_free(&hello);
    ctl_sock_close(&s);
    return rc;
}
