// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "ctl_cmd.h"

#include "cmp_error.h"

#include <string.h>

int
ctl_cmd_stats(const ctl_opts_t *o, int argc, char **argv)
{
    const char *method = "stats.get";
    if (argc == 1 && strcmp(argv[0], "reorder") == 0)
        method = "stats.reorder";
    else if (argc == 1 && strcmp(argv[0], "hybrid") == 0)
        method = "stats.hybrid";
    else if (argc != 0)
        return -1; /* usage error: ctl_main prints the usage */

    ctl_reply_t r;
    int rc = ctl_oneshot(o, method, NULL, NULL, &r);
    if (rc != 0) return rc;
    if (o->json) {
        rc = ctl_print_result_json(r.result);
        if (rc) ctl_emit_error(o, CMP_E_INTERNAL_ERROR, "out of memory", NULL);
    } else {
        ctl_print_kv(r.result, "");
    }
    ctl_reply_free(&r);
    return rc;
}
