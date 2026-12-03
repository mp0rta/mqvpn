#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/lint/check_line_refs.sh
#
# Code and test comments cite other code by name (`derive_mp_state_label() in
# mqvpn_server.c`), not by line (`mqvpn_server.c:<n>`): a line number goes
# stale on the next edit of the cited file, with no error anywhere. This
# fails on any `<file>.<ext>:<n>` or `<file>.<ext>#L<n>` in the source trees.
# formal/README.md is exempt: it cites lines under a stated convention (the
# function named first is the reference; the numbers are as of its last edit).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# git grep exits 1 when nothing matches; a clean tree passes.
hits=$(git grep -nIE '\b[A-Za-z0-9_]+\.(c|h|cc|cpp|m|mm|kt|java|swift|tla|sh|py)(:|#L)[0-9]+' \
    -- src include tests scripts formal benchmarks ':!formal/README.md' || true)

if [[ -n "$hits" ]]; then
    printf '%s\n' "$hits" >&2
    echo "check_line_refs: FAIL: cite the function, macro or struct by name, not a line number" >&2
    exit 1
fi
echo "check_line_refs: OK"
