#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# scripts/lint/check_helper_proc.sh
#
# The Linux platform layer starts other programs (ip, iptables, resolvectl)
# only through src/platform/linux/helper_proc.h, which closes every
# descriptor but stdin, stdout and stderr in the child. A fork() or exec*()
# anywhere else would hand the helper the TUN, the sockets and whatever a
# library holds open.
#
# Scanned: the tracked .c and .h files under src/platform/linux/ and
# src/platform/posix/, except helper_proc.h itself. A hit is fork, vfork,
# system, popen, posix_spawn, posix_spawnp or an exec* function immediately
# followed by `(`. Comment-only lines are skipped: `//`, `/*`, or a `*` followed
# by a space, `/` or the end of the line (so `*pid = fork();` is still a hit).
# macOS (src/platform/darwin/) has its own helpers and is out of scope.
set -euo pipefail

cd "$(dirname "$0")/../.."

pattern='(^|[^A-Za-z0-9_])(v?fork|system|popen|posix_spawnp?|exec(l|le|lp|v|ve|vp|vpe))[[:space:]]*[(]'
hits=$(git ls-files 'src/platform/linux/*.[ch]' 'src/platform/posix/*.[ch]' \
    | awk '$0 != "src/platform/linux/helper_proc.h"' \
    | xargs awk -v pat="$pattern" '
        /^[[:space:]]*(\*([[:space:]\/]|$)|\/\/|\/\*)/ { next }
        $0 ~ pat { printf "%s:%d: %s\n", FILENAME, FNR, $0 }')

if [ -n "$hits" ]; then
    echo "FAIL: start helper programs through src/platform/linux/helper_proc.h:"
    echo "$hits"
    exit 1
fi
echo "OK: no fork()/exec*() outside helper_proc.h in the Linux platform layer"
