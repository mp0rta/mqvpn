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
# followed by `(`. Comments (`/* ... */`, also over several lines, and `//`)
# are removed before the match, so only code counts.
# macOS (src/platform/darwin/) has its own helpers and is out of scope.
set -euo pipefail

cd "$(dirname "$0")/../.."

pattern='(^|[^A-Za-z0-9_])(v?fork|system|popen|posix_spawnp?|exec(l|le|lp|v|ve|vp|vpe))[[:space:]]*[(]'
hits=$(git ls-files 'src/platform/linux/*.[ch]' 'src/platform/posix/*.[ch]' \
    | awk '$0 != "src/platform/linux/helper_proc.h"' \
    | xargs awk -v pat="$pattern" '
        FNR == 1 { in_comment = 0 }
        {
            code = $0
            if (in_comment) {
                end = index(code, "*/")
                if (!end) next
                code = substr(code, end + 2)
                in_comment = 0
            }
            while ((start = index(code, "/*"))) {
                rest = substr(code, start + 2)
                end = index(rest, "*/")
                if (!end) {
                    code = substr(code, 1, start - 1)
                    in_comment = 1
                    break
                }
                code = substr(code, 1, start - 1) " " substr(rest, end + 2)
            }
            sub(/\/\/.*/, "", code)
            if (code ~ pat) printf "%s:%d: %s\n", FILENAME, FNR, $0
        }')

if [ -n "$hits" ]; then
    echo "FAIL: start helper programs through src/platform/linux/helper_proc.h:"
    echo "$hits"
    exit 1
fi
echo "OK: no fork()/exec*() outside helper_proc.h in the Linux platform layer"
