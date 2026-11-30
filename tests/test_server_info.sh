#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# Usage: test_server_info.sh /abs/path/to/mqvpn-server-info.sh
# Runs the script on a copy whose CONF points into a private directory, with
# stub id/mqvpn/curl/systemctl on a private PATH.

set -euo pipefail
SCRIPT="$1"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# --- helpers ---
mkdir "$tmp/bin"
for t in bash sed head mktemp rm cat; do
    ln -s "$(command -v "$t")" "$tmp/bin/$t"
done
printf '#!/bin/sh\necho 0\n' >"$tmp/bin/id"
cat >"$tmp/bin/mqvpn" <<'STUB'
#!/bin/sh
echo "$*" >>"$MQVPN_TEST_DIR/mqvpn.calls"
while [ $# -gt 0 ]; do
    if [ "$1" = --host ]; then echo "LINK host=$2"; exit 0; fi
    shift
done
exit "${MQVPN_STUB_RC:-0}"
STUB
cat >"$tmp/bin/curl" <<'STUB'
#!/bin/sh
echo "$*" >>"$MQVPN_TEST_DIR/curl.calls"
printf '%s\n' "${CURL_STUB_OUT:-}"
exit "${CURL_STUB_RC:-0}"
STUB
printf '#!/bin/sh\necho active\n' >"$tmp/systemctl.stub"
chmod +x "$tmp/bin/id" "$tmp/bin/mqvpn" "$tmp/bin/curl" "$tmp/systemctl.stub"

sed "s|^CONF=.*|CONF=$tmp/server.conf|" "$SCRIPT" >"$tmp/script.sh"
grep -qx "CONF=$tmp/server.conf" "$tmp/script.sh" || fail "CONF patch did not apply to $SCRIPT"

write_conf() { # $1 = shared | users
    {
        printf '[Interface]\nListen = 0.0.0.0:443\nSubnet = 10.0.0.0/24\n[TLS]\nKey = /x\n[Auth]\n'
        if [ "$1" = shared ]; then echo 'Key = TESTKEY'; else echo 'User = alice:ALICEKEY'; fi
    } >"$tmp/server.conf"
}

# run_case SYSTEMD(0|1) CONF(shared|users) ARGS...; env of the caller reaches
# the script. Sets OUT (stdout) and RC.
run_case() {
    local sd=$1 conf=$2; shift 2
    rm -f "$tmp/mqvpn.calls" "$tmp/curl.calls" "$tmp/bin/systemctl"
    if [ "$sd" = 1 ]; then cp "$tmp/systemctl.stub" "$tmp/bin/systemctl"; fi
    write_conf "$conf"
    RC=0
    OUT=$(MQVPN_TEST_DIR=$tmp PATH=$tmp/bin bash "$tmp/script.sh" "$@" 2>"$tmp/stderr") || RC=$?
}

has() { # $1 = text, $2 = fixed string that must appear
    case $1 in *"$2"*) ;; *) fail "$CASE: missing <$2> in <$1>" ;; esac
}
lacks() { # $1 = text, $2 = fixed string that must not appear
    case $1 in *"$2"*) fail "$CASE: unexpected <$2> in <$1>" ;; *) ;; esac
}
calls() { if [ -f "$tmp/$1.calls" ]; then cat "$tmp/$1.calls"; fi; }
no_calls() { if [ -e "$tmp/$1.calls" ]; then fail "$CASE: $1 was called: <$(calls "$1")>"; fi; }

# --- cases ---
CASE=env_host
MQVPN_HOST=vpn.example:8443 run_case 0 shared
has "$(calls mqvpn)" "--host vpn.example:8443"; no_calls curl

CASE=flag_host_no_lookup
MQVPN_STUB_RC=3 run_case 0 shared --host b.example
has "$(calls mqvpn)" "--host b.example"; no_calls curl

CASE=flag_beats_env
MQVPN_HOST=a.example run_case 0 shared --host b.example
has "$(calls mqvpn)" "--host b.example"; lacks "$(calls mqvpn)" a.example

CASE=lookup_ok
MQVPN_STUB_RC=3 CURL_STUB_OUT=203.0.113.7 run_case 0 shared
c=$(calls curl)
[ "$(wc -l <"$tmp/curl.calls")" -eq 1 ] || fail "$CASE: curl calls <$c>"
has "$c" https://ifconfig.me; has "$c" -4; has "$c" "--max-time 5"
has "$(calls mqvpn)" "--host 203.0.113.7"

CASE=lookup_fail
MQVPN_STUB_RC=3 CURL_STUB_RC=6 run_case 0 shared
[ "$RC" -eq 0 ] || fail "$CASE: exit status $RC"
[ "$(wc -l <"$tmp/mqvpn.calls")" -eq 1 ] || fail "$CASE: mqvpn calls <$(calls mqvpn)>"
has "$OUT" "Connection link: not shown"; has "$OUT" "--host <public address>"

CASE=lookup_malformed
for bad in '<html>' 2001:db8::1; do
    MQVPN_STUB_RC=3 CURL_STUB_OUT=$bad run_case 0 shared
    lacks "$(calls mqvpn)" "--host"
    has "$OUT" "Connection link: not shown"
done

CASE=no_systemd_shared
MQVPN_STUB_RC=3 CURL_STUB_RC=6 run_case 0 shared
lacks "$OUT" "  mqvpn-server:"; lacks "$OUT" "Show this again"; lacks "$OUT" sudo
has "$OUT" "Auth key:  TESTKEY"; has "$OUT" "Run: mqvpn-server-info --host <public address>"

CASE=no_systemd_no_key
MQVPN_STUB_RC=1 run_case 0 users
lacks "$OUT" sudo; has "$OUT" "run: mqvpn-server-info --user NAME"

CASE=no_systemd_user
MQVPN_STUB_RC=1 run_case 0 shared --user alice
lacks "$OUT" sudo; has "$OUT" "mqvpn-server-info --user NAME --host <public address>"

# Expected output of the script before the change, with systemctl present.
CASE=with_systemd_unchanged
MQVPN_STUB_RC=3 CURL_STUB_RC=6 run_case 1 shared
[ "$OUT" = "$(cat <<EOT

  mqvpn-server: active

  Config:    $tmp/server.conf
  Auth key:  TESTKEY
  Port:      443/udp
  Subnet:    10.0.0.0/24

  Show this again: sudo mqvpn-server-info

  Connection link: not shown. Run: sudo mqvpn-server-info --host <public address>
EOT
)" ] || fail "$CASE shared: got <$OUT>"
MQVPN_STUB_RC=1 run_case 1 users
[ "$OUT" = "$(cat <<EOT

  mqvpn-server: active

  Config:    $tmp/server.conf
  Auth key:  
  Port:      443/udp
  Subnet:    10.0.0.0/24

  Show this again: sudo mqvpn-server-info

  Connection link: not shown. There is no shared auth key; run: sudo mqvpn-server-info --user NAME
EOT
)" ] || fail "$CASE users-only: got <$OUT>"
MQVPN_STUB_RC=1 run_case 1 shared --user alice
[ "$OUT" = "$(cat <<EOT

  mqvpn-server: active

  Config:    $tmp/server.conf
  Auth key:  TESTKEY
  Port:      443/udp
  Subnet:    10.0.0.0/24

  Show this again: sudo mqvpn-server-info

  Connection link: not shown. Check the name given to --user against the User lines in
  $tmp/server.conf, then run: sudo mqvpn-server-info --user NAME --host <public address>
EOT
)" ] || fail "$CASE --user: got <$OUT>"

echo "PASS: mqvpn-server-info host, lookup and no-systemd output"
