#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_docker_image_test.sh — tests of the mqvpn server Docker image
#
# Usage: scripts/ci_e2e/run_docker_image_test.sh IMAGE [CASE...]
#   IMAGE  a built image, for example mqvpn:test
#   CASE   case names to run; all cases when none is given
#
# Needs only a working `docker` (no root). Nothing here reaches the internet:
# the server is told its public address with MQVPN_HOST.
# Every container and volume is named mqvpn-it-<pid>-... and removed by the
# EXIT trap, which is installed before the first resource is created.

set -uo pipefail

IMAGE=${1:?usage: run_docker_image_test.sh IMAGE [CASE...]}
shift
PFX="mqvpn-it-$$"
TMP=$(mktemp -d)

cleanup() {
    local ids
    ids=$(docker ps -a --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker rm -f $ids >/dev/null 2>&1; fi
    ids=$(docker volume ls --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker volume rm -f $ids >/dev/null 2>&1; fi
    ids=$(docker network ls --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker network rm $ids >/dev/null 2>&1; fi
    rm -rf "$TMP"
}
trap cleanup EXIT

RUNFLAGS=(--cap-drop all --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE
    --device /dev/net/tun
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1)
START_LINE='mqvpn: show the connection link and QR code with: docker exec -it <container> mqvpn-server-info'
IPV6_HINT='--sysctl net.ipv6.conf.all.forwarding=1'
CASE=""

# ---- assertions (call only from case level: a failure exits the case subshell) ----

fail() { echo "FAIL: $CASE: $*"; exit 1; }

assert_eq() { # LABEL ACTUAL EXPECTED
    if [ "$2" != "$3" ]; then fail "$1: got '$2', expected '$3'"; fi
}
assert_has() { # LABEL TEXT NEEDLE (fixed string)
    if ! grep -qF -- "$3" <<< "$2"; then fail "$1: '$3' not found in: ${2:0:800}"; fi
}
assert_lacks() { # LABEL TEXT NEEDLE (fixed string)
    if grep -qF -- "$3" <<< "$2"; then fail "$1: '$3' found in: ${2:0:800}"; fi
}

# ---- helpers (reused by the connection cases) ----

nm() { echo "$PFX-$CASE-$1"; }

new_vol() { docker volume create "$PFX-v$RANDOM$RANDOM"; }

run_srv() { # NAME VOL [docker args...]
    local name=$1 vol=$2 host=(-e MQVPN_HOST=198.51.100.1) a
    shift 2
    for a in "$@"; do
        if [[ $a == MQVPN_HOST=* ]]; then host=(); fi
    done
    docker run -d --name "$name" "${RUNFLAGS[@]}" -v "$vol:/etc/mqvpn" "${host[@]}" "$@" "$IMAGE" > /dev/null
}

log_mark() { # NAME -> line count of the logs so far
    local f=$TMP/mark.$$.$RANDOM
    docker logs "$1" > "$f" 2>&1
    wc -l < "$f"
    rm -f "$f"
}

wait_log() { # NAME MARK PATTERN SECS: a line after MARK matches the ERE
    local name=$1 mark=$2 pat=$3 secs=$4 i f=$TMP/wl.$$.$RANDOM
    for ((i = 0; i < secs * 4; i++)); do
        docker logs "$name" > "$f" 2>&1
        if awk -v m="$mark" -v p="$pat" 'NR > m && $0 ~ p { f = 1 } END { exit !f }' "$f"; then
            rm -f "$f"
            return 0
        fi
        sleep 0.25
    done
    rm -f "$f"
    return 1
}

wait_ready() { wait_log "$1" "${2:-0}" 'mqvpn server ready' 20; }

expect_exit() { # NAME CODE|nonzero PATTERN (fixed string, searched in stderr)
    local name=$1 want=$2 pat=$3 code err
    if ! timeout 30 docker wait "$name" > /dev/null; then
        fail "$name did not exit"
    fi
    code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
    if [ "$want" = nonzero ]; then
        if [ "$code" = 0 ]; then fail "$name exit code: got 0, expected non-zero"; fi
    else
        assert_eq "$name exit code" "$code" "$want"
    fi
    err=$(docker logs "$name" 2>&1 > /dev/null)
    assert_has "$name stderr" "$err" "$pat"
}

fixture_vol() { # a volume holding a generated config, key and certificate
    local vol name
    vol=$(new_vol)
    name=$(nm fixture)
    run_srv "$name" "$vol"
    if ! wait_ready "$name"; then
        echo "FAIL: $CASE: fixture server not ready: $(docker logs "$name" 2>&1 | tail -5)" >&2
        return 1
    fi
    docker rm -f "$name" > /dev/null
    echo "$vol"
}

in_vol() { # VOL cmd... : one-off container with the volume
    local vol=$1
    shift
    docker run --rm -v "$vol:/etc/mqvpn" "$IMAGE" "$@"
}

conf_sha() { in_vol "$1" sha256sum /etc/mqvpn/server.conf; }

rule_counts() { # NAME -> "nat forward4 forward6"
    local n=$1 nat f4 f6
    nat=$(docker exec "$n" iptables -t nat -S)
    f4=$(docker exec "$n" iptables -S FORWARD)
    f6=$(docker exec "$n" ip6tables -S FORWARD)
    echo "$(grep -c mqvpn-server-nat <<< "$nat") $(grep -c mqvpn-server-nat <<< "$f4") $(grep -c mqvpn-server-nat <<< "$f6")"
}

# a directory with an ip6tables that always fails, mounted first in PATH
make_stub() {
    mkdir -p "$TMP/stub"
    printf '#!/bin/sh\nexit 1\n' > "$TMP/stub/ip6tables"
    chmod 755 "$TMP/stub" "$TMP/stub/ip6tables"
}
STUB_ARGS() { echo "-v $TMP/stub:/stub:ro -e PATH=/stub:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"; }

# ---- cases ----

case_no_secret_in_layers() {
    local d=$TMP/save layers=$TMP/layers.txt l n=0 pat='(^|/)etc/mqvpn/server\.(key|crt|conf)$' f
    mkdir -p "$d"
    docker save "$IMAGE" -o "$d/image.tar" || fail "docker save failed"
    tar -xf "$d/image.tar" -C "$d" || fail "cannot unpack the image archive"
    : > "$layers"
    while read -r l; do
        tar -tf "$d/$l" >> "$layers" || fail "cannot list layer $l"
        n=$((n + 1))
    done < <(jq -r '.[0].Layers[]' "$d/manifest.json")
    if [ "$n" -lt 1 ]; then fail "no layer listed from manifest.json"; fi
    for f in etc/mqvpn/server.key etc/mqvpn/server.crt etc/mqvpn/server.conf; do
        if ! grep -qE "$pat" <<< "$f"; then fail "self-check: pattern does not match $f"; fi
    done
    if grep -E "$pat" "$layers" > "$TMP/hits.txt"; then
        fail "secret file in a layer: $(cat "$TMP/hits.txt")"
    fi
}

case_image_contents() {
    local src lic ver rev f out ep
    src=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$IMAGE")
    lic=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$IMAGE")
    ver=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$IMAGE")
    rev=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE")
    assert_eq "label source" "$src" "https://github.com/mp0rta/mqvpn"
    assert_eq "label licenses" "$lic" "Apache-2.0"
    if [ -z "$ver" ]; then fail "label version is empty"; fi
    if [ -z "$rev" ]; then fail "label revision is empty"; fi
    for f in /usr/share/doc/mqvpn/LICENSE /usr/share/doc/mqvpn/NOTICE /usr/share/doc/mqvpn-server/LICENSE; do
        if ! docker run --rm "$IMAGE" ls "$f" > /dev/null 2>&1; then fail "missing $f"; fi
    done
    out=$(docker run --rm "$IMAGE" find / -xdev -name '*.deb')
    assert_eq "deb files in the image" "$out" ""
    ep=$(docker image inspect --format '{{json .Config.Entrypoint}}' "$IMAGE")
    assert_eq "entrypoint" "$ep" '["/usr/lib/mqvpn/mqvpn-docker-entrypoint"]'
}

case_first_run_files() {
    local vol n out f
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol"
    wait_ready "$n" || fail "not ready: $(docker logs "$n" 2>&1 | tail -5)"
    for f in server.conf server.key server.crt; do
        out=$(docker exec "$n" stat -c '%u:%g %a' "/etc/mqvpn/$f")
        assert_eq "$f owner and mode" "$out" "0:0 600"
    done
    out=$(docker exec "$n" cat /etc/mqvpn/server.conf)
    if ! grep -qE '^Subnet6 = fd' <<< "$out"; then fail "no 'Subnet6 = fd' line in: $out"; fi
}

case_no_secret_in_output() {
    local vol n key mark all dump
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol"
    wait_ready "$n" || fail "not ready: $(docker logs "$n" 2>&1 | tail -5)"
    key=$(in_vol "$vol" awk '/^\[Auth\]/ { a = 1; next } a && /^Key = / { sub(/^Key = /, ""); print; exit }' /etc/mqvpn/server.conf)
    if [ -z "$key" ]; then fail "could not read the auth key from the volume"; fi
    all=$(docker logs "$n" 2>&1)
    mark=$(log_mark "$n")
    docker restart "$n" > /dev/null
    wait_ready "$n" "$mark" || fail "not ready after restart: $(docker logs "$n" 2>&1 | tail -5)"
    all+=$'\n'$(docker logs "$n" 2>&1)
    dump=$(docker inspect --format '{{json .Config.Env}} {{json .Config.Cmd}} {{json .Config.Entrypoint}} {{json .Config.Labels}}' "$n")
    dump+=$'\n'$(docker image inspect --format '{{json .Config.Env}} {{json .Config.Cmd}} {{json .Config.Entrypoint}} {{json .Config.Labels}}' "$IMAGE")
    if ! grep -qE 'mqvpn://' <<< "mqvpn://h:1?key=a%3D&pin=b"; then fail "self-check: mqvpn:// matcher"; fi
    assert_has "start line in logs" "$all" "$START_LINE"
    assert_lacks "auth key in logs" "$all" "$key"
    assert_lacks "link in logs" "$all" "mqvpn://"
    assert_lacks "auth key in inspect" "$dump" "$key"
    assert_lacks "link in inspect" "$dump" "mqvpn://"
}

case_fwd4_off() {
    local vol n
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol" --sysctl net.ipv4.ip_forward=0
    expect_exit "$n" 1 "--sysctl net.ipv4.ip_forward=1"
}

case_fwd6_off_first_run() {
    local vol n
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol" --sysctl net.ipv6.conf.all.forwarding=0
    expect_exit "$n" 1 "$IPV6_HINT"
    if in_vol "$vol" test -e /etc/mqvpn/server.conf; then fail "server.conf was created"; fi
}

case_fwd6_off_explicit() {
    local vol n out
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol" --sysctl net.ipv6.conf.all.forwarding=0 -e MQVPN_SUBNET6=fd12:3456:789a::/112
    expect_exit "$n" 1 "$IPV6_HINT"
    out=$(in_vol "$vol" cat /etc/mqvpn/server.conf) || fail "server.conf was not created"
    assert_has "server.conf" "$out" "Subnet6 = fd12:3456:789a::/112"
    assert_lacks "logs" "$(docker logs "$n" 2>&1)" "mqvpn-server-nat:"
}

case_fwd6_existing_conf() {
    local vol n before after
    vol=$(fixture_vol) || exit 1
    before=$(conf_sha "$vol")
    n=$(nm srv)
    run_srv "$n" "$vol" --sysctl net.ipv6.conf.all.forwarding=0
    expect_exit "$n" 1 "$IPV6_HINT"
    assert_lacks "logs" "$(docker logs "$n" 2>&1)" "mqvpn-server-nat:"
    after=$(conf_sha "$vol")
    assert_eq "server.conf sha256" "$after" "$before"
}

case_ip6tables_broken() {
    local vol n
    make_stub
    vol=$(new_vol)
    n=$(nm srv)
    # shellcheck disable=SC2046
    run_srv "$n" "$vol" $(STUB_ARGS)
    expect_exit "$n" 1 "ip6tables"
    if in_vol "$vol" test -e /etc/mqvpn/server.conf; then fail "server.conf was created"; fi
}

case_ipv4_only_own_conf() {
    local vol n out
    make_stub
    vol=$(fixture_vol) || exit 1
    in_vol "$vol" sed -i '/^Subnet6 = /d' /etc/mqvpn/server.conf
    n=$(nm srv)
    # shellcheck disable=SC2046
    run_srv "$n" "$vol" --sysctl net.ipv6.conf.all.forwarding=0 $(STUB_ARGS)
    wait_ready "$n" || fail "not ready: $(docker logs "$n" 2>&1 | tail -5)"
    out=$(docker exec "$n" iptables -t nat -S)
    assert_eq "mqvpn-server-nat rules in the nat table" "$(grep -c mqvpn-server-nat <<< "$out")" 1
}

case_bad_env_keeps_conf() {
    local vol n before after
    vol=$(fixture_vol) || exit 1
    before=$(conf_sha "$vol")
    n=$(nm srv)
    run_srv "$n" "$vol" -e MQVPN_PORT=abc
    expect_exit "$n" nonzero "Invalid port"
    after=$(conf_sha "$vol")
    assert_eq "server.conf sha256" "$after" "$before"
}

case_env_does_not_rewrite() {
    local vol n before after out
    vol=$(fixture_vol) || exit 1
    before=$(conf_sha "$vol")
    n=$(nm srv)
    run_srv "$n" "$vol" -e MQVPN_PORT=8443 -e MQVPN_SUBNET=10.9.0.0/24
    wait_ready "$n" || fail "not ready: $(docker logs "$n" 2>&1 | tail -5)"
    after=$(conf_sha "$vol")
    assert_eq "server.conf sha256" "$after" "$before"
    out=$(docker logs "$n" 2>&1)
    assert_has "ready line" "$out" "listening on 0.0.0.0:443,"
}

case_partial_pair_untouched() {
    local vol n key_before key_after mode out
    vol=$(fixture_vol) || exit 1
    in_vol "$vol" sh -c 'rm /etc/mqvpn/server.crt && chmod 640 /etc/mqvpn/server.key'
    key_before=$(in_vol "$vol" sha256sum /etc/mqvpn/server.key)
    n=$(nm srv)
    run_srv "$n" "$vol"
    expect_exit "$n" nonzero "Only one of"
    if in_vol "$vol" test -e /etc/mqvpn/server.crt; then fail "server.crt was recreated"; fi
    mode=$(in_vol "$vol" stat -c %a /etc/mqvpn/server.key)
    assert_eq "server.key mode" "$mode" 640
    key_after=$(in_vol "$vol" sha256sum /etc/mqvpn/server.key)
    assert_eq "server.key sha256" "$key_after" "$key_before"
    out=$(docker logs "$n" 2>&1)
    assert_has "logs" "$out" "Only one of"
}

case_no_tun() {
    local vol n
    RUNFLAGS=(--cap-drop all --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE
        --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1)
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol"
    expect_exit "$n" 1 "--device /dev/net/tun"
}

case_passthrough() {
    local out rc
    out=$(docker run --rm "$IMAGE" mqvpn --genkey) || fail "mqvpn --genkey exited non-zero"
    assert_eq "genkey output length" "${#out}" 44
    assert_eq "genkey line count" "$(wc -l <<< "$out")" 1
    docker run --rm "$IMAGE" sh -c 'exit 7'
    rc=$?
    assert_eq "exit code of sh -c 'exit 7'" "$rc" 7
}

case_restart_rules() {
    local n vol mark before after
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol"
    wait_ready "$n" || fail "not ready: $(docker logs "$n" 2>&1 | tail -5)"
    before=$(rule_counts "$n")
    mark=$(log_mark "$n")
    docker restart "$n" > /dev/null
    wait_ready "$n" "$mark" || fail "not ready after restart: $(docker logs "$n" 2>&1 | tail -5)"
    after=$(rule_counts "$n")
    assert_eq "rule counts (nat forward4 forward6) before restart" "$before" "1 2 2"
    assert_eq "rule counts (nat forward4 forward6) after restart" "$after" "1 2 2"
}

ALL_CASES=(no_secret_in_layers image_contents first_run_files no_secret_in_output
    fwd4_off fwd6_off_first_run fwd6_off_explicit fwd6_existing_conf ip6tables_broken
    ipv4_only_own_conf bad_env_keeps_conf env_does_not_rewrite partial_pair_untouched
    no_tun passthrough restart_rules)

main() {
    local c failed=0
    local -a cases=("$@")
    if [ "${#cases[@]}" -eq 0 ]; then cases=("${ALL_CASES[@]}"); fi
    if ! docker image inspect "$IMAGE" > /dev/null 2>&1; then
        echo "FAIL: image $IMAGE does not exist"
        exit 1
    fi
    for c in "${cases[@]}"; do
        if ! declare -F "case_$c" > /dev/null; then
            echo "FAIL: $c: unknown case"
            failed=1
            continue
        fi
        # a subshell per case: a failed assertion exits only the case, RUNFLAGS edits stay local
        if ( CASE=$c; "case_$c"; exit 0 ); then
            echo "OK: $c"
        else
            failed=1
        fi
    done
    exit "$failed"
}

main "$@"
