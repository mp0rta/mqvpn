#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# run_docker_image_test.sh — tests of the mqvpn server Docker image
#
# Usage: scripts/ci_e2e/run_docker_image_test.sh IMAGE [CASE...]
#   IMAGE  a built image, for example mqvpn:test
#   CASE   case names to run; all cases when none is given
#
# Needs a working `docker` (no root), jq, timeout and GNU tar. Only the topology
# cases touch the internet (apt-get installs ping into a helper image); the server
# is told its public address with MQVPN_HOST.
# Every container and volume is named mqvpn-it-<pid>-... and removed by the
# EXIT trap, which is installed before the first resource is created.

set -uo pipefail

IMAGE=${1:?usage: run_docker_image_test.sh IMAGE [CASE...]}
shift
PFX="mqvpn-it-$$"
TMP=$(mktemp -d)
PWD_REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)

cleanup() {
    local ids
    ids=$(docker ps -a --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    # -v: the helper containers get an anonymous volume from the image's VOLUME line
    if [ -n "$ids" ]; then docker rm -fv $ids >/dev/null 2>&1; fi
    ids=$(docker volume ls --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker volume rm -f $ids >/dev/null 2>&1; fi
    ids=$(docker network ls --filter "name=$PFX-" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker network rm $ids >/dev/null 2>&1; fi
    if [ -f "$TMP/compose.files" ]; then
        # shellcheck disable=SC2046
        docker compose -p "$PFX-compose" $(cat "$TMP/compose.files") down -v >/dev/null 2>&1
    fi
    ids=$(docker images --filter "reference=$PFX-*" -q)
    # shellcheck disable=SC2086
    if [ -n "$ids" ]; then docker rmi -f $ids >/dev/null 2>&1; fi
    rm -rf "$TMP"
}
trap cleanup EXIT

RUNFLAGS=(--cap-drop all --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE
    --device /dev/net/tun
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1
    --sysctl net.ipv4.conf.all.accept_local=1)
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
    docker rm -fv "$name" > /dev/null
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

# strip leading zeros of every group, the way `ip` prints addresses
norm6() { sed -E 's/(^|:)0+([0-9a-f])/\1\2/g' <<< "$1"; }

# the address the server gives mqvpn0 for a "PREFIX::/LEN" subnet, as `ip` prints
# it: a zero group next to "::" is folded into it (fdab:1234:0000:: -> fdab:1234::)
srv_addr6() {
    local p
    p=$(norm6 "${1%%::*}")
    while [[ $p == *:0 ]]; do p=${p%:0}; done
    echo "$p::1/${1##*/}"
}

case_first_run_files() {
    local vol n out f sub6 want6 addr6
    assert_eq "norm6 self-check 1" "$(norm6 'fdab:0c12:004f::/112')" "fdab:c12:4f::/112"
    assert_eq "norm6 self-check 2" "$(norm6 'fd00:0000:0a0b::/112')" "fd00:0:a0b::/112"
    assert_eq "srv_addr6 self-check 1" "$(srv_addr6 'fdab:0c12:004f::/112')" "fdab:c12:4f::1/112"
    assert_eq "srv_addr6 self-check 2" "$(srv_addr6 'fdab:1234:0000::/112')" "fdab:1234::1/112"
    assert_eq "srv_addr6 self-check 3" "$(srv_addr6 'fd00:0000:0000::/112')" "fd00::1/112"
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
    # default bridge: the Docker network has no IPv6, the tunnel still gets its own
    sub6=$(awk -F' = ' '$1 == "Subnet6" { print $2; exit }' <<< "$out")
    want6=$(srv_addr6 "$sub6")
    addr6=$(docker exec "$n" ip -6 -o addr show dev mqvpn0 scope global)
    if ! grep -qF "inet6 $want6 " <<< "$addr6"; then
        fail "mqvpn0 lacks 'inet6 $want6' (Subnet6 $sub6); got: $addr6"
    fi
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

case_no_net_admin() {
    local vol n rc
    RUNFLAGS=(--cap-drop all --cap-add NET_BIND_SERVICE
        --device /dev/net/tun
        --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1)
    vol=$(new_vol)
    n=$(nm srv)
    run_srv "$n" "$vol"
    expect_exit "$n" 1 "--cap-add NET_ADMIN"
    in_vol "$vol" test -e /etc/mqvpn/server.conf
    rc=$?
    if [ "$rc" = 0 ]; then fail "server.conf was created"; fi
    assert_eq "exit code of test -e (1 = file absent, else the helper failed)" "$rc" 1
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

# A restart gives the container a fresh network setup, so the rules are built once;
# the NAT script is not idempotent: a runtime that kept the old rules would double the counts.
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

# ---- topology: server (published port) + client + outside host ----

T_SRV=$PFX-t-srv T_CLI=$PFX-t-cli T_OUT=$PFX-t-out
T_NSRV=$PFX-t-nsrv T_NCLI=$PFX-t-ncli T_HELPER=$PFX-helper
T_PORT=8443

ping_ok() { # CONTAINER ADDR SECS
    local i
    for ((i = 0; i < $3; i++)); do
        if docker exec "$1" ping -c1 -W1 "$2" > /dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}

srv_addr() { # 4|6 -> the server's tunnel address
    local line
    line=$(docker exec "$T_SRV" ip -br addr show mqvpn0) || return 1
    if [ "$1" = 4 ]; then
        awk '{ sub(/\/.*/, "", $3); print $3 }' <<< "$line"  # "mqvpn0 UNKNOWN 10.0.0.1 peer 10.0.0.0/24 fd..::1/112 ..."
    else
        awk '{ for (i = 3; i <= NF; i++) if ($i ~ /^[0-9a-f:]+\// && $i !~ /^fe80/) { sub(/\/.*/, "", $i); print $i; exit } }' <<< "$line"
    fi
}

client_up() { # MARK: ESTABLISHED after MARK, then the server's tunnel address answers
    local a4
    wait_log "$T_CLI" "$1" 'state: .* → ESTABLISHED' 60 ||
        fail "client not ESTABLISHED: $(docker logs "$T_CLI" 2>&1 | tail -8)"
    a4=$(srv_addr 4)
    if [ -z "$a4" ]; then fail "no tunnel IPv4 address on mqvpn0 in the server"; fi
    ping_ok "$T_CLI" "$a4" 30 || fail "client cannot ping the server tunnel address $a4"
}

get_link() { # the link the server prints now
    local out links
    out=$(docker exec "$T_SRV" mqvpn-server-info) || fail "mqvpn-server-info failed: $out"
    links=$(grep -o 'mqvpn://[^[:space:]]*' <<< "$out")
    assert_eq "number of links printed" "$(grep -c . <<< "$links")" 1
    echo "$links"
}

srv_start() { # VOL
    run_srv "$T_SRV" "$1" --network "$T_NSRV" -p "$T_PORT:443/udp" \
        -e "MQVPN_HOST=$(cat "$TMP/topo.gw"):$T_PORT"
}

topo_up() {
    local vol link
    if [ ! -f "$TMP/topo.ok" ]; then
        printf 'FROM %s\nRUN apt-get update && apt-get install -y --no-install-recommends iputils-ping\n' "$IMAGE" |
            docker build -q -t "$T_HELPER" - > /dev/null || fail "cannot build the helper image"
        docker network create --ipv6 "$T_NSRV" > /dev/null || fail "cannot create network $T_NSRV"
        docker network create "$T_NCLI" > /dev/null || fail "cannot create network $T_NCLI"
        docker network inspect --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' "$T_NCLI" |
            awk '{ print $1 }' > "$TMP/topo.gw"
        if [ ! -s "$TMP/topo.gw" ]; then fail "no gateway address on $T_NCLI"; fi
        vol=$(new_vol)
        echo "$vol" > "$TMP/topo.vol"
        srv_start "$vol"
        wait_ready "$T_SRV" || fail "server not ready: $(docker logs "$T_SRV" 2>&1 | tail -5)"
        get_link > "$TMP/topo.link"
        link=$(cat "$TMP/topo.link")
        docker run -d --name "$T_CLI" "${RUNFLAGS[@]}" --network "$T_NCLI" "$T_HELPER" \
            mqvpn --connect "$link" > /dev/null || fail "cannot start the client"
        docker run -d --name "$T_OUT" --cap-add NET_ADMIN --network "$T_NSRV" "$T_HELPER" sleep infinity > /dev/null ||
            fail "cannot start the outside container"
        touch "$TMP/topo.ok"
    fi
    wait_ready "$T_SRV" || fail "server not ready: $(docker logs "$T_SRV" 2>&1 | tail -5)"
    client_up 0
}

out_addr() { docker inspect --format "{{(index .NetworkSettings.Networks \"$T_NSRV\").IPAddress}}" "$T_OUT"; }

case_link_published_port() {
    local link gw
    topo_up
    link=$(get_link)
    gw=$(cat "$TMP/topo.gw")
    assert_has "link host" "$link" "mqvpn://$gw:$T_PORT"
    assert_has "link pin" "$link" "pin="
    assert_eq "link the client was started with" "$link" "$(cat "$TMP/topo.link")"
}

case_tunnel_v4_v6() {
    local a4 a6 r
    topo_up
    a4=$(srv_addr 4)
    a6=$(srv_addr 6)
    if [ -z "$a6" ]; then fail "no tunnel IPv6 address on mqvpn0 in the server"; fi
    ping_ok "$T_CLI" "$a4" 10 || fail "ping $a4 failed"
    ping_ok "$T_CLI" "$a6" 10 || fail "ping $a6 failed"
    r=$(docker exec "$T_CLI" ip -6 route get 2001:db8::1) || fail "ip -6 route get failed: $r"
    assert_has "IPv6 route" "$r" "dev mqvpn0"
}

case_nat_to_outside() {
    local o r
    topo_up
    o=$(out_addr)
    if [ -z "$o" ]; then fail "no address for the outside container"; fi
    ping_ok "$T_CLI" "$o" 10 || fail "client cannot ping the outside container $o through the tunnel"
    r=$(docker exec "$T_CLI" ip route get "$o") || fail "ip route get failed: $r"
    assert_has "route to $o" "$r" "dev mqvpn0"
}

case_restart_reconnects() {
    local sm cm
    topo_up
    sm=$(log_mark "$T_SRV")
    cm=$(log_mark "$T_CLI")
    docker restart "$T_SRV" > /dev/null || fail "docker restart failed"
    wait_ready "$T_SRV" "$sm" || fail "server not ready after restart: $(docker logs "$T_SRV" 2>&1 | tail -5)"
    client_up "$cm"
}

case_recreate_same_link() {
    local cm link
    topo_up
    cm=$(log_mark "$T_CLI")
    docker rm -fv "$T_SRV" > /dev/null || fail "cannot remove the server"
    srv_start "$(cat "$TMP/topo.vol")"
    wait_ready "$T_SRV" || fail "new server not ready: $(docker logs "$T_SRV" 2>&1 | tail -5)"
    link=$(get_link)
    assert_eq "link after recreate" "$link" "$(cat "$TMP/topo.link")"
    client_up "$cm"
    case_tunnel_v4_v6
}

case_stop_clean() {
    local t0 t1 ms code
    topo_up
    t0=$(date +%s%N)
    docker stop "$T_SRV" > /dev/null || fail "docker stop failed"
    t1=$(date +%s%N)
    ms=$(((t1 - t0) / 1000000))
    code=$(docker inspect --format '{{.State.ExitCode}}' "$T_SRV")
    if [ "$ms" -ge 8000 ]; then fail "docker stop took ${ms} ms, expected under 8000"; fi
    assert_eq "exit code after docker stop" "$code" 0
}

compose_run() {
    docker compose -p "$PFX-compose" -f "$PWD_REPO/packaging/docker/compose.yaml" -f "$TMP/compose.override.yaml" "$@"
}

case_compose_up() {
    local id conf out
    if ! docker compose version > /dev/null 2>&1; then
        echo "SKIP: compose_up"
        return 0
    fi
    printf 'services:\n  mqvpn:\n    image: %s\n' "$IMAGE" > "$TMP/compose.override.yaml"
    echo "-f $PWD_REPO/packaging/docker/compose.yaml -f $TMP/compose.override.yaml" > "$TMP/compose.files"

    out=$(MQVPN_HOST=198.51.100.1 compose_run up -d 2>&1) || fail "compose up (a) failed: ${out: -600}"
    id=$(compose_run ps -q mqvpn)
    wait_ready "$id" || fail "(a) not ready: $(docker logs "$id" 2>&1 | tail -5)"
    conf=$(docker exec "$id" cat /etc/mqvpn/server.conf) || fail "(a) cannot read server.conf"
    assert_has "(a) server.conf" "$conf" "Listen = 0.0.0.0:443"
    assert_has "(a) server.conf" "$conf" "Subnet = 10.0.0.0/24"
    compose_run down -v > /dev/null 2>&1 || fail "compose down (a) failed"

    out=$(MQVPN_HOST=198.51.100.1 MQVPN_SUBNET6=fd12:3456:789a::/112 compose_run up -d 2>&1) ||
        fail "compose up (b) failed: ${out: -600}"
    id=$(compose_run ps -q mqvpn)
    wait_ready "$id" || fail "(b) not ready: $(docker logs "$id" 2>&1 | tail -5)"
    conf=$(docker exec "$id" cat /etc/mqvpn/server.conf) || fail "(b) cannot read server.conf"
    assert_has "(b) server.conf" "$conf" "Subnet6 = fd12:3456:789a::/112"
}

case_accept_local_icmp() {
    local a4 un sip out
    topo_up
    a4=$(srv_addr 4)
    un=${a4%.*}.200
    sip=$(docker inspect --format "{{(index .NetworkSettings.Networks \"$T_NSRV\").IPAddress}}" "$T_SRV")
    docker exec "$T_OUT" ip route replace "${a4%.*}.0/24" via "$sip" || fail "cannot add the route to $sip"
    out=$(docker exec "$T_OUT" ping -c 3 -W 2 "$un" 2>&1)
    docker exec "$T_OUT" ip route del "${a4%.*}.0/24" || fail "cannot remove the route to ${a4%.*}.0/24"
    assert_has "ping to unused tunnel address $un" "$out" "Destination Host Unreachable"
}

ALL_CASES=(no_secret_in_layers image_contents first_run_files no_secret_in_output
    fwd4_off fwd6_off_first_run fwd6_off_explicit fwd6_existing_conf ip6tables_broken
    ipv4_only_own_conf bad_env_keeps_conf env_does_not_rewrite partial_pair_untouched
    no_tun no_net_admin passthrough restart_rules link_published_port tunnel_v4_v6 nat_to_outside
    restart_reconnects recreate_same_link accept_local_icmp stop_clean compose_up)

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
