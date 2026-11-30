#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
#
# mqvpn-docker-entrypoint — start mqvpn-server in a container: check the
# preconditions, create the config on first run, set up NAT, run the server.
# Exit codes: 1 = a precondition is missing; otherwise that of the step that failed.

set -euo pipefail

die() { echo "mqvpn: $*" >&2; exit 1; }

IPV6_MSG="IPv6 forwarding is off in this container. Add: --sysctl net.ipv6.conf.all.forwarding=1"

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

[ -c /dev/net/tun ] || die "/dev/net/tun is missing. Add: --device /dev/net/tun --cap-add NET_ADMIN"

[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] ||
    die "IPv4 forwarding is off in this container. Add: --sysctl net.ipv4.ip_forward=1"

iptables -L FORWARD >/dev/null 2>&1 || die "iptables does not work in this container. Add: --cap-add NET_ADMIN"

# A first run that will generate Subnet6 needs working IPv6 first.
if [ ! -e /etc/mqvpn/server.conf ] && [ -z "${MQVPN_SUBNET6:-}" ] && [ -d /proc/sys/net/ipv6 ]; then
    [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1 ] || die "$IPV6_MSG"
    ip6tables -L FORWARD >/dev/null 2>&1 ||
        die "ip6tables does not work in this container, so IPv6 cannot go through the VPN. To run with IPv4 only, put your own server.conf without Subnet6 in /etc/mqvpn."
fi

/usr/lib/mqvpn/mqvpn-server-setup --from-postinst

# The config on disk decides: an own or older server.conf may carry a Subnet6.
nat_config=$(/usr/lib/mqvpn/mqvpn-nat-config /etc/mqvpn/server.conf)
subnet6=$(awk 'NR==2' <<< "$nat_config")
if [ -n "$subnet6" ]; then
    if [ ! -d /proc/sys/net/ipv6 ] || [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" != 1 ]; then
        die "$IPV6_MSG"
    fi
fi

/usr/lib/mqvpn/mqvpn-server-nat.sh setup /etc/mqvpn/server.conf

echo "mqvpn: show the connection link and QR code with: docker exec -it <container> mqvpn-server-info"
exec /usr/bin/mqvpn --config /etc/mqvpn/server.conf
