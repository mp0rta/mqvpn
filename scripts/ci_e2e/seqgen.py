#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
"""seqgen.py - numbered UDP packets for counting what a tunnel delivers.

  seqgen.py send --dst IP --port P --count N --size S --pps R
  seqgen.py recv --port P --count N [--bind IP] [--idle 3] [--timeout 120]

Each payload starts with a 32-bit big-endian counter 0..N-1, padded to S bytes.
recv prints one line, "received=<n> missing=<n> duplicate=<n>": numbers seen at
least once, numbers in [0, N) never seen, and numbers seen more than once.
Works for IPv4 and IPv6 (a ':' in the address selects IPv6). Standard library only.
"""
import argparse
import socket
import struct
import sys
import time


def fam(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def send(a):
    if a.size < 4:
        sys.exit("size must be >= 4")
    s = socket.socket(fam(a.dst), socket.SOCK_DGRAM)
    pad = bytes(a.size - 4)
    start = time.monotonic()
    for i in range(a.count):
        s.sendto(struct.pack(">I", i) + pad, (a.dst, a.port))
        # Pace in 1 ms batches: a sleep per packet would cap the rate at the timer's resolution.
        if i % 16 == 15:
            lag = start + (i + 1) / a.pps - time.monotonic()
            if lag > 0:
                time.sleep(lag)
    took = time.monotonic() - start
    print("sent=%d seconds=%.3f achieved_pps=%.0f" % (a.count, took, a.count / took))


def recv(a):
    bind = a.bind or ("::" if a.v6 else "0.0.0.0")
    s = socket.socket(fam(bind), socket.SOCK_DGRAM)
    # Ask for a large buffer; SO_RCVBUFFORCE (root) lifts the rmem_max cap. The kernel
    # doubles the value, so report what it granted: a receiver that drops would lie.
    want = 64 * 1024 * 1024
    try:
        s.setsockopt(socket.SOL_SOCKET, 33, want)  # SO_RCVBUFFORCE
    except OSError:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, want)
    s.bind((bind, a.port))
    sys.stderr.write("ready rcvbuf=%d\n" % s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
    sys.stderr.flush()
    seen = bytearray(a.count)
    buf = bytearray(65536)
    started = time.monotonic()
    last = None
    s.settimeout(0.5)
    while True:
        now = time.monotonic()
        # idle counts from the last packet; before the first one only --timeout applies
        if last is not None and now - last > a.idle:
            break
        if now - started > a.timeout:
            break
        try:
            n = s.recv_into(buf)
        except socket.timeout:
            continue
        last = time.monotonic()
        if n >= 4:
            (i,) = struct.unpack_from(">I", buf)
            if i < a.count and seen[i] < 255:
                seen[i] += 1
    received = sum(1 for c in seen if c)
    duplicate = sum(1 for c in seen if c > 1)
    print("received=%d missing=%d duplicate=%d" % (received, a.count - received, duplicate))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("send")
    ps.add_argument("--dst", required=True)
    ps.add_argument("--port", type=int, required=True)
    ps.add_argument("--count", type=int, required=True)
    ps.add_argument("--size", type=int, default=100)
    ps.add_argument("--pps", type=float, required=True)
    pr = sub.add_parser("recv")
    pr.add_argument("--port", type=int, required=True)
    pr.add_argument("--count", type=int, required=True)
    pr.add_argument("--bind", default="")
    pr.add_argument("--v6", action="store_true")
    pr.add_argument("--idle", type=float, default=3)
    pr.add_argument("--timeout", type=float, default=120)
    a = p.parse_args()
    (send if a.cmd == "send" else recv)(a)


if __name__ == "__main__":
    main()
