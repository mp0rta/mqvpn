#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 mp0rta and mqvpn contributors
# Host-compile the pure Foundation logic + assertions and run on macOS. Mirrors
# the clock_shim_host_test.c precedent (logic tests need no simulator). The
# file that carries top-level test statements MUST be named main.swift.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
SHARED="$DIR/../Shared"
APP="$DIR/../App"
TMPD="$(mktemp -d)"
OUT="$TMPD/hosttests"
trap 'rm -rf "$TMPD"' EXIT
REPO="$DIR/../../.."
clang -c -I "$REPO/include" -I "$REPO/src" "$REPO/src/mqvpn_link.c" -o "$TMPD/mqvpn_link.o"
# libmqvpn.h only for its constants: main.swift checks the Swift mirrors.
swiftc -framework Security -import-objc-header "$DIR/../../../include/libmqvpn.h" -o "$OUT" \
    "$SHARED/ServerSettings.swift" \
    "$SHARED/ServerResolve.swift" \
    "$SHARED/ServerAddressField.swift" \
    "$SHARED/ReorderSettings.swift" \
    "$SHARED/TunnelPolicies.swift" \
    "$SHARED/HybridSettings.swift" \
    "$SHARED/ProviderMessage.swift" \
    "$SHARED/SampleRing.swift" \
    "$SHARED/TunnelSessionCoordinator.swift" \
    "$SHARED/TeardownSequence.swift" \
    "$SHARED/SystemTrust.swift" \
    "$SHARED/PathReadSource.swift" \
    "$SHARED/TunBacklog.swift" \
    "$APP/ControllerCore.swift" \
    "$APP/EventLog.swift" \
    "$APP/BandwidthHistory.swift" \
    "$APP/ReorderHistory.swift" \
    "$APP/ChartGeometry.swift" \
    "$APP/Derive.swift" \
    "$APP/SettingsCore.swift" \
    "$APP/ConnectLink.swift" \
    "$APP/LinkParser.swift" \
    "$TMPD/mqvpn_link.o" \
    "$DIR/PureCases.swift" \
    "$DIR/main.swift"
"$OUT"
