<div align="center">
  <h1>
    <picture>
      <source
        media="(prefers-color-scheme: dark)"
        srcset="website/public/img/mqvpn-lockup-violet-dark.svg">
      <img
        src="website/public/img/mqvpn-lockup-violet-light.svg"
        alt="mqvpn"
        width="400">
    </picture>
  </h1>

  <p><b>All your connections. One stronger connection.</b></p>

  <p>
    <a href="https://mqvpn.org/">Website</a> |
    <a href="https://docs.mqvpn.org/">Documentation</a> |
    <a href="https://discord.gg/5rsqnZfBqu">Discord community</a> |
    <a href="https://x.com/m9vpn">Official X account</a>
  </p>

<p>
  <a href="https://apps.apple.com/app/id6792797132">
    <img
      src="https://appure.io/badges/appstore/black/en.svg"
      alt="Download on the App Store"
      height="50">
  </a>
  <a href="https://play.google.com/store/apps/details?id=org.mqvpn.app">
    <img
      src="https://appure.io/badges/playstore/en.svg"
      alt="Get it on Google Play"
      height="40">
  </a>
<a href="https://f-droid.org/packages/org.mqvpn.app/">
  <img
    src="https://upload.wikimedia.org/wikipedia/commons/a/a3/Get_it_on_F-Droid_%28material_design%29.svg"
    alt="Get it on F-Droid"
    height="40">
</a>
</p>
</div>

mqvpn is an open-source VPN that combines multiple internet connections—such as Wi-Fi, cellular, Starlink, and multiple ISPs—for bandwidth aggregation and seamless failover.

Example: an 8 Mbps SRT live stream over two 6 Mbit uplinks — a single connection (left) vs the same two connections bonded by mqvpn (right):

https://github.com/user-attachments/assets/9862b717-a00f-4faf-a098-0e10d912b8a5

## Table of Contents

<!--toc:start-->
- [Key Use Cases](#key-use-cases)
- [Features](#features)
- [Supported Platforms](#supported-platforms)
- [Installation](#installation)
  - [Server](#server)
  - [Client (Debian and Ubuntu)](#client-debian-and-ubuntu)
  - [Windows client](#windows-client)
  - [macOS client](#macos-client)
  - [Verifying downloads](#verifying-downloads)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
  - [INI config](#ini-config)
  - [JSON config](#json-config)
- [Schedulers](#schedulers)
- [Reorder buffer (datagram lane)](#reorder-buffer-datagram-lane)
- [Reinjection (speculative duplication)](#reinjection-speculative-duplication)
- [TCP boost](#tcp-boost)
- [systemd](#systemd)
- [Control API](#control-api)
- [Benchmarks](#benchmarks)
- [Architecture](#architecture)
- [Building](#building)
  - [Android SDK](#android-sdk)
- [Testing](#testing)
- [Usage](#usage)
- [Roadmap](#roadmap)
- [Protocol Standards](#protocol-standards)
- [Community](#community)
- [Disclaimer](#disclaimer)
- [Commercial Support](#commercial-support)
- [License](#license)
- [Acknowledgments](#acknowledgments)
<!--toc:end-->

## Key Use Cases

mqvpn works with every app on the device, and nothing changes in the apps.

- **When one connection is too slow** — Wi-Fi, cellular, Starlink and lines from several ISPs, in any combination, become one faster connection. Downloads, uploads and browsing use all of them.
- **When a connection keeps dropping** — on a train, in a car or on congested Wi-Fi, what you are doing carries on over the other connections when one drops.
- **When you stream live** — a stream that one uplink cannot carry goes out over several. Any streaming protocol works (SRT, RTMP, RTP and others), with the encoder and the streaming service unchanged.

Measurements for each: [Benchmarks](#benchmarks).

## Features

mqvpn carries all of a device's traffic over several connections at once. The tunnel is MASQUE CONNECT-IP (RFC 9484) over Multipath QUIC. The optional extensions (TCP boost, reorder, redundant-mode dedup) are negotiated in-band, and the per-packet ones use RFC 9484 Context IDs.

How traffic is spread over the paths is set by the [scheduler](#schedulers). The default, `wlb`, adds up the speeds of the connections; the others favor latency, keep a backup connection idle, or add FEC.

### Faster

| Feature | What you get | Default |
|---|---|---|
| Bandwidth aggregation | Traffic is split to match what each connection can carry, so their speeds add up | on with two or more paths |
| [TCP boost](#tcp-boost) | Even a single TCP connection uses every path | off ¹ |
| [Reorder buffer](#reorder-buffer-datagram-lane) | Puts packets back in order, so a single QUIC or other UDP flow keeps its speed over paths with different latency | off ¹ |

¹ A server set up by the installer already has it on. To use it, turn it on at the client.

### More reliable

| Feature | What you get | Default |
|---|---|---|
| Seamless failover | When a connection drops, traffic carries on over the rest | on with two or more paths |
| Automatic reconnection | The client reconnects after it loses the server | on |
| [Redundant mode](https://docs.mqvpn.org/guide/multipath#redundant-mode) | Copies of UDP packets go out on more than one path, so a live stream survives a connection that drops for a few seconds | off |
| [Reinjection](#reinjection-speculative-duplication) | Data that runs late is sent again on another path, which shortens the stall when a connection suddenly goes bad | off |

### Private and secure

- **Self-hosted** — traffic goes only to the server you run. The apps contain no analytics or telemetry.
- **Authentication** — pre-shared key over TLS 1.3, with a pin of the server's public key. A server can give each user their own key.
- **Kill switch** — blocks traffic outside the tunnel (off by default).
- **DNS override** — prevents DNS leaks. Uses `resolvectl` on systemd-resolved systems, falls back to resolv.conf.
- **Dual-stack** — IPv4 + IPv6 inside the tunnel.

### Server

- **Users** — a key for each user, and optionally a fixed VPN address for each.
- **[Control API](#control-api)** — manage a running server with JSON commands (off by default).
- **Monitoring** — [mqvpn-prometheus-exporter](https://github.com/mqvpn/mqvpn-prometheus-exporter).

### For builders

- **libmqvpn** — the engine is a sans-I/O C library with no event loop of its own. See [Architecture](#architecture).
- **[Android SDK](#android-sdk)** — the engine for Kotlin apps.
- **Client management API** — the desktop app and `mqvpnctl` control a running client through it. See [`docs/client-mgmt-api.md`](docs/client-mgmt-api.md).

## Supported Platforms

**Server**

| Platform | Minimum version | Status | Notes |
|---|---|---:|---|
| [Ubuntu/Debian (amd64/arm64)](#server) | Ubuntu 22.04 / Debian 12 | ✅ | amd64 Recommended |
| Windows | — | — | Not supported |
| macOS | — | — | Not supported |

**Client**

| Platform | Minimum version | CLI | GUI/App | Distribution |
|---|---|---:|---:|---:|
| [Ubuntu/Debian (amd64/arm64)](#client-debian-and-ubuntu) | Ubuntu 22.04 / Debian 12 | ✅ | [🧪](https://github.com/mqvpn/mqvpn-desktop) | Release package |
| [Arch Linux (amd64/arm64)](https://aur.archlinux.org/packages/mqvpn) | rolling | ✅ | 📋 | AUR |
| [Windows (amd64/arm64)](#windows-client) | Windows 10 | ✅ | [🧪](https://github.com/mqvpn/mqvpn-desktop) | Release archive |
| [macOS arm64](https://github.com/mqvpn/homebrew-tap#install) | macOS 14 (Sonoma) | ✅ | [🧪](https://github.com/mqvpn/mqvpn-desktop) | Homebrew / Release archive |
| [iOS](https://apps.apple.com/app/id6792797132) | iOS 16 | — | 🧪 | App Store |
| [Android](https://f-droid.org/packages/org.mqvpn.app/) | Android 8.0 (API 26) | — | 🧪 | F-Droid / APK / Play Store |

> ✅ Supported · 🧪 Experimental · 🚧 In development · 📋 Planned
>
> The desktop app is [mqvpn-desktop](https://github.com/mqvpn/mqvpn-desktop) (Debian/Ubuntu amd64, macOS on Apple silicon, Windows 10/11).

## Installation

### Server

#### Debian and Ubuntu (deb packages)

The `mqvpn` deb contains the VPN program for both client and server; `mqvpn-server` adds the server service, NAT setup, and first-run configuration. Download the `mqvpn` and `mqvpn-server` debs of the same version from [Releases](https://github.com/mqvpn/mqvpn/releases/latest), then install both:

```bash
# Latest release version and the architecture of this machine
V=$(curl -fsSL https://api.github.com/repos/mqvpn/mqvpn/releases/latest \
  | grep -Po '"tag_name": "v\K[^"]+')
A=$(dpkg --print-architecture)
B=https://github.com/mqvpn/mqvpn/releases/download/v$V
curl -fLO $B/mqvpn_${V}_$A.deb -fLO $B/mqvpn-server_${V}_$A.deb
sudo apt install ./mqvpn_${V}_$A.deb ./mqvpn-server_${V}_$A.deb
```

The install generates a self-signed TLS certificate, an auth key, and the server config at `/etc/mqvpn/server.conf`, then starts the server and registers it for automatic startup on boot. It keeps a certificate or config that already exists. The generated config turns on TCP boost and the reorder buffer on the server side; each takes effect only for clients that also turn it on. It also sets `AllowClientScheduler = true`, so a client can ask for its own download scheduler.

The install prints the auth key and a connection link with a QR code. To show them again:

```bash
sudo mqvpn-server-info
```

The install asks for a client subnet only when the default `10.0.0.0/24` overlaps a network of the server, and for the port only when UDP 443 is already in use. To set values in advance, for example in automation:

```bash
echo 'mqvpn-server mqvpn-server/subnet string 10.8.0.0/24' | sudo debconf-set-selections
sudo env MQVPN_PORT=10020 apt install ./mqvpn_${V}_$A.deb ./mqvpn-server_${V}_$A.deb
```

These values apply only to a new `/etc/mqvpn/server.conf`. To change a running server, edit `/etc/mqvpn/server.conf` and run `sudo systemctl restart mqvpn-server`.

- `sudo apt remove mqvpn-server` stops the server and keeps `/etc/mqvpn`.
- `sudo apt purge mqvpn-server` also deletes the generated config, auth key, and certificate. Every client then needs the new auth key. Files that you created yourself stay.

More details, including all settings: `/usr/share/doc/mqvpn-server/README.Debian`.

> **Upgrading from 0.19.2 or earlier:** the server files moved from the `mqvpn` deb to the new `mqvpn-server` deb. Install both debs together. Your `/etc/mqvpn` config stays as it is.
>
> **Switching from `install.sh`:** first run the install script with `--uninstall` (it keeps `/etc/mqvpn`), then install the debs. The debs use your existing config and certificate.

#### Other Linux distributions (install script)

```bash
curl -fsSL https://github.com/mqvpn/mqvpn/releases/latest/download/install.sh | sudo bash
```

This downloads the latest release, installs the binary to `/usr/local`, and generates the same certificate, auth key, and server config as the deb. It also installs `mqvpn-server-info` and runs it at the end, to print the connection link and QR code. Add `--start` to start the server and register it for automatic startup on boot:

```bash
curl -fsSL https://github.com/mqvpn/mqvpn/releases/latest/download/install.sh \
    | sudo bash -s -- --start
```

Options can be combined:

```bash
curl -fsSL https://github.com/mqvpn/mqvpn/releases/latest/download/install.sh \
    | sudo bash -s -- --start --port 10020 --subnet 10.8.0.0/24
```

Uninstall: re-run the install script with `--uninstall`.
```bash
curl -fsSL https://github.com/mqvpn/mqvpn/releases/latest/download/install.sh \
    | sudo bash -s -- --uninstall
```

> **Note:** Connecting with the link is safe with the self-signed certificate the install generates, because the link carries the fingerprint of the server's public key (the "pin"). To run the server under a domain name, replace the certificate with one from a certificate authority such as Let's Encrypt; both are supported. `--insecure` skips the server check and is for testing only; if a client config still has `Insecure = true`, remove that line when you use a pin or a link. Point `--cert` (or `Cert` / `cert_file` in a config file) at the full chain file (for Let's Encrypt, `fullchain.pem`): clients do not fetch missing intermediates.

#### Docker

From release 0.21.0 you can run the server in a container. The forwarding and NAT settings that mqvpn makes go inside the container; Docker itself manages the host rules that publishing the port needs.

```bash
docker run -d --name mqvpn --restart unless-stopped \
  --cap-drop all --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --sysctl net.ipv4.conf.all.accept_local=1 \
  -p 443:443/udp -v mqvpn-data:/etc/mqvpn \
  ghcr.io/mp0rta/mqvpn
```

Show the connection link and QR code with `docker exec -it mqvpn mqvpn-server-info`. Details: [getting started guide](website/guide/getting-started.md#docker).

### Client (Debian and Ubuntu)

Download the latest `mqvpn` deb from [Releases](https://github.com/mqvpn/mqvpn/releases/latest):

```bash
# Latest release version and the architecture of this machine
V=$(curl -fsSL https://api.github.com/repos/mqvpn/mqvpn/releases/latest \
  | grep -Po '"tag_name": "v\K[^"]+')
A=$(dpkg --print-architecture)
curl -fLO https://github.com/mqvpn/mqvpn/releases/download/v$V/mqvpn_${V}_$A.deb
sudo apt install ./mqvpn_${V}_$A.deb
```

### Windows client

Pre-built binaries are shipped for Windows amd64 and arm64. Download `mqvpn_<VERSION>_windows_<ARCH>.zip` from [Releases](https://github.com/mqvpn/mqvpn/releases/latest), extract, and follow the bundled `README.txt` (admin PowerShell required).

### macOS client

Pre-built binaries are shipped for Apple silicon (arm64). Download `mqvpn_<VERSION>_darwin_arm64.tar.gz` from [Releases](https://github.com/mqvpn/mqvpn/releases/latest), extract, and follow the bundled `README.txt` (sudo required).

### Verifying downloads

Release artifacts carry [build provenance attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)
signed via Sigstore. To verify a download was built by this repository's
release workflow:

```bash
gh attestation verify mqvpn_<VERSION>_<ARCH>.deb --repo mqvpn/mqvpn
```

Releases up to v0.23.0 were built before the repository moved to the `mqvpn`
organization; verify those with `--owner mp0rta` instead.

A `SHA256SUMS` file is also attached to each release.

## Quick Start

After installing the server and client (see [Installation](#installation)), show the connection link on the server:

```bash
sudo mqvpn-server-info
```

It prints the link and a QR code of it (the QR code is drawn only when the command runs in a terminal; when its output is piped or saved to a file, the QR code is left out) and, in a terminal, the command to run on the client. The link holds the server address, the auth key and the pin. Then connect on the client (keep the link in single quotes; in the Windows Command Prompt, use double quotes instead):

```bash
# Client (single path)
sudo mqvpn --connect 'mqvpn://203.0.113.5:443?key=YOUR_KEY&pin=YOUR_PIN'

# Client (multipath)
sudo mqvpn --connect 'mqvpn://203.0.113.5:443?key=YOUR_KEY&pin=YOUR_PIN' \
    --path eth0 --path wlan0

# Client (with DNS override)
sudo mqvpn --connect 'mqvpn://203.0.113.5:443?key=YOUR_KEY&pin=YOUR_PIN' \
    --dns 1.1.1.1 --dns 8.8.8.8
```

> **The link and QR code contain the auth key.** Treat them like a password. The Android and iOS apps take the link: scan the QR code with the phone's camera and open the `mqvpn://` link, or copy the link and tap **Paste connection link** (on the setup screen or in Settings › Server). The app asks before it changes the server. If your camera app does not open the link, copy the text and paste it. On a server with a private address (as on AWS or GCP), `mqvpn-server-info` asks `ifconfig.me` once for the public address; use `--host ADDR[:PORT]` to give it yourself and ask nothing. Without the link, use `--server`, `--auth-key` and `--pin`; see the [getting started guide](website/guide/getting-started.md).

> **Notes:**
> - On Linux, without `--path`, the client uses the default interface (single path); multipath requires two or more `--path` flags. On Windows, `--path` is always required (one or more); see `docs/windows_build.md`.
> - The server needs its listen port open for UDP (default: 443). All client traffic is routed through the tunnel.

## Configuration

Config files support both INI and JSON. CLI arguments override config values.
### INI config

```ini
# /etc/mqvpn/server.conf
[Interface]
Listen = 0.0.0.0:443
Subnet = 10.0.0.0/24
Subnet6 = 2001:db8:1::/112
# TUN MTU (1280–9000, default: auto = ~1382)
# MTU = 1280

[TLS]
Cert = /etc/mqvpn/server.crt
# TLS private key (PEM file)
Key = /etc/mqvpn/server.key

[Auth]
# PSK example (mqvpn --genkey)
Key = mPyVpoQWcp/5gr404xvS19aRC03o0XS2mrb2tZJ1Ii4=
User = alice:alice-secret
User = bob:bob-secret

[Multipath]
Scheduler = wlb
AllowClientScheduler = true
# Congestion control (bbr2|bbr|cubic|none, default: bbr2)
# CC = bbr2

[Hybrid]
Enabled = true

[Reorder]
Enabled = true
```

```ini
# /etc/mqvpn/client.conf
[Server]
Address = 203.0.113.1:443
# TLS SNI / cert verify name (default: use Address host)
# ServerName = vpn.example.com

[Auth]
Key = mPyVpoQWcp/5gr404xvS19aRC03o0XS2mrb2tZJ1Ii4=

[Interface]
DNS = 1.1.1.1, 8.8.8.8
# TUN MTU (1280–9000, default: auto = ~1382)
# MTU = 1280

[Multipath]
Scheduler = wlb
# Override the server's scheduler with Scheduler above for this client's downloads
# (needs AllowClientScheduler = true on the server):
# RequestServerScheduler = true
# Congestion control (bbr2|bbr|cubic|none, default: bbr2)
# CC = bbr2
Path = eth0
Path = wlan0

# [Hybrid]                      # opt in to carry inner TCP over QUIC streams; see the [Hybrid] section
# Enabled = true

# [Reorder]                     # opt in for bulk inner QUIC; see the [Reorder] section
# Enabled = true
```

### JSON config

The loader auto-detects JSON files (first non-space char is `{`).

Server example:

```json
{
    "mode": "server",
    "listen": "0.0.0.0:443",
    "subnet": "10.0.0.0/24",
    "subnet6": "fd00:abcd::/112",
    "cert_file": "/etc/mqvpn/server.crt",
    "key_file": "/etc/mqvpn/server.key",
    "auth_key": "legacy-fallback-key",
    "users": [
        { "name": "alice", "key": "alice-secret" },
        "bob:bob-secret"
    ],
    "max_clients": 64,
    "scheduler": "wlb",
    "allow_client_scheduler": true,
    "cc": "bbr2",
    "hybrid": { "enabled": true },
    "reorder": { "enabled": true }
}
```

Client example:

```json
{
    "mode": "client",
    "server_addr": "203.0.113.1:443",
    "tls_server_name": "vpn.example.com",
    "auth_key": "client-key",
    "insecure": false,
    "dns": ["1.1.1.1", "8.8.8.8"],
    "paths": ["eth0", "wlan0"],
    "reconnect": true,
    "reconnect_interval": 5,
    "kill_switch": false,
    "manage_routes": false,
    "scheduler": "wlb",
    "cc": "bbr2"
}
```

Notes:
- `users` is server-side auth and accepts either objects (`{"name","key"}`) or `"name:key"` strings.
- `auth_key` remains supported as a single legacy/global key.
- `mode` is optional if it can be inferred (`listen` implies server).
- `manage_routes` defaults to `true`; set it to `false` on router/embedded integrations where an external orchestrator owns the host routing table and mqvpn should only bring up the TUN.
- **[mqvpn-prometheus-exporter](https://github.com/mqvpn/mqvpn-prometheus-exporter) requires per-user keys.** Using mqvpn-prometheus-exporter, you can correct and visualize mqvpn metrics. If you use it, sharing a single `auth_key` across
  multiple clients works for the VPN data plane, but the control API
  surfaces those sessions as `user="(global)"` and the Prometheus exporter
  cannot distinguish them — series labels collide and the scrape is
  dropped. For multi-client deployments register each client under `users`
  (or via `add_user` over the control API) so each gets a distinct `user`
  label.

```bash
sudo mqvpn --config /etc/mqvpn/server.conf
sudo mqvpn --config /etc/mqvpn/client.conf
```

## Schedulers

| Scheduler       | TCP        | UDP        | Typical use                                     |
|-----------------|------------|------------|-------------------------------------------------|
| `minrtt`        | min RTT    | min RTT    | latency-first                                   |
| `wlb` (default) | flow pin   | unpinned   | general use; UDP packets distributed per-packet |
| `wlb_udp_pin`   | flow pin   | flow pin   | each UDP connection kept on a single path       |
| `failover`      | primary    | primary    | backup paths idle until the primary fails       |
| `backup_fec`    | redundant  | redundant  | resilience-first (requires XQC_ENABLE_FEC)      |

**Choosing wlb vs wlb_udp_pin:** Plain `wlb` distributes UDP packets across
paths per-packet, which gives better aggregate throughput when the inner
protocol tolerates reorder. Some inner UDP protocols, however, maintain their
own packet ordering and may treat reorder as packet loss — under asymmetric-RTT
paths this can slow them down and throughput drops. `wlb_udp_pin` keeps each
UDP connection on a single path to avoid that case. If you observe degraded UDP
throughput under `wlb`, try `wlb_udp_pin`; otherwise `wlb` is the better
default.

**Trade-off note (`wlb_udp_pin`):** the xquic WLB flow table is a fixed 4096-entry
open-addressed structure with 60s idle eviction. Workloads with very high
short-flow UDP churn (e.g. high-rate DNS, mDNS bursts) may evict longer-lived
inner flows under probe-region pressure. `wlb_udp_pin` is intended for tunnels
carrying a small-to-moderate set of long-lived inner UDP flows; high-churn UDP
profiles are better served by `wlb`.

## Reorder buffer (datagram lane)

A single inner UDP/QUIC flow striped across paths with different RTTs arrives
reordered, and many inner protocols treat reorder as loss and back off. The
reorder buffer holds datagrams in a short receive-side window and releases them
in order, so one inner flow can aggregate every path — the datagram-lane
counterpart to what [TCP boost](#tcp-boost) does for
TCP. Off by default; negotiated end-to-end (both client and server must enable
it) and a no-op when either side has it off.

```ini
[Reorder]
Enabled = true
# wait for a missing datagram this long (hold nominally <= 2x)
MaxWaitMs = 50
# per-flow buffer cap (packets)
CapPackets = 1024

# Optional: target specific inner flows with a tuned preset
[ReorderRule]
Proto = udp
Port = 443
# cellular_bond (wait=50ms, cap=1024) | fiber_lte (wait=50ms, cap=2048)
Profile = cellular_bond
```

INI/JSON only (no CLI flag). Best on asymmetric-RTT path pairs (e.g. Wi-Fi +
LTE); for symmetric, loss-dominated paths leave it off. See
[docs/report/](docs/report/) for the parameter sweep and measured numbers.

## Reinjection (speculative duplication)

Sends copies of selected packets over a second link. This costs some extra
bandwidth, and in return the tunnel rides out packet loss and sudden link
trouble much more smoothly. Off by default. Sender-side only — each side's setting
protects the traffic it *sends*, so set it on the **server** to protect
download traffic (and on the client for upload). Requires multipath with two
or more active paths — silently inactive with only one.

```ini
[Multipath]
# off (default) | deadline | idle
Reinjection = off
# deadline mode: duplicate an unacked packet older than factor x min_srtt (100-1000; 110 = 1.1x)
ReinjectionSrttFactorPct = 110
# deadline mode: upper clamp (1-60000)
ReinjectionHardDeadlineMs = 500
# deadline mode: lower clamp (1-60000; clamped down to the hard deadline if it would exceed it)
ReinjectionDeadlineLowerBoundMs = 20
```

- `deadline` — insurance for bonded tunnels running [TCP boost](#tcp-boost). Most of the time it does nothing and costs nothing. When a link suddenly goes bad, data already sent on it must be recovered before in-order delivery lets anything behind it through — even data that already arrived via the healthy link — which in bad cases stalls transfers for up to a second; `deadline` resends the late data on the healthy link right away, shrinking that stall to a barely noticeable blip. Protects stream (TCP-lane) traffic only — with the hybrid lane disabled its effect is limited to control streams and a warning is logged. Protects TCP/stream traffic only — with the hybrid lane disabled its effect is limited to control streams and a warning is logged.
- `idle` — low-cost smoothing for interactive use (SSH, browsing): whenever the tunnel has nothing else to send, it uses that spare moment to send a copy of recent still-unconfirmed data over another link, shaving off occasional hiccups. No tuning needed.

The former `dgram` value was removed. To keep live UDP streams alive across a dropped link, use redundant mode, which covers client uploads (`[Multipath] Redundant = true`; see the [website guide](https://docs.mqvpn.org/guide/multipath#redundant-mode)); every link should be able to carry the stream on its own (recommended).

Per-path duplicated bytes are reported as `reinject_tx_bytes` in the control
API `get_status` response.

<a id="hybrid-mode-tcp-lane"></a>
## TCP boost

TCP boost carries TCP over its own lane, so even a single TCP connection uses every path. The apps show it under this name. In config files it is the `[Hybrid]` section, and the design is called hybrid mode: TCP goes over a stream lane and everything else over datagrams.

It optionally terminates inner TCP connections locally (embedded lwIP) and relays them over a dedicated HTTP/3 request stream instead of the datagram CONNECT-IP path — trades small per-flow overhead for multipath TCP aggregation (see docs/report/ for measured numbers).

```
TUN packet
  │
  ▼
classifier (per packet: protocol + Tcp mode + tunnel-subnet carve-out)
  │
  ├─ TCP, Tcp=stream (or Tcp=auto with ≥2 active paths)
  │     └─▶ tcp lane (client-side lwIP) ─▶ HTTP/3 request stream ─▶ server egress connect()
  ├─ UDP (parseable)
  │     └─▶ datagram lane (existing reorder/STAMP path) ─▶ CONNECT-IP DATAGRAM
  └─ everything else (incl. TCP under Tcp=raw, or Tcp=auto with <2 active paths)
        └─▶ raw lane (existing, unchanged) ─▶ CONNECT-IP DATAGRAM
```

```ini
[Hybrid]
Enabled = true
# stream | raw | auto (per-flow: TCP lane once >=2 paths are active)
Tcp = auto
# concurrent TCP-lane flow cap (client, up to 4096) / per-session cap (server)
TcpMaxFlows = 256
# server: punch a hole through the default-deny egress ACL
EgressAllow = 10.0.5.0/24
```

Disabled by default; existing users see no behavior change. See
[Configuration → `[Hybrid]`](website/guide/configuration.md#hybrid)
for the full config key reference, and
[Control API §5.4](docs/control-api.md#54-get_stats) for runtime counters.

## systemd

The `mqvpn-server` deb and `install.sh` generate the server config for you. To set up the server by hand instead:

```bash
# Server
sudo cp /etc/mqvpn/server.conf.example /etc/mqvpn/server.conf
sudo vi /etc/mqvpn/server.conf   # edit cert/key paths, auth key, etc.
sudo systemctl enable --now mqvpn-server

# Client (template — instance name maps to config file)
sudo cp /etc/mqvpn/client.conf.example /etc/mqvpn/client-home.conf
sudo vi /etc/mqvpn/client-home.conf   # edit server address, auth key, etc.
sudo systemctl enable --now mqvpn-client@home
```

## Control API

A running server can be managed at runtime over a TCP port using newline-delimited JSON.

Control API: see [docs/control-api.md](docs/control-api.md) for the full wire-protocol reference (all 8 commands, request/response schemas, error strings).

### Enable

The control API is **disabled by default**. Enable it via any of the following:

#### From `install.sh`

```bash
sudo bash install.sh --enable-control            # port 9090
sudo bash install.sh --enable-control 9091
```

#### From INI (`/etc/mqvpn/server.conf`)

```ini
[Control]
Listen = 127.0.0.1:9090
```

#### From JSON (`/etc/mqvpn/server.json`)

```json
{
  "control_listen": "127.0.0.1:9090"
}
```

#### From CLI (per-field override of the config file)

```bash
sudo mqvpn --mode server ... --control-port 9090

# Bind to a specific address (default: 127.0.0.1)
sudo mqvpn --mode server ... --control-port 9090 --control-addr 127.0.0.1
```

> **Security:** bind only to `127.0.0.1` (the default) unless the port is protected by a firewall or network policy. The control API has no authentication.

### Commands

#### Add a user

```bash
echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' | nc 127.0.0.1 9090
```
```json
{"ok":true}
```

To give the user a fixed VPN address, add `"ip"` (it must be inside the server's VPN subnet):

```bash
echo '{"cmd":"add_user","name":"carol","key":"carol-secret","ip":"10.0.0.10"}' | nc 127.0.0.1 9090
```

If you leave out `ip` for a user that already has a fixed address, the address is kept and only the key changes.

Calling `add_user` with an existing name updates the key in place.

#### Remove a user

```bash
echo '{"cmd":"remove_user","name":"carol"}' | nc 127.0.0.1 9090
```
```json
{"ok":true}
```

#### List users

```bash
echo '{"cmd":"list_users"}' | nc 127.0.0.1 9090
```
```json
{"ok":true,"users":["alice","bob"]}
```

#### Get stats

```bash
echo '{"cmd":"get_stats"}' | nc 127.0.0.1 9090
```
```json
{"ok":true,"n_clients":2,"bytes_tx":983040,"bytes_rx":458752}
```

#### Error response

```json
{"ok":false,"error":"user not found"}
```

### From code (Python example)

```python
import socket, json

def ctrl(port, cmd):
    with socket.create_connection(("127.0.0.1", port)) as s:
        s.sendall((json.dumps(cmd) + "\n").encode())
        return json.loads(s.makefile().readline())

ctrl(9090, {"cmd": "add_user",    "name": "dave", "key": "dave-secret"})
ctrl(9090, {"cmd": "remove_user", "name": "dave"})
print(ctrl(9090, {"cmd": "list_users"}))   # {'ok': True, 'users': ['alice', 'bob']}
print(ctrl(9090, {"cmd": "get_stats"}))    # {'ok': True, 'n_clients': 1, ...}
```

## Benchmarks

Asymmetric dual-path (300M/10ms + 80M/30ms) via network namespaces. Full report: [`docs/benchmarks_netns.md`](docs/benchmarks_netns.md)

| Test | Result |
|------|--------|
| Failover | **0 downtime** |
| Bandwidth aggregation (WLB, 16 streams) | **319 Mbps** (84% of 380 Mbps theoretical) |
| WLB vs MinRTT | WLB **+21%** |

### Hybrid TCP-lane (v0.9.0)

Symmetric 2×100 Mbit / 25 ms, TCP uplink, `iperf3 -P {1,2,4,8,16}`, 3 reps. The hybrid TCP **stream lane** terminates TCP at the client and relays it in-order over a QUIC STREAM, so even a single flow aggregates both paths — where raw multipath (datagram tunneling) makes one flow back off on cross-path reorder. Hybrid ON reaches **~187 Mbps** (≈93 % of the 200 Mbps aggregate) at *every* stream count:

| WLB, streams (`-P`) | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|
| hybrid OFF (raw) | 96 | 177 | 167 | 177 | 178 |
| hybrid ON (lane) | **187** | 186 | 188 | 188 | 188 |
| gain | **+95 %** | +5 % | +12 % | +6 % | +6 % |

Charts: [MinRTT](bench_results/hybrid_mode/hybrid_mode_minrtt_1783350878.png) · [WLB](bench_results/hybrid_mode/hybrid_mode_wlb_1783350878.png) — bench: [`benchmarks/bench_hybrid_scheduler.sh`](benchmarks/bench_hybrid_scheduler.sh) · data: [`bench_results/hybrid_mode/`](bench_results/hybrid_mode/)

**Asymmetric paths** — same bench on the asymmetric pair (A = 300 Mbit / 10 ms + B = 80 Mbit / 30 ms, 380 Mbps aggregate). Hybrid ON saturates the aggregate (**350–356 Mbps** ≈ 93 % at `-P ≥ 2`) here too, while raw multipath never fully recovers: the cross-path reorder penalty (20 ms vs 60 ms RTT legs) caps it at 330 Mbps even at 16 streams — so unlike the symmetric case, raw multipath needs many parallel streams to close the gap:

| WLB, streams (`-P`) | 1 | 2 | 4 | 8 | 16 |
|---|---|---|---|---|---|
| hybrid OFF (raw) | 261 | 271 | 314 | 317 | 330 |
| hybrid ON (lane) | **327** | 350 | 354 | 356 | 354 |
| gain | **+26 %** | +29 % | +13 % | +12 % | +7 % |

Charts: [MinRTT](bench_results/hybrid_mode/hybrid_mode_asym_minrtt_1785306660.png) · [WLB](bench_results/hybrid_mode/hybrid_mode_asym_wlb_1785306660.png) — data: [`bench_results/hybrid_mode/`](bench_results/hybrid_mode/)

### SRT live streaming

SRT contribution feeds over mqvpn, netns-emulated impaired links, mqvpn defaults (WLB, BBRv2) + SRT `lossmaxttl=32`. The starved-uplinks comparison video is shown at the top of this page; per-scenario results:

| Scenario | Direct (single link) | mqvpn (2-path) |
|---|---|---|
| Starved uplinks (8 Mbps FHD over 2 × 6 Mbit) | VMAF 8.6, 1.2 s frozen | VMAF **87.7**, 0 s frozen |
| Exceeds any single link (120 Mbps over 2 × 100 Mbit) | 31.5 % stream loss | **0.06 %** stream loss |
| Dual cellular (42 Mbps over 40 + 30 Mbit lossy links) | 20–40 % stream loss | **0.9 %** stream loss |

Full report: [`bench_results/srt/REPORT.md`](bench_results/srt/REPORT.md) — data & comparison videos: [`bench_results/srt/`](bench_results/srt/) — bench: [`scripts/benchmark_srt.sh`](scripts/benchmark_srt.sh)

### RTMP live streaming

RTMP runs over a single TCP connection and cannot bond links by itself (commercial bonding products work around this with proprietary protocols and cloud-side conversion). Through mqvpn's [TCP boost](#tcp-boost) it bonds transparently — the encoder and the streaming service stay unmodified. Below, one of two bonded links is cut for 30 seconds mid-stream: direct (left) stops for ~33 s, mqvpn (right) never stops:

https://github.com/user-attachments/assets/04d3b4f9-be82-4a85-857d-474e503bfa94

| Scenario | Direct (single link) | mqvpn (2-path) |
|---|---|---|
| Two weak uplinks (8 Mbps over 2 × 6 Mbit) | capped at 5.7 Mbps, drifts behind live | **7.8 Mbps, stays live** |
| Bursty mobile-style loss | repeated disconnects, barely delivers | **stable, no disconnects** |
| One link cut for 30 s | stream drops until the link returns | **keeps streaming** |

Full report with all numbers: [`docs/report/2026-08-11-rtmp-direct-vs-mqvpn-bonding-en.md`](docs/report/2026-08-11-rtmp-direct-vs-mqvpn-bonding-en.md) — data & videos: [`bench_results/rtmp/`](bench_results/rtmp/) — bench: [`scripts/benchmark_rtmp.sh`](scripts/benchmark_rtmp.sh)

## Architecture

```
+-----------------+                          +-----------------+
|   Application   |                          |    Internet     |
+-----------------+                          +-----------------+
|   TUN (mqvpn0)  |                          |   TUN (mqvpn0)  |
+-----------------+                          +-----------------+
|  MASQUE         |    HTTP Datagrams        |  MASQUE         |
|  CONNECT-IP     |<--(Context IDs 0, 2, 4)->|  CONNECT-IP     |
+-----------------+                          +-----------------+
|  Multipath QUIC |<-- Path A -------------->|  Multipath QUIC |
|                 |<-- Path B -------------->|                 |
+-----------------+                          +-----------------+
|  UDP (eth0/wlan)|                          |   UDP (eth0)    |
+-----------------+                          +-----------------+
     Client                                      Server
```

Context IDs on the datagrams (RFC 9484):

| ID | Carries | Used when |
|---|---|---|
| 0 | An IP packet | Always |
| 2 | An IP packet with a sequence number in front, for the [reorder buffer](#reorder-buffer-datagram-lane) | Both ends turned the reorder buffer on |
| 4 | A redundant-mode copy with a sequence number in front, so the server can drop the duplicates | Client to server only, when both ends support redundant-mode dedup |

With [TCP boost](#tcp-boost), TCP does not travel in these datagrams: it goes over HTTP/3 request streams.

## Building

Requirements: Linux, CMake 3.22+, GCC/Clang (C11), libevent 2.x

```bash
git clone --recurse-submodules https://github.com/mqvpn/mqvpn.git
cd mqvpn
# Debian/Ubuntu: install the build dependencies (packaging/build-deps.control)
sudo apt-get satisfy "$(sed -n 's/^Build-Depends: *//p' packaging/build-deps.control)"
# or, with devscripts and equivs installed:
#   sudo mk-build-deps --install --remove packaging/build-deps.control
./build.sh            # builds BoringSSL, xquic, and mqvpn
./build.sh --clean    # full rebuild
```

<details>
<summary>Manual build steps</summary>

```bash
# 1. Build BoringSSL
# CMAKE_BUILD_TYPE is required — BoringSSL has no default build type, and
# omitting it produces an unoptimized library (~21% less VPN throughput).
cd third_party/xquic/third_party/boringssl
mkdir -p build && cd build
cmake -DBUILD_SHARED_LIBS=0 -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_FLAGS="-fPIC" -DCMAKE_CXX_FLAGS="-fPIC" ..
make -j$(nproc) ssl crypto
cd ../../../../..

# 2. Build xquic
cd third_party/xquic
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release -DSSL_TYPE=boringssl \
      -DSSL_PATH=../third_party/boringssl \
      -DXQC_ENABLE_BBR2=ON \
      -DXQC_ENABLE_FEC=ON \
      -DXQC_ENABLE_XOR=ON ..
make -j$(nproc)
cd ../../..

# 3. Build mqvpn
mkdir -p build && cd build
cmake -DCMAKE_BUILD_TYPE=Release \
      -DXQUIC_BUILD_DIR=../third_party/xquic/build ..
make -j$(nproc)
```

</details>

### Building against libmqvpn (Debian and Ubuntu)

The `mqvpn-dev` deb has the headers and the `libmqvpn.so` link. Install it together with the `mqvpn` deb of the same version:

```bash
sudo apt install ./mqvpn_VERSION_ARCH.deb ./mqvpn-dev_VERSION_ARCH.deb
cc -o app app.c -lmqvpn
```

No deb has the static `libmqvpn.a`. To link statically, build from source.

### Android SDK

```bash
scripts/build_android.sh --abi arm64-v8a    # cross-compile C libs
cd android && ./gradlew assembleDebug       # build SDK + demo app
```

<details>
<summary>Module structure</summary>

```
android/
├── sdk-native/    # JNI bridge → libmqvpn_jni.so
├── sdk-runtime/   # MqvpnPoller (tick-loop)
├── sdk-network/   # NetworkMonitor, PathBinder
├── sdk-core/      # MqvpnVpnService, MqvpnManager, TunnelBridge
└── app/           # Demo app (Jetpack Compose)
```
</details>

## Testing

```bash
cd build && ctest --output-on-failure       # C library unit tests
sudo scripts/ci_e2e/run_test.sh             # E2E (netns, requires root)
sudo scripts/run_multipath_test.sh          # multipath failover
cd android && ./gradlew test                # Android SDK unit tests
```

## Usage

```
mqvpn [--config PATH] --mode client|server [options]

  --server IP:PORT       Server address (client)
  --connect LINK         Connect with an mqvpn:// link (client)
  --pin PIN              Server public-key pin (client)
  --show-link            Print a connection link and QR code, then exit (server)
  --host ADDR[:PORT]     Address clients use to reach this server (with --show-link)
  --link-user NAME       Put this user's key in the link (with --show-link)
  --path IFACE           Multipath interface (repeatable)
  --backup-path IFACE    Backup interface for --scheduler failover (repeatable)
  --auth-key KEY         PSK authentication
  --user NAME:KEY[:IP]   Add server user credential; IP fixes the user's VPN address (repeatable)
  --dns ADDR             DNS server IP address (repeatable)
  --insecure             Accept untrusted certs (testing only)
  --listen BIND:PORT     Listen address (server, default: 0.0.0.0:443)
  --subnet CIDR          Client IPv4 pool (server)
  --subnet6 CIDR         Client IPv6 pool (server)
  --scheduler minrtt|wlb|wlb_udp_pin|failover|backup_fec
                         Multipath scheduler (default: wlb)
  --cc bbr2|bbr|cubic|none
                         Congestion control algorithm (default: bbr2)
  --control-port PORT    TCP port for JSON control API (server)
  --control-addr ADDR    Bind address for control API (default: 127.0.0.1)
  --genkey               Generate PSK and exit
  --help                 Show all options
```

## Roadmap

- [x] v0.1.0 — TLS verification, WLB scheduler, multi-client, PSK auth, DNS, config file
- [x] v0.2.0 — Reconnection, kill switch, IPv6, ICMP PTB, systemd service
- [x] v0.3.0 — libmqvpn (sans-I/O), Android Kotlin SDK, network detection
- [x] Per-client token auth
- [x] resolvectl DNS support (with resolv.conf fallback)
- [x] v0.4.0 — Experimental backup_fec scheduler, Windows client, server control API support
- [x] Performance: GSO/GRO, sendmmsg, TUN offload
- [ ] Android: read the TUN in native code, as the UDP sockets already are
- [ ] Site router use (the client as the gateway for a whole LAN): fixes from a production deployment ([#434](https://github.com/mqvpn/mqvpn/issues/434)), LAN prefixes routed behind a client without NAT ([#327](https://github.com/mqvpn/mqvpn/issues/327))
- [ ] Dropping duplicate packets at the tunnel ([#519](https://github.com/mqvpn/mqvpn/issues/519))
- [ ] Hole punching for a server behind NAT ([#516](https://github.com/mqvpn/mqvpn/issues/516))
- [ ] HTTP/2 over TCP fallback where UDP is blocked ([#374](https://github.com/mqvpn/mqvpn/issues/374))
- [ ] Link-layer and L4S ECN hints to cut latency spikes ([#535](https://github.com/mqvpn/mqvpn/issues/535))
- [ ] Evaluation: reorder buffer with TCP ([#481](https://github.com/mqvpn/mqvpn/issues/481))
- [ ] Evaluation: no congestion control on a single path ([#99](https://github.com/mqvpn/mqvpn/issues/99))
- [ ] Interop testing: mqvpn against other CONNECT-IP implementations (masque-go, Google QUICHE), and multipath against picoquic and noq

## Protocol Standards
mqvpn is designed to comply with the following RFCs as much as possible.

| Protocol | Spec |
|----------|------|
| MASQUE CONNECT-IP | [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484) |
| HTTP Datagrams | [RFC 9297](https://www.rfc-editor.org/rfc/rfc9297) |
| QUIC Datagrams | [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221) |
| Multipath QUIC | [RFC 10069](https://datatracker.ietf.org/doc/rfc10069/) |
| HTTP/3 | [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114) |

## Community

Welcome to join the [mqvpn community on Discord](https://discord.gg/5rsqnZfBqu) to ask questions, discuss use cases, share feedback, and contribute to the project. Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

mqvpn is licensed under the Apache License 2.0 and is provided **"AS IS"**, without warranties or conditions of any kind.

Use of mqvpn is at your own risk. Users are solely responsible for validating its suitability, security, and operational safety, especially in production or commercial environments.

## Commercial Support

If you need commercial support, integration consulting, managed deployments, or SLA inquiries, contact contact@mp0rta.dev.

You can also contact me via Discord.


## License

Apache-2.0

Copyright (c) 2026 mp0rta

The "mqvpn" name and logo are not covered by the license — see
[TRADEMARK.md](TRADEMARK.md).

## Acknowledgments

- [XQUIC](https://github.com/alibaba/xquic) by Alibaba
- IETF QUIC and MASQUE working groups
