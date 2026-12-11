# Configuration

mqvpn supports both INI and JSON config files. If the file content starts with `{`, it is parsed as JSON; otherwise as INI. CLI arguments override config values.

UTF-8 files with or without a BOM and Windows (CRLF) line endings are supported.
Files containing a NUL byte are rejected. INI section and key names are
case-insensitive. A malformed section header produces a warning; its keys are
ignored until the next valid section header. On/off keys take `true` or
`false` (any case; JSON uses `true`/`false` without quotes); any other value,
such as `on`, `yes` or `1`, is an error and mqvpn does not start.

## INI Format

### Server

```ini
# /etc/mqvpn/server.conf
[Interface]
Listen = 0.0.0.0:443
Subnet = 10.0.0.0/24
Subnet6 = 2001:db8:1::/112
# MTU = 1280

[TLS]
Cert = /etc/mqvpn/server.crt
Key = /etc/mqvpn/server.key

[Auth]
Key = mPyVpoQWcp/5gr404xvS19aRC03o0XS2mrb2tZJ1Ii4=
User = alice:<ALICE_PSK>
User = bob:<BOB_PSK>

[Multipath]
Scheduler = wlb
AllowClientScheduler = true
# Congestion control (bbr2|bbr|cubic|none)
# CC = bbr2

[Hybrid]
Enabled = true

[Reorder]
Enabled = true
```

When you use a CA-issued certificate, `Cert` (`cert_file` in JSON) must contain
the full chain: the server certificate followed by its intermediates (for Let's
Encrypt, `fullchain.pem`, not `cert.pem`). Clients verify the chain exactly as
the server presents it and do not fetch missing intermediates, so a leaf-only
file fails verification on any client that does not already trust the
intermediate.

### Client

```ini
# /etc/mqvpn/client.conf
[Server]
Address = 203.0.113.1:443
# TLS SNI / cert verify name (default: use Address host)
# ServerName = vpn.example.com

[Auth]
Key = mPyVpoQWcp/5gr404xvS19aRC03o0XS2mrb2tZJ1Ii4=

[Interface]
TunName = mqvpn0
DNS = 1.1.1.1, 8.8.8.8
LogLevel = info
# MTU = 1280

[Multipath]
Scheduler = wlb
# Override the server's scheduler with Scheduler above for this client's downloads
# (needs AllowClientScheduler = true on the server):
# RequestServerScheduler = true
# Congestion control (bbr2|bbr|cubic|none)
# CC = bbr2
Path = eth0
Path = wlan0

# [Hybrid]                      # opt in to carry inner TCP over QUIC streams; see the [Hybrid] section
# Enabled = true

# [Reorder]                     # opt in for bulk inner QUIC; see the [Reorder] section
# Enabled = true
```

## JSON Format

JSON config is useful for structured management and automation tooling.
The file must be strict JSON (RFC 8259): no comments, no trailing commas, and keys and strings in double quotes.

### Server

```json
{
  "mode": "server",
  "listen": "0.0.0.0:443",
  "tun_name": "mqvpn0",
  "log_level": "info",
  "subnet": "10.0.0.0/24",
  "subnet6": "2001:db8:1::/112",
  "cert_file": "/etc/mqvpn/server.crt",
  "key_file": "/etc/mqvpn/server.key",
  "auth_key": "<YOUR_PSK_HERE>",
  "users": [
    { "name": "alice", "key": "<ALICE_PSK>" },
    { "name": "bob", "key": "<BOB_PSK>" }
  ],
  "max_clients": 64,
  "scheduler": "wlb",
  "allow_client_scheduler": true,
  "cc": "bbr2",
  "hybrid": { "enabled": true },
  "reorder": { "enabled": true }
}
```

`cert_file` takes the full chain as well (see the note under the INI server example).

### Client

```json
{
  "mode": "client",
  "server_addr": "203.0.113.1:443",
  "tls_server_name": "vpn.example.com",
  "tun_name": "mqvpn0",
  "log_level": "info",
  "auth_key": "<YOUR_PSK_HERE>",
  "insecure": false,
  "dns": ["1.1.1.1", "8.8.8.8"],
  "kill_switch": false,
  "reconnect": true,
  "reconnect_interval": 5,
  "scheduler": "wlb",
  "cc": "bbr2",
  "paths": ["eth0", "wlan0"]
}
```

The `[Interface]` and `[Multipath]` keys these examples leave out are also
top-level keys in JSON: `mtu` (`MTU`), `path_mtu` (`PathMTU`), `pmtud`
(`PMTUD`), `manage_routes` (`ManageRoutes`), `init_max_path_id`
(`InitMaxPathId`), `bbr2_fast_convergence` (`Bbr2FastConvergence`),
`bbr2_rttvar_compensation` (`Bbr2RttvarCompensation`), `reinjection`
(`Reinjection`), `reinjection_srtt_factor_pct` (`ReinjectionSrttFactorPct`),
`reinjection_hard_deadline_ms` (`ReinjectionHardDeadlineMs`),
`reinjection_deadline_lower_bound_ms` (`ReinjectionDeadlineLowerBoundMs`),
`redundant` (`Redundant`), `redundant_ports` (`RedundantPorts`) and
`redundant_dedup` (`RedundantDedup`).

## Multi-User Authentication

The server can authenticate multiple users, each with their own PSK. In JSON config, add a `users` array where each entry is either an object (`{"name":"alice","key":"..."}`) or a shorthand string (`"alice:key"`). In INI config, use repeatable `User = NAME:KEY` lines in the `[Auth]` section. You can also use the [Control API](#control-api) to manage users at runtime.

Config usernames can be at most 63 bytes. Longer names are rejected instead of
shortened: INI skips the entry with a warning; JSON and `--user` return an error.

When both `auth_key` (global key) and `users` are set, clients can authenticate with either. To restrict access to named users only, remove `auth_key` from the config.

To give a user the same VPN address every time, add the address: `User = alice:KEY:10.0.0.10` (INI), `"ip": "10.0.0.10"` in the user's object or `"alice:KEY:10.0.0.10"` (JSON), or `--user alice:KEY:10.0.0.10`. The address must be inside `Subnet` and not the server's own address (the first one); two users cannot share one. Nobody else gets that address, even while the user is offline. If the user connects again while an old connection is still open, the new connection gets the address and the old one is closed. If the user also has an IPv6 address, it stays the same too. The server refuses to start if a fixed address is not a valid address inside `Subnet`, is the server's own address, or is given to two users. Give a fixed address to a user that connects from one device at a time: if two devices use the same user, they take the address from each other. Added in v0.21.0.

In the `NAME:KEY:IP` form, `:` separates the three parts, and spaces around each part are ignored. The text after the second `:` must be a valid IPv4 address. Anything else, such as `10.0.0.999` or `10.0.0.10/24`, is an error and the server does not start. A key therefore cannot contain `:` in this form. To use such a key, write the user as a JSON object (`{"name":"alice","key":"a:b"}`).

Removing a user via the Control API also disconnects any active sessions authenticated with that username.

::: warning Monitoring requires per-user keys
Sharing a single `auth_key` across multiple clients works for the VPN data plane, but the Control API and the Prometheus exporter identify clients by their `user` label. Sessions authenticated with the global `auth_key` are reported as `user="(global)"`, so multiple clients collide on the same label and the Prometheus scrape is dropped. For multi-client monitoring give each client its own entry under `users` (or register them at runtime via `add_user`).
:::

## Running with Config Files

```bash
sudo mqvpn --config /etc/mqvpn/server.conf
sudo mqvpn --config /etc/mqvpn/server.json
```

## Config Reference

### `[Server]` (client only)

| Key | Description | Default |
|-----|-------------|---------|
| `Address` | Server address (`HOST:PORT`, e.g. `[2001:db8::1]:443` for IPv6) | Required |
| `ServerName` | TLS SNI and certificate verification name. Use when connecting by IP but verifying against a domain certificate | Address host |
| `Insecure` | Skip TLS certificate verification (self-signed test setups only). With `false` the certificate is verified against the system store (`/etc/ssl`; override with `SSL_CERT_FILE` / `SSL_CERT_DIR`); on Linux/macOS (and on Windows with a custom trust path), when connecting by IP address set `ServerName` to the certificate's DNS name; with the Windows certificate store an IP literal matches an `iPAddress` SAN directly. On Windows the certificate is verified against the Windows certificate stores; if `SSL_CERT_FILE` (a PEM bundle) or `SSL_CERT_DIR` (a hashed certificate directory) is set, that custom trust path is used instead, as on Linux. On Android the certificate is verified against the device's CA store and the app's network security config; `tlsServerName` (the SDK counterpart of `ServerName`) is the name it must match, and it must be a bare host name or IP literal (no brackets). | `false` |
| `Pin` | The fingerprint of the server's public key (the "pin"). When set, the client trusts only a server that holds that key, and does not check the certificate's name, expiry or issuer. It is the value carried in the link that `mqvpn --show-link` prints on the server. 43 characters; a malformed value stops the client from starting. It cannot be combined with `Insecure = true`: mqvpn refuses to start if both are set (with `--connect`, the link decides and the file's `Pin` and `Insecure` are not used). JSON key: `pin`. | None |

### `[Interface]`

| Key | Description | Default |
|-----|-------------|---------|
| `Listen` | Listen address (`HOST:PORT`, server only) | `0.0.0.0:443` |
| `Subnet` | Client IPv4 pool (server only) | `10.0.0.0/24` |
| `Subnet6` | Client IPv6 pool (server only). Each client gets the same position in it as in `Subnet`, so it must have room for as many addresses: a prefix length of `/120` or shorter for a `/24`. | — |
| `TunName` | TUN device name. On Windows a name containing `"` is refused | `mqvpn0` |
| `DNS` | DNS servers, as IPv4 or IPv6 addresses (comma-separated). With a host name, the client does not start | — |
| `LogLevel` | Log level (`debug`, `info`, `warn`, `error`) | `info` |
| `KillSwitch` | Block traffic outside the VPN tunnel (client only). Also stops applications that bind to a specific network adapter from bypassing the tunnel. It covers IPv6 even when the tunnel carries only IPv4. On Linux the block starts before the first connection and lasts until the client exits, so it also holds while the client is connecting or reconnecting. On macOS and Windows it starts with the first connection and holds while the client is reconnecting. It blocks only this computer's own outgoing traffic, not traffic it passes on for other devices, so it is not meant for a router. For as long as the client runs, the computer also stops answering connections from its own network, such as SSH from the LAN. If another program rewrites the firewall (for example a firewall reload), the block is gone until the client next connects or reconnects. With `[ClientManagement] Persistent`, the block ends with each connection and nothing is blocked while the client is not connected. The Linux client needs both `iptables` and `ip6tables` and does not start if it cannot set up the block (`ip6tables` is not needed on a system whose kernel has no IPv6 support). | `false` |
| `Reconnect` | Enable automatic reconnection (client only) | `true` |
| `ReconnectInterval` | Seconds between reconnection attempts | `5` |
| `ManageRoutes` | Manage the host routing table (VPN routes and server pin route). Set to `false` (or pass `--no-manage-routes`) to handle routing yourself. Routing alone does not stop applications that bind their sockets to a specific adapter — see the note below. | `true` |
| `MTU` | TUN MTU (1280–9000). Client: cap — if the negotiated MTU is lower, the negotiated value is used. Server: sets the TUN MTU directly. | auto (client ~1382 negotiated, server 1382) |
| `PathMTU` | Largest IP packet the network between client and server carries without fragmenting (1280–9000). mqvpn sizes its QUIC packets to fit, assuming an IPv6 header so the value is safe for IPv4 too. Each end tells the other a value below 1500, so a client's smaller value also limits what the server sends it. See [Using a larger tunnel MTU](#using-a-larger-tunnel-mtu). | `0` (1400-byte packets) |
| `PMTUD` | Discover the path MTU instead of trusting a fixed size. Packets start small and grow while larger probes get through; `PathMTU`, when set, is the upper limit. Both ends must enable it. See [Discovering the path MTU](#discovering-the-path-mtu). | `false` |

> **Note: route management does not cover interface-bound applications**
>
> mqvpn adds a split default route (`0.0.0.0/1` + `128.0.0.0/1`) instead of replacing the system default route, so the original default route stays in place. Applications that pick a network adapter by looking up the *system default route* — rather than the route to the destination — keep using the physical adapter and bypass the tunnel. Tailscale on Windows does this for its own sockets.
>
> This is independent of `ManageRoutes`. To stop such applications, set `KillSwitch = true`. Note that they are then **blocked outright rather than routed through the tunnel**.

### `[TLS]` (server only)

| Key | Description | Default |
|-----|-------------|---------|
| `Cert` | TLS certificate path (PEM) | Required |
| `Key` | TLS private key path (PEM) | Required |

### `[Auth]`

| Key | Description | Default |
|-----|-------------|---------|
| `Key` | Pre-shared key (base64, generate with `mqvpn --genkey`) | Required unless `User` is set |
| `User` | Per-user PSK in `NAME:KEY` or `NAME:KEY:IP` format (repeatable). IP gives the user a fixed VPN address. | — |
| `MaxClients` | Maximum concurrent clients (server only), from `1` to `254`. Another value gives a warning and the default is used. `Subnet` also limits it: a /24 has addresses for 253 clients. | `64` |

In JSON, use `auth_key` on both client and server (as in the examples above).

### `[Multipath]`

| Key | Description | Default |
|-----|-------------|---------|
| `Scheduler` | Scheduler algorithm (`minrtt`, `wlb`, `wlb_udp_pin`, `failover`, or `backup_fec`) | `wlb` |
| `AllowClientScheduler` | Server only (`allow_client_scheduler` in JSON, or pass `--allow-client-scheduler`). When `true`, a client that asks for a scheduler gets it for its own connection's download direction; other clients keep the server's `Scheduler`. The request is not applied, and the connection keeps the scheduler it already has (at first, the server's `Scheduler`), when the client asks for `backup_fec`, when the server's `Scheduler` is `backup_fec`, when the same connection already changed its scheduler once, or when the connection already uses more than one path. | `false` |
| `RequestServerScheduler` | Client only (`request_server_scheduler` in JSON, or pass `--request-server-scheduler`). When `true`, the client asks the server to use this client's `Scheduler` for its download direction too. Setting `Scheduler` alone still affects only the upload direction, as before. Takes effect only on servers with `AllowClientScheduler = true`. | `false` |
| `CC` | Congestion control algorithm (`bbr2`, `bbr`, `cubic`, or `none`) | `bbr2` |
| `Path` | Network interface to bind (repeatable) | Default interface on Linux; required on Windows |
| `BackupPath` | Client only (`backup_paths` in JSON, or pass `--backup-path`). Like `Path`, for a backup path: with `Scheduler = failover` it carries traffic only while no `Path` works. With no `BackupPath`, every path after the first is a backup. See [Failover](./multipath#failover). | none |
| `InitMaxPathId` | Initial number of path IDs the connection may use over its lifetime (IDs 0–N; each new path, including a re-added one, uses a fresh ID; the server grants more as needed, up to 128). `1`–`128`; unset or `0` uses `8` | `0` |
| `Bbr2FastConvergence` | With `CC = bbr2`, enables xquic's BBRv2 fast-convergence extension, which lets the bandwidth estimate drop sooner when the round-trip time rises by more than a quarter from one round trip to the next, and probes for more bandwidth every 5 to 8 round trips instead of every 2 to 3 seconds. `false` gives standard BBRv2 behaviour. Ignored for other `CC` values. | `true` |
| `Bbr2RttvarCompensation` | With `CC = bbr2`, enables xquic's BBRv2 extension that allows more data in flight (sent but not yet acknowledged) when the round-trip time varies. `false` gives the standard BBRv2 limit on data in flight. Ignored for other `CC` values. | `true` |
| `Reinjection` | Speculative duplication mode (`off`, `deadline`, or `idle`). `dgram` is no longer supported; a config file that sets it gets a warning and runs with `off`. Use redundant mode (`Redundant = true`) to duplicate packets. | `off` |
| `ReinjectionSrttFactorPct` | `deadline` mode: duplicate unacked packets older than factor × min_srtt, in percent (`100`–`1000`) | `110` |
| `ReinjectionHardDeadlineMs` | `deadline` mode: upper clamp on the duplication deadline (`1`–`60000`) | `500` |
| `ReinjectionDeadlineLowerBoundMs` | `deadline` mode: lower clamp; values above the hard deadline are clamped down to it (`1`–`60000`) | `20` |
| `Redundant` | Client only. When `true`, copies of outgoing UDP packets are sent over more than one path at once, which helps live streams keep going when a path drops. That traffic uses up to twice the data with two paths, three times with three. Every connection should be fast enough to carry that traffic on its own (recommended); if your connections are often slower, leave it off. See [Redundant mode](./multipath#redundant-mode). | `false` |
| `RedundantPorts` | Client only. Comma-separated destination ports (at most 16 entries) to duplicate when `Redundant = true`; empty duplicates all UDP. With `Redundant = true`, an invalid list stops the client at startup. | empty |
| `RedundantDedup` | With `Redundant = true`, the server forwards only the first copy of each packet. Needs this version on both ends; otherwise copies reach the application as before. Set `false` on either end to let copies through. | `true` |

A server of this version tells each connected client which scheduler it uses for that client, even when `AllowClientScheduler` is `false`. A client that sets `RequestServerScheduler` logs `server scheduler: <name> (requested <name>)` after it connects.

See [Multipath](./multipath) for scheduler details and
[Reinjection](./multipath#reinjection-speculative-duplication) for per-mode guidance.

> `backup_fec` is experimental and requires both peers to run mqvpn ≥ 0.4.0
> with FEC build enabled (`-DXQC_ENABLE_FEC=ON -DXQC_ENABLE_XOR=ON`).
> See [Multipath](./multipath#backup-fec-experimental).

> `CC = none` (no congestion control) requires xquic built with `-DXQC_ENABLE_UNLIMITED=ON`.

### `[Reorder]`

A flow-aware reorder buffer for inner UDP traffic. It targets a single inner connection (e.g. inner QUIC) that is itself spread across multiple paths by mqvpn's multipath aggregation: by holding briefly out-of-order datagrams and delivering them in order, it reduces the reordering the inner endpoint sees. Disabled by default (`Enabled = false`); when off the section has no effect and packets are forwarded unchanged. It only takes effect when both the server and the client set `Enabled = true`; the client log then shows `peer advertised mqvpn-reorder`. Both ends must also run a version that uses the same Reorder format; when they differ, the tunnel still works, without reordering.

> **Scope:** the reorder buffer applies to **inner UDP flows only. Inner TCP is not handled by the reorder buffer.** For inner TCP, enable TCP boost ([`[Hybrid]`](#hybrid) below) instead — the QUIC stream layer restores ordering.

| Key | Description | Default |
|-----|-------------|---------|
| `Enabled` | Master switch (`true` / `false`) | `false` |
| `MaxWaitMs` | How long to hold a gap before skipping the missing datagram (ms) | `30` |
| `CapPackets` | Max buffered datagrams per flow (power of two). It must cover the flow's packets per second multiplied by how long a missing datagram is waited for (up to twice `MaxWaitMs`): 10,000 packets per second with `MaxWaitMs = 60` needs more than 1,200, so 2048. `MaxBytesPerFlow` must hold that many datagrams too: the default holds about 1,100 full-size ones, so raise it together with `CapPackets`. When either is too small, the receiver gives up waiting early and datagrams that arrive late are lost. In `get_reorder_stats`, `too_late_drop_count` counts those losses; `window_slide_count` counts datagrams that arrived beyond the window and `gap_overflow_count` counts waits ended by a full buffer. A jump in `window_slide_count` after a link outage is normal; steady growth under load together with `too_late_drop_count` means the buffer is too small | `1024` |
| `MaxBytesPerFlow` | Max buffered bytes per flow | `1572864` |
| `ClassifyWindow` | Datagrams observed to classify a flow's direction (`0` disables ACK-direction demotion) | `64` |
| `AckDemoteMaxLarge` | Large-packet count at or below which a flow is judged ACK-direction | `3` |
| `SmallPacketThreshold` | Inner payload bytes splitting small vs. large | `200` |
| `ResetMarkPackets` | FLOW_RESET marks emitted when a flow restarts | `8` |
| `ResetIdleGraceMs` | Honor a FLOW_RESET only after the flow has been idle this long (ms) | `10000` |
| `MaxFlows` | Max tracked flows | `65536` |
| `GlobalMaxBytes` | Shared buffer byte budget across all flows | `67108864` |
| `IngressIdleSec` | Receiver idle eviction timeout (must be `< EgressIdleSec`) | `30` |
| `EgressIdleSec` | Sender idle eviction timeout | `300` |

Demotion in the ACK direction is automatic: a flow that looks like an ACK/control stream (mostly small packets) is moved to pass-through so it is never delayed. This is internal behaviour, not a configurable knob — tune it indirectly via `ClassifyWindow` / `AckDemoteMaxLarge` / `SmallPacketThreshold`.

Reorder is a throughput-vs-latency trade-off — it helps bulk transfers but delays every flow it touches: `MaxWaitMs` is how long the receiver waits for a missing datagram before skipping it; a gap that opens while another is already being waited for is deferred to the next wait, so a hold is nominally at most twice `MaxWaitMs` (buffer-limit flushes can release a gap earlier, and because the deadline is checked periodically, a wait can run slightly past it). Datagrams that arrive in order are never delayed. Since one tunnel usually carries both kinds of traffic, per-port `[ReorderRule]` sections let you enable it where it helps (bulk inner QUIC) and pass latency-sensitive traffic through (DNS, NTP, real-time UDP). Unmatched UDP is pass-through by default, so you only need rules for the ports you want reordered:

```ini
[Reorder]
Enabled = true

[ReorderRule]          # bulk inner QUIC: reorder on
Proto = udp
Port = 443
Profile = fiber_lte

[ReorderRule]          # DNS: never add latency
Proto = udp
Port = 53
Profile = default_udp
```

The same works in JSON. The `reorder` object uses snake_case keys mapping 1:1 to the INI keys above, and `reorder_rules` is an array of `{proto, port, profile}` objects (each rule may also carry optional `max_wait_ms` / `cap_packets` overrides):

```json
{
  "reorder": {
    "enabled": true,
    "max_wait_ms": 30,
    "cap_packets": 1024,
    "max_bytes_per_flow": 1572864,
    "classify_window": 64,
    "ack_demote_max_large": 3,
    "small_packet_threshold": 200,
    "reset_mark_packets": 8,
    "reset_idle_grace_ms": 10000,
    "max_flows": 65536,
    "global_max_bytes": 67108864,
    "ingress_idle_sec": 30,
    "egress_idle_sec": 300
  },
  "reorder_rules": [
    { "proto": "udp", "port": 443, "profile": "cellular_bond" },
    { "proto": "udp", "port": 4500, "profile": "fiber_lte", "max_wait_ms": 50, "cap_packets": 2048 }
  ]
}
```

### Profile presets

Each profile carries an empirically-tuned `(MaxWaitMs, CapPackets)` preset. The values were chosen from a multipath `netem` sweep across 16 link environments — full methodology and per-environment data are in the [reorder-only multipath report](https://github.com/mqvpn/mqvpn/blob/main/docs/report/2026-06-18-reorder-only-datagram-multipath-connect-ip-en.md):

| Profile | `MaxWaitMs` | `CapPackets` | Notes |
|---------|------------:|-------------:|-------|
| `cellular_bond` | `50` | `1024` | Cellular bonding (e.g. dual-LTE) |
| `fiber_lte` | `50` | `2048` | Mixed fiber + LTE; larger cap for higher BDP |
| `quic_bulk` | `50` | `1024` | Back-compat alias of `cellular_bond` |
| `low_latency` | — | — | Reserved; no preset (inert) |
| `default_udp` | — | — | Matched but **not** reordered (pass-through / OFF) |

**Precedence** for a rule's effective `(MaxWaitMs, CapPackets)`, highest first:

1. The rule's own explicit `MaxWaitMs` / `CapPackets` key.
2. A global `[Reorder]` explicit `MaxWaitMs` / `CapPackets`.
3. The rule's profile preset (above).
4. The builtin default (`MaxWaitMs = 30`, `CapPackets = 1024`).

In short, a number written explicitly always beats the profile. This is why a config that sets a global `[Reorder] MaxWaitMs` alongside `Profile = quic_bulk` keeps using the explicit global value unchanged.

### When to enable reorder

Reorder is **off by default** and is meant to be opt-in only within its useful range. Empirically that range is an RTT spread of roughly **15–100 ms**, paths with jitter, or **asymmetric bandwidth**.

- **Strong bandwidth asymmetry (≳ 8:1):** consider raising `MaxWaitMs` to `150`–`200` (unverified — treat as a follow-up to validate on your link).
- **Extreme RTT spread (≥ 285 ms, GEO-satellite class):** reorder is a net loss here; leave it off for that traffic with `Profile = default_udp`.

### `[ReorderRule]` (repeatable)

| Key | Description | Default |
|-----|-------------|---------|
| `Proto` | Matched L4 protocol (`udp`) | `udp` |
| `Port` | Matched port (source or destination) | — |
| `Profile` | `cellular_bond`, `fiber_lte`, `quic_bulk`, `low_latency`, or `default_udp` | `quic_bulk` |
| `MaxWaitMs` | Per-rule override of the hold time (ms). `0` is rejected with a warning — to pass a port through untouched use `Profile = default_udp` instead | profile preset |
| `CapPackets` | Per-rule override of the per-flow buffer cap. Must be a non-zero power of two, or it is rejected with a warning | profile preset |

### `[Hybrid]`

Configures TCP boost: it terminates inner TCP locally and relays it over an HTTP/3 request stream so a single TCP flow can aggregate multiple paths. Disabled by default. See [TCP boost](./hybrid-mode) for the lane diagram, egress ACL semantics, and known limitations.

| Key | Description | Applies to | Default |
|-----|-------------|------------|---------|
| `Enabled` | Master switch | client + server | `false` |
| `Tcp` | Per-flow TCP lane policy: `stream` (every TCP flow except those to the tunnel subnet, to the server address the client connected to, and a few IPv6 forms listed under [known limitations](./hybrid-mode#known-limitations)), `raw` (never — byte-identical to hybrid disabled), or `auto` (TCP lane once ≥2 paths are active at SYN time; latched for the flow's lifetime) | client | `auto` |
| `TcpMaxFlows` | Concurrent TCP-lane flow cap. **The client and the server enforce it on different machinery and fail differently** — see **Notes on `TcpMaxFlows`** right below this table | client + server | `256` |
| `TcpIdleTimeoutSec` | Idle-eviction timeout for TCP-lane flows; `0` disables idle eviction | client + server | `300` |
| `TcpConnectTimeoutSec` | Timeout for the server's egress `connect()`; on expiry the client gets HTTP `504` | server | `10` |
| `TcpMaxGlobalFlows` | Whole-server cap on concurrent egress TCP flows across all sessions | server | `4096` |
| `EgressAllow` | CIDR allowed through the default-deny egress ACL (private ranges and the server host's own addresses) (repeatable, up to 32) | server | — |
| `EgressDeny` | Additional CIDR to block, evaluated after `EgressAllow` (repeatable, up to 32) | server | — |

#### Notes on `TcpMaxFlows`

`TcpMaxFlows` behaves differently on the client and the server.
The two sides share the key name and nothing else: what is counted, and what happens when
the cap is hit, both differ.

| | client | server |
|---|---|---|
| Counted in | the lane's own flow table | per client session |
| Checked | **before lwIP ever sees the SYN** | when the CONNECT-TCP request arrives |
| Inner TCP terminated | yes, by lwIP inside the lane | no — relayed over ordinary kernel sockets |
| **Over the cap** | **degraded to the RAW lane** — the connection still works | **HTTP `503`**, and the client then **resets** that inner connection; no RAW fallback at that point |
| Memory per flow | **~0.75 MiB** (uplink-queue ceiling) | **~32 KiB** (two lazily-allocated 16 KiB relay chunks) plus one fd |
| Binding resource | RAM — worst case `TcpMaxFlows` × 0.75 MiB (≈ 192 MiB at the default 256, ≈ 3.0 GiB at 4096) | the **fd budget** — `TcpMaxGlobalFlows` is checked first, but size the RAM too: worst case `TcpMaxGlobalFlows` × 32 KiB (≈ 128 MiB at 4096) once every admitted flow has paused once in each direction |
| Clamped | to **half** the lwIP TCP pcb pool (below) | not clamped (no lwIP involved) |

**When a receiver stops reading:** if the application on the client side, or the
destination on the server side, stops reading a TCP connection, mqvpn stops the sender.
Until then the receiving side can hold up to about 16 MiB of unread data for that
connection, on top of the figures in the table. Worst case, if every connection stalls
this way: the number of connections × 16 MiB. A client with
[`RecvRateLimit`](#advanced) holds about 16 MiB in total plus 68 KiB per connection instead.

**Client-side clamp:** the honored value is capped at half the lwIP TCP pcb pool —
`4096` on desktop/router builds (Linux, Windows, macOS), `256` on Android, `64`
with the [iOS lwIP profile](./hybrid-mode#ios-builds).

**It does not halve your quota.** You may run the full honored number of flows at once.
The other pool half is reserved as headroom for pcbs the flow table has stopped
counting — TIME_WAIT, LAST_ACK and CLOSING outlive the flow itself.


In JSON, the section is a `"hybrid"` object with snake_case keys (`enabled`, `tcp`, `tcp_max_flows`, `tcp_idle_timeout_sec`, `tcp_connect_timeout_sec`, `tcp_max_global_flows`, `egress_allow`, `egress_deny`).

> The egress ACL default-denies RFC1918, loopback, and link-local targets
> (also when written as NAT64 `64:ff9b::/96` or 6to4 `2002::/16` addresses;
> other NAT64 prefixes are not recognised) and the addresses configured
> on the server host itself, even with no `EgressAllow`/`EgressDeny`
> configured — a safety default against a compromised client using the server
> as an internal-network pivot. Details are in
> [TCP boost → Server-side egress ACL](./hybrid-mode#server-side-egress-acl).

### `[Advanced]`

| Key | Description | Default |
|-----|-------------|---------|
| `RecvRateLimit` | Limits how much received data the client keeps in memory, given as a rate in bytes/sec. It is meant for memory-constrained devices (mobile clients set it internally); leave `0` otherwise. It affects only TCP connections carried by [TCP boost](./hybrid-mode); other tunnel traffic is not slowed. Each of those TCP connections gets roughly a quarter of this rate, so a single download is slower than the rate, while several together can use all of it. In return, up to three connections whose application stops reading do not block the others. With more, every TCP connection carried by TCP boost can stall until the stalled ones are closed or time out (`TcpIdleTimeoutSec`). Client-side only — the server ignores it (a server-side cap would throttle client upload). Maximum `10000000000` (10 GB/s); larger values are rejected with a warning and the key falls back to `0` | `0` (off) |
| `UdpGso` | Batches UDP sends with kernel GSO for lower CPU use at high throughput. Automatically falls back to regular batched sends on kernels without support (< 4.18). Linux and Android only; no effect elsewhere. Set to `false` to restore the previous per-packet send path | `true` |
| `UdpGro` | Lets the kernel hand over received packets in batches, lowering CPU use at high throughput. Automatically falls back to one-at-a-time receives on kernels without support (< 5.0). Linux only; no effect elsewhere. Set to `false` to restore the previous receive path | `true` |
| `TunOffload` | Lets the kernel hand large batches of traffic to the tunnel interface in one read; mqvpn splits them, lowering CPU use at high throughput. Automatically falls back to one packet per read when the kernel does not support it. Linux only; no effect elsewhere. Set to `false` to restore the previous tunnel interface | `true` |
| `TunGro` | Combines consecutive TCP packets, and consecutive UDP datagrams of the same size, headed for the tunnel interface into one larger write, lowering CPU use at high throughput. UDP datagrams are combined only on kernels 6.2 and later; older kernels keep writing them one at a time. No effect when `TunOffload` is `false`. Linux only; no effect elsewhere. Set to `false` to write packets one at a time as before | `true` |

In JSON, the section is an `"advanced"` object with snake_case keys (`recv_rate_limit`, `udp_gso`, `udp_gro`, `tun_offload`, `tun_gro`).

### `[ClientManagement]` (client only)

Lets the `mqvpnctl` tool talk to a running client over a local socket. Off by default; turn it on per deployment. On Windows the socket allows only SYSTEM and Administrators unless `SocketGroup` is set, so without it both `mqvpn` and `mqvpnctl` run from an elevated (Administrator) prompt. To run the client as a service that ordinary users control, see [Desktop service](./desktop-service). The commands are `version`, `status`, `paths`, `stats` and `events`, and with `Persistent` also `connect`, `disconnect` and `reconnect`; see [mqvpnctl](./mqvpnctl).

| Key | Description | Default |
|---|---|---|
| `Enabled` | Start the management socket (`client_mgmt_enabled` in JSON) | `false` |
| `Persistent` | Keep the client running when a connection ends, and start connections with `mqvpnctl connect` (`client_mgmt_persistent`). `[Server] Address` may then be left out. Requires `Enabled`. Anyone who can connect to the socket can start a connection with settings of their own, including the server, DNS servers and routes, so choose `SocketGroup` with care | `false` |
| `Endpoint` | Socket path (`client_mgmt_endpoint`). Empty means the system default: `/run/mqvpn/client.sock` on Linux, `/var/run/mqvpn/client.sock` on macOS, `%ProgramData%\mqvpn\client.sock` on Windows. The directory must be owned by root (or the user mqvpn runs as) and not writable by group or others; otherwise the socket is not created | empty |
| `SocketMode` | File mode of the socket, octal (`client_mgmt_socket_mode`). Ignored on Windows | `0660` |
| `SocketGroup` | Group whose members may connect (`client_mgmt_socket_group`). On Linux and macOS it owns the socket, and with the default mode its members may connect; empty uses the group the client runs as: `root` under systemd, `wheel` under launchd. On Windows it must be a local group of this computer, not a domain group and not a built-in group such as `Users`; for any other group the socket allows only SYSTEM and Administrators and the client logs a warning. Empty on Windows also means SYSTEM and Administrators only | empty |

If the socket cannot be created, the client logs the reason and keeps running without it. With `Persistent = true` it logs `persistent mode needs the management endpoint` and exits instead, because it could not be told to connect.

## MTU Guidelines

### Default (auto)

For most setups, leave `MTU` unset. The auto-negotiated value (~1382) works on standard Ethernet (1500), PPPoE (1492), and mobile networks.

### When to set MTU explicitly

| Scenario | Recommendation |
|----------|----------------|
| Standard Ethernet / mobile | Leave unset (auto ~1382) |
| Deeply nested tunnels (mqvpn → WG → another tunnel) | Calculate remaining MTU; set if near 1280 |
| Both ends on a clean 1500-byte path, larger tunnel MTU wanted | `PathMTU = 1500` on both ends (TUN MTU 1418) |
| Path MTU unknown or changing (mobile, PPPoE, tunnels, ICMP filtered) | `PMTUD = true` on both ends |

On the client, if `MTU` is set, mqvpn uses `min(config MTU, negotiated MTU)`; a warning is logged when the config value exceeds the negotiated value. On the server, `MTU` sets the TUN MTU directly (default 1382).

::: tip
On the client, setting `MTU` above the negotiated value (~1382) has no effect — the negotiated value is always the upper bound. On the server, the configured value is applied to the TUN device as-is; packets exceeding a client's negotiated MSS are answered with ICMP Packet Too Big so that the sender's Path MTU Discovery can adjust.
:::

### How mqvpn determines TUN MTU

mqvpn negotiates the TUN MTU from the QUIC DATAGRAM Maximum Segment Size (MSS) at connection time. With the default `max_pkt_out_size` of 1400, the overhead breakdown is:

```
max_pkt_out_size           1400 bytes
 − QUIC short header         13 bytes
 − DATAGRAM frame header      3 bytes
 − MASQUE datagram header      2 bytes
                           ─────────
 = TUN MTU                  1382 bytes
```

This negotiation happens at connection time on the **client**, and the client TUN MTU follows it. The **server** sets its TUN MTU once at startup (1382 by default, or the configured value). When a packet exceeds a particular client's negotiated MSS, the server returns ICMP Packet Too Big to the original sender, carrying that client's MSS as the MTU value; the sender's Path MTU Discovery then lowers its packet size. The shared server TUN MTU never needs to shrink for individual clients.

### Using a larger tunnel MTU

The default 1400-byte packet size leaves room for PPPoE and most mobile networks without any tuning. If you know the network between client and server carries larger packets, set `PathMTU` to that size on both ends and mqvpn sizes its packets to fit:

```
PathMTU                    1500 bytes
 − IPv6 + UDP header         48 bytes
 − encryption tag            16 bytes
                           ─────────
 = max_pkt_out_size         1436 bytes (upper limit)
 − QUIC, DATAGRAM and MASQUE headers  18 bytes
                           ─────────
 = TUN MTU                  1418 bytes
```

A packet at the upper limit never carries an ACK frame. Below it, mqvpn also leaves 16 bytes of room for one, so `PathMTU = 1492` gives 1412-byte packets and a TUN MTU of 1394. The QUIC library caps packets at 1436 bytes, so values above 1500 give the same result. If `PathMTU` is larger than what the network really carries, full-size packets get fragmented or dropped, so only set it when you know the path.

A value below 1500 is also sent to the other end as the largest packet this end receives, and the other end keeps its packets within it. One server with `PathMTU = 1500` can then serve clients on smaller paths: each client sets its own `PathMTU`, and gets packets sized for it.

When an explicit `MTU` exceeds the available inner packet size, the client warns and limits it. The server also warns, but keeps the configured TUN MTU; oversized tunnel packets may be dropped.

IPv6 inside the tunnel requires room for a complete 1280-byte packet. With IPv6 enabled, a nonzero `PathMTU` must be at least **1378**, or **1385** when reorder is enabled. The server rejects a smaller setting at startup; the client closes the connection with an error if its available packet size is too small when IPv6 is assigned. Setting `MTU = 1280` does not increase the available capacity. IPv4-only tunnels can still use smaller values. The default `PathMTU = 0` remains supported.

### Discovering the path MTU

With `PMTUD = true` on both ends, mqvpn finds the packet size the path carries instead of relying on a fixed one:

- Packets start at the smallest size that still gives a 1280-byte inner MTU (IPv6's minimum): 1358 bytes on the path over IPv4, 1378 over IPv6, and 7 bytes more with `[Reorder]` on, for its header. With `Redundant = true` and `RedundantDedup` on (and `[Reorder]` off) it is 4 bytes more, for the header that numbers the copies.
- If the path is smaller than that, mqvpn goes down to QUIC's minimum packet size (1200 bytes) and searches up from there, so an IPv4-only tunnel keeps working with a TUN MTU below 1280. A tunnel that carries IPv6 cannot: the client closes the connection with an error saying IPv6 needs an inner MTU of 1280.
- Larger probe packets are sent at increasing sizes. A probe that gets through raises the packet size; a lost one only means it does not fit, and does not slow the connection down. The search takes a few round trips per size tried and stops within 4 bytes of the largest size that fits, at most the `PathMTU` size if one is set, or 1436 bytes (TUN MTU 1418).
- The UDP sockets send with the Don't Fragment bit set, so packets are never fragmented on the way. Discovery does not need ICMP: it works on networks that filter it.
- If the path gets smaller during a connection, larger packets stop arriving while smaller ones still do. mqvpn checks with a few probes at the current size, and if they are lost too, goes back to the start size within a few round trips (about a second on a 100 ms path) and searches again. Lost QUIC stream data, including TCP boost traffic, is resent in packets that fit. Lost CONNECT-IP datagrams are not resent by QUIC: recovery is left to the protocol inside the tunnel.
- Ten minutes after a search ends below the limit, a new one starts from the top, in case the path got larger.

The client's TUN MTU follows the discovered size, down as well as up. The server keeps its TUN MTU and answers packets that are too large for one client with ICMP Packet Too Big carrying that client's size.

With multipath, every path is probed, and the connection uses the size of the smallest one. A path that is added later starts from the start size, so the connection goes back down to it until the new path is probed. A path that is still being validated does not count, so one that never gets through does not hold the connection back.

PMTUD works on Linux, macOS and Windows clients and on Linux servers. In the Android and iOS apps, turn on **Adjust packet size automatically** under Settings → Advanced; in the Android SDK, set `pmtud = true` (and `pathMtu` for the upper limit) in `MqvpnConfig`. Android and iOS set the TUN MTU only when the tunnel comes up and keep that value for the whole connection. With PMTUD on, it is the MTU of the size packets start at: normally 1280, or less on an IPv4-only tunnel over a path that carries less. That is below the roughly 1382 they get with PMTUD off. On those two the only effect is that the tunnel keeps working when the path gets smaller: uploads do not use a larger discovered size. Updating the TUN MTU to the discovered size on Android and iOS is planned for a later release.

### Running other tunnels inside mqvpn

When running a tunnel protocol (WireGuard, IPsec, GRE, etc.) inside the mqvpn tunnel, the inner tunnel's overhead reduces the effective MTU. Verify that the remaining MTU meets the inner protocol's requirements.

**Example: WireGuard inside mqvpn**

```
mqvpn TUN MTU                    1382 bytes
 − WireGuard overhead (IPv6)        80 bytes
                                 ─────────
 = WireGuard inner MTU            1302 bytes
   → IPv6 minimum (1280)            ✓
   → QUIC/HTTP3 UDP payload        1254 bytes > 1200  ✓
```

### Constraints

| Constraint | Value | Source |
|------------|-------|--------|
| Config minimum | 1280 | IPv6 minimum MTU (RFC 8200) |
| Config maximum | 9000 | Jumbo frame MTU |
| QUIC minimum UDP payload | 1200 | RFC 9000 §14 (handshake requirement) |
| Auto value | ~1382 (client: negotiated; server: fixed default) | Derived from `max_pkt_out_size` (1400) |

## Control API

A running server can be managed at runtime over a local TCP socket using JSON commands. This is useful for adding or removing users without restarting the server.

### Enable

```bash
sudo mqvpn --mode server ... --control-port 9090
```

The control API binds to `127.0.0.1` by default. It has no authentication, so only bind to trusted interfaces.

### Enable from config file

The control API can also be enabled from `/etc/mqvpn/server.conf`:

```ini
[Control]
Listen = 127.0.0.1:9090
```

…or from the JSON equivalent:

```json
{
  "control_listen": "127.0.0.1:9090"
}
```

CLI flags (`--control-port`, `--control-addr`) override the config-file values per field. `--control-port 0` explicitly disables the API even if `[Control] Listen` is set in the config.

### Commands

Add a user:

```bash
echo '{"cmd":"add_user","name":"carol","key":"carol-secret"}' | nc 127.0.0.1 9090
```

To give the user a fixed VPN address, add `"ip"` (it must be inside the server's VPN subnet):

```bash
echo '{"cmd":"add_user","name":"carol","key":"carol-secret","ip":"10.0.0.10"}' | nc 127.0.0.1 9090
```

If you leave out `ip` for a user that already has a fixed address, the address is kept and only the key changes.

Remove a user:

```bash
echo '{"cmd":"remove_user","name":"carol"}' | nc 127.0.0.1 9090
```

Removing a user also disconnects any active sessions authenticated with that username.

List users:

```bash
echo '{"cmd":"list_users"}' | nc 127.0.0.1 9090
```

Get stats:

```bash
echo '{"cmd":"get_stats"}' | nc 127.0.0.1 9090
```

Get detailed status (per-client, per-path):

```bash
echo '{"cmd":"get_status"}' | nc 127.0.0.1 9090
```

Or use the built-in status command for human-readable output:

```bash
mqvpn --status --control-port 9090
```

All commands return a JSON response with an `"ok"` field. Each connection handles one command, then the server closes the connection.

## systemd

If you installed the debs or used install.sh, the systemd units are already in place: the `mqvpn` deb has the client unit, and the `mqvpn-server` deb has the server unit. For source builds, install manually:

```bash
sudo cmake --install build --prefix /usr/local
```

### Server

If the `mqvpn-server` deb reported that setup failed, it created no `server.conf` and did not start the server. Fix the error that the install showed, then run `sudo dpkg-reconfigure mqvpn-server`. It uses the answers from the install, such as the port, but it does not keep settings that you gave as environment variables: give them again, for example `sudo env MQVPN_SUBNET=10.8.0.0/24 dpkg-reconfigure mqvpn-server`. If it reports no error, run `sudo systemctl enable --now mqvpn-server`, or `sudo systemctl start mqvpn-server` if the server must not start at boot.

If you installed the `mqvpn-server` deb or used install.sh, `/etc/mqvpn/server.conf` is already generated and contains the auth key that your clients use. Do not replace it with the example: edit it, then restart the server so that the changes take effect:

```bash
sudo vi /etc/mqvpn/server.conf
sudo systemctl restart mqvpn-server
```

If the server does not start at boot (for example, you turned off autostart during the install), run `sudo systemctl enable mqvpn-server`.

If there is no `server.conf` (for example, after a source build), copy the example:

```bash
sudo cp /etc/mqvpn/server.conf.example /etc/mqvpn/server.conf
sudo vi /etc/mqvpn/server.conf   # edit cert paths, auth key, etc.
sudo systemctl enable --now mqvpn-server
```

### Client (template unit)

The client uses a template unit — the instance name maps to the config file:

```bash
sudo cp /etc/mqvpn/client.conf.example /etc/mqvpn/client-home.conf
sudo vi /etc/mqvpn/client-home.conf   # edit server address, auth key, etc.
sudo systemctl enable --now mqvpn-client@home
# → reads /etc/mqvpn/client-home.conf
```

::: info
The systemd units use the `.conf` paths shown above, which can contain INI or
JSON. The server's NAT helper uses the same configuration parser as mqvpn
at startup. At shutdown, it removes its firewall rules and restores saved
forwarding settings even if the configuration has been changed or deleted.
When installing manually, keep `mqvpn-server-nat.sh` and `mqvpn-nat-config`
together in the installation's `lib/mqvpn` directory.
:::
