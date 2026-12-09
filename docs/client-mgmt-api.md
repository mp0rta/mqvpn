# mqvpn Client Management API — Wire Protocol Reference

A running mqvpn client can expose a local management endpoint. Programs on the
same machine, such as `mqvpnctl` or a GUI, connect to it to read the
connection state, the paths and the traffic counters, and, when the client
runs in persistent mode, to start and stop the connection. This document is the
authoritative wire-protocol contract for those programs. For the server's TCP
control API, see [control-api.md](control-api.md). For the `mqvpnctl` tool, see
the [user guide](../website/guide/mqvpnctl.md).

The protocol is called CMP (client management protocol). This document
describes CMP version `1.0`.

---

## 1. Overview

- **Transport:** a stream socket on the local machine (see section 2). No TLS.
  Access is controlled by the permissions of the socket.
- **Framing:** NDJSON. One JSON object per line, terminated by `\n`. A `\r`
  directly before the `\n` is ignored.
- **Messages:** JSON-RPC 2.0 over that framing (see section 3).
- **Connection:** persistent. A connection carries any number of requests.
  One request is processed at a time per connection, and replies come back in
  request order. A connection that subscribes to events also receives
  notification lines (section 3).
- **Handshake:** the first request on a connection is `system.hello`. The
  endpoint closes a connection that has not completed it within 5 seconds.
- **Limits:** a request line is at most 64 KiB (65 536 bytes) and a response
  line is at most 256 KiB (262 144 bytes). One endpoint serves at most 32
  connections at once. The 33rd connection receives one `busy` error line
  (with `"id": null`) and is closed.

The endpoint is off by default. It is enabled with the `[ClientManagement]`
section of the client configuration; see
[Configuration](../website/guide/configuration.md#clientmanagement-client-only).

---

## 2. Connection

### Default endpoint

| OS      | Default path                                                        |
|---------|---------------------------------------------------------------------|
| Linux   | `/run/mqvpn/client.sock` (`/var/run/mqvpn/client.sock` if `/run` does not exist) |
| macOS   | `/var/run/mqvpn/client.sock`                                        |
| Windows | `%ProgramData%\mqvpn\client.sock` (`C:\ProgramData\mqvpn\client.sock` if `ProgramData` is unset) |

The socket is a Unix domain socket on every OS (AF_UNIX on Windows). The
`Endpoint` key of `[ClientManagement]` overrides the path. A path may carry a
`unix://` prefix, which is stripped. A path must be shorter than 280 bytes
(and must fit `sun_path` of the OS).

On Windows the transport can change in a later release (to a named pipe, for
example). The messages (sections 3 to 8) do not depend on the transport, so a
program should keep the code that opens the connection apart from the code
that speaks the protocol.

`mqvpnctl` takes the endpoint from `--endpoint`, then from the environment
variable `MQVPN_CLIENT_ENDPOINT`, then from the OS default.

### Access control

- **Linux and macOS:** the socket's group is `SocketGroup` (default: the
  client's group) and its mode is `SocketMode` (default `0660`). The parent directory must be owned by root
  (or by the user the client runs as) and must not be writable by group or
  others. Otherwise the endpoint is not created and the client keeps running
  without it (a client in persistent mode, section 6.14, exits instead).
- **Windows:** the directory allows only SYSTEM and Administrators. The socket
  allows SYSTEM, Administrators and, when `SocketGroup` is set, the members of
  that group. `SocketGroup` must name a local group of this computer. A domain
  group or a built-in group such as `Users` is not used: the socket then
  allows only SYSTEM and Administrators, and the client logs a warning. A
  group member reaches the socket through the directory with the "Bypass
  traverse checking" user right, which Windows gives every user by default.
  Where a policy removes that right, only administrators can connect; for
  others the connect fails with error 10013 (`WSAEACCES`). Without
  `SocketGroup`, run the client and `mqvpnctl` from an elevated
  (Administrator) prompt. `SocketMode` is ignored.

Every connection has the role `user`. Every CMP 1.0 method is available to
the role `user`, so anyone who can open the socket can call every method,
`session.connect` included.

---

## 3. Message Format

A request is one JSON object:

```json
{"jsonrpc":"2.0","id":2,"method":"status.get"}
```

- `jsonrpc` must be the string `"2.0"`.
- `method` is a string.
- `id` is an integer or a string. A request without an `id` member is a
  notification: the endpoint processes nothing and sends no reply. A request
  with `"id": null` is treated as a request.
- `params`, if present, must be an object. Methods without parameters ignore
  members they do not know.

A success reply:

```json
{"jsonrpc":"2.0","id":2,"result":{...}}
```

An error reply:

```json
{"jsonrpc":"2.0","id":2,"error":{"code":1009,"message":"path 99 not found","data":{"name":"MQVPN_CLIENT_PATH_NOT_FOUND"}}}
```

- `error.code` is the number from the table in section 5. Branch on this.
- `error.message` is for display only. It can change between releases.
- `error.data.name` is the symbolic name of the code.
- `error.data.details` is present for some errors (see the method sections).
- `parse error` replies carry `"id": null`. An `invalid request` reply echoes
  the `id` of the request when it can be read (for example
  `{"jsonrpc":"1.0","id":2,"method":"system.ping"}` gets `"id": 2`). Its `id`
  is `null` when the request has no readable `id` (missing, or not an integer or a
  string) or when the line is rejected before it is parsed (a line over 64 KiB).

A notification from the endpoint has a `method` and no `id`:

```json
{"jsonrpc":"2.0","method":"events.notify","params":{"stream_id":1,"event":{...}}}
```

- The endpoint sends notifications only on a connection that has subscribed
  to events (section 8). The methods are `events.notify` and
  `stream.overflow`.
- A notification is always a line of its own. It never appears inside a reply.
- A notification can arrive between a request and its reply. Tell the two
  apart by the `id` member: a reply has one, a notification does not.

The examples in this document are pretty-printed. On the wire every message is
one line.

---

## 4. Handshake: `system.hello`

**Request**

```json
{"jsonrpc":"2.0","id":1,"method":"system.hello","params":{"client_name":"example","client_version":"1.0","cmp_versions":["1.0"]}}
```

| Param          | Type             | Required | Description |
|----------------|------------------|----------|-------------|
| `cmp_versions` | array of strings | yes      | Every CMP version the caller can speak. |
| `client_name`, `client_version` | string | no | Free text. The endpoint does not read them. |

**Result**

```json
{
  "endpoint_name": "mqvpn-client",
  "endpoint_version": "0.22.0",
  "cmp_version": "1.0",
  "instance_id": "2e45eda62ea08b0d474623ed2d8bee05",
  "role": "user",
  "capabilities": ["status", "paths", "stats", "events"]
}
```

A client in persistent mode (section 6.14) also lists `session`.

- `cmp_version` is one of the versions the caller sent in `cmp_versions`.
  The endpoint replies with a version it speaks that is in the caller's list.
  If there is none, it returns `protocol incompatible`.
- `endpoint_version` is the mqvpn version of the client.
- `instance_id` identifies this run of the client process. The client
  chooses it at random when the process starts, so a restarted client has a
  new one. It is an opaque, non-empty ASCII string of at most 64 characters.
  Compare it for equality only; do not parse it.
- `role` is the role of this connection (`user`, see section 2).
- `capabilities` lists the method groups the endpoint offers. Discover
  features through `capabilities`, not through version numbers. A method
  belongs to the capability named in section 6. The `system.*` methods have no
  capability; every endpoint has them.

**Errors**

| Code    | When |
|---------|------|
| -32602 `invalid params` | `cmp_versions` is missing, is not an array, or holds a non-string. |
| -32002 `protocol incompatible` | None of the versions is supported. `error.data.details.supported` lists the versions the endpoint speaks: `{"supported":["1.0"]}`. |

A second `system.hello` on the same connection returns the same result and
does not change the negotiated version. Any method other than `system.hello`
before a successful hello returns `handshake required` (-32001).

---

## 5. Error Codes

Codes -32700 to -32600 and -32602, -32603 are the JSON-RPC 2.0 codes. Codes -32000 to -32006 are
protocol errors of CMP. Codes 1000 to 1016 describe the state of the client; they
are the codes used in `session.last_error`, in a path's `last_error` and in the
domain errors of section 6.

| Code   | Name (`data.name` is `MQVPN_CLIENT_` + this) | Default message |
|--------|---------------------------|-----------------|
| -32700 | `PARSE_ERROR`             | parse error |
| -32600 | `INVALID_REQUEST`         | invalid request |
| -32601 | `METHOD_NOT_FOUND`        | method not found |
| -32602 | `INVALID_PARAMS`          | invalid params |
| -32603 | `INTERNAL_ERROR`          | internal error |
| -32000 | `RESPONSE_TOO_LARGE`      | response too large |
| -32001 | `HANDSHAKE_REQUIRED`      | handshake required |
| -32002 | `PROTOCOL_INCOMPATIBLE`   | protocol incompatible |
| -32003 | `PERMISSION_DENIED`       | permission denied |
| -32004 | `BUSY`                    | busy |
| -32005 | `TIMEOUT`                 | timeout |
| -32006 | `UNSUPPORTED`             | unsupported |
| 1000   | `UNAVAILABLE`             | unavailable |
| 1001   | `NOT_CONNECTED`           | not connected |
| 1002   | `CONFIG_INVALID`          | config invalid |
| 1003   | `TUN_UNAVAILABLE`         | tun unavailable |
| 1004   | `SERVER_UNREACHABLE`      | server unreachable |
| 1005   | `DNS_RESOLUTION_FAILED`   | dns resolution failed |
| 1006   | `TLS_HANDSHAKE_FAILED`    | tls handshake failed |
| 1007   | `AUTH_FAILED`             | auth failed |
| 1008   | `NO_ACTIVE_PATH`          | no active path |
| 1009   | `PATH_NOT_FOUND`          | path not found |
| 1010   | `PATH_VALIDATION_TIMEOUT` | path validation timeout |
| 1011   | `MTU_TOO_LARGE`           | mtu too large |
| 1012   | `CONNECTION_CLOSED`       | connection closed |
| 1013   | `PROTOCOL_UNSUPPORTED`    | protocol unsupported |
| 1014   | `ENGINE_FAILED`           | engine failed |
| 1015   | `SESSION_ACTIVE`          | session active |
| 1016   | `PATH_UNUSABLE`           | path unusable |

The table has 29 codes. An endpoint sends only some of them today:

- **Protocol errors sent by the endpoint:** -32700, -32600, -32601, -32602,
  -32603, -32000 (a reply that would exceed 256 KiB is replaced by this error),
  -32001, -32002, -32003, -32004, -32006. A request line over 64 KiB gets
  `invalid request` with the message `request line exceeds 65536 bytes`, and the
  connection is then closed.
- **-32005 `TIMEOUT`** is produced by `mqvpnctl` for its own timeouts. The
  endpoint does not send it. **-32006 `UNSUPPORTED`** is the answer to a
  `session.*` method from a client that is not in persistent mode
  (section 6.14).
- **1000** is the only domain error of the event methods. The read methods
  return **1000 and 1009** (section 6). The session methods return **1001,
  1002 and 1015** (section 6.14).
- **1003, 1004, 1005, 1006, 1007, 1012, 1013, 1014** appear in
  `session.last_error` of the current client (section 7). 1004 is sent when a
  connection attempt's handshake does not finish in time.
- **1004 and 1016** appear in a path's `last_error` (section 6.6). 1016
  appears only there.
- **1008, 1010, 1011** are defined and not sent by any current client.

---

## 6. Methods

| Method                | Capability | Params | Description |
|-----------------------|------------|--------|-------------|
| `system.hello`        | -          | `cmp_versions` | Handshake (section 4). The only method allowed before the handshake. |
| `system.version`      | -          | none   | Endpoint identity. |
| `system.capabilities` | -          | none   | The capability list. |
| `system.ping`         | -          | none   | Returns an empty object. |
| `status.get`          | `status`   | none   | Session, server, tunnel, traffic and paths in one object. |
| `path.list`           | `paths`    | none   | All paths. |
| `path.get`            | `paths`    | `handle` | One path. |
| `stats.get`           | `stats`    | none   | Traffic counters. |
| `stats.hybrid`        | `stats`    | none   | Hybrid TCP lane counters. |
| `stats.reorder`       | `stats`    | none   | Reorder buffer counters. |
| `events.list`         | `events`   | `since`, `limit`, `types` | Events from the event log (section 8). |
| `events.subscribe`    | `events`   | `since`, `types` | Receive events as notifications. |
| `stream.cancel`       | `events`   | `stream_id` | End the subscription. |
| `session.connect`     | `session`  | `config` | Start a session (section 6.14). Persistent mode only. |
| `session.disconnect`  | `session`  | none   | Stop the session. Persistent mode only. |
| `session.reconnect`   | `session`  | none   | Stop the session and start it again with the same settings. Persistent mode only. |

A method that is not in the table returns `method not found` (-32601).

**Read methods do not report the VPN state as an error.** A client that is
reconnecting, has lost every path or has never connected still answers.
The state is in the result. The only domain errors the read methods return are:

- `path.get` with a handle that is not in the path list: `path not found` (1009).
- `path.list`, `path.get`, `stats.get`, `stats.hybrid` and `stats.reorder`
  when the client has not been created yet, which includes a client in
  persistent mode between sessions: `unavailable` (1000).
  `status.get` answers without a client: it reports the session state
  `starting` (see section 6.4 for when a client can report it), or `closed`
  for a client in persistent mode between sessions.
- `events.list` and `events.subscribe` when the client could not allocate its
  event log at start (out of memory): `unavailable` (1000). The capability
  `events` is still listed.

Every read method can also return the protocol errors of section 5, for
example `invalid params` for a `params` that is not an object, or
`internal error` when the endpoint runs out of memory.

### 6.1 `system.version`

```json
{"endpoint_name":"mqvpn-client","endpoint_version":"0.22.0","cmp_version":"1.0","instance_id":"2e45eda62ea08b0d474623ed2d8bee05"}
```

`cmp_version` is the version this endpoint implements. `instance_id` is the
same value as in `system.hello` (section 4).

### 6.2 `system.capabilities`

```json
{"capabilities":["status","paths","stats","events"]}
```

A client in persistent mode also lists `session`.

### 6.3 `system.ping`

```json
{}
```

### 6.4 `status.get`

No parameters. The result, taken from a client with two active paths:

```json
{
  "schema_version": "1.0",
  "timestamp": "2026-12-04T15:39:58.515Z",
  "client_process": {
    "version": "0.22.0",
    "pid": 4242,
    "instance_id": "2e45eda62ea08b0d474623ed2d8bee05",
    "uptime_seconds": 3,
    "state": "running"
  },
  "session": {
    "generation": 1,
    "state": "connected",
    "health": "healthy",
    "connected_at": "2026-12-04T15:39:55.500Z",
    "uptime_seconds": 3,
    "reconnect_count": 0,
    "next_retry_at": null,
    "last_error": null
  },
  "server": {
    "host": "vpn.example.com",
    "port": 4433,
    "resolved_address": "203.0.113.10",
    "authenticated": true
  },
  "tunnel": {
    "name": "mqvpn0",
    "state": "up",
    "mtu": 1382,
    "ipv4": "10.0.0.2",
    "ipv6": null,
    "routes": {
      "managed": true,
      "applied": true
    },
    "dns": {
      "managed": false,
      "applied": false
    },
    "kill_switch": {
      "enabled": false,
      "active": false
    }
  },
  "traffic": {
    "rx_bytes": 2843,
    "tx_bytes": 9946,
    "dgram_sent": 20,
    "dgram_recv": 20,
    "dgram_lost": 0,
    "dgram_acked": 20
  },
  "multipath": {
    "scheduler": {
      "requested": "wlb",
      "applied": "minrtt"
    },
    "congestion_control": "bbr2",
    "configured_path_count": 2,
    "active_path_count": 2,
    "standby_path_count": 0,
    "redundant_paused": null
  },
  "negotiated": {
    "reorder": "off",
    "hybrid": "off"
  },
  "paths": [
    {
      "handle": 1,
      "path_id": 0,
      "interface": "eth0",
      "state": "active",
      "local_address": "0.0.0.0:56218",
      "remote_address": "203.0.113.10:4433",
      "srtt_ms": 1.452,
      "min_rtt_ms": 0.074,
      "cwnd_bytes": 47611,
      "bytes_in_flight": 0,
      "rx_bytes": 2498,
      "tx_bytes": 1018,
      "pkt_sent": 33,
      "pkt_recv": 67,
      "pkt_lost": 0,
      "last_error": null
    },
    {
      "handle": 2,
      "path_id": 1,
      "interface": "wlan0",
      "state": "active",
      "local_address": "0.0.0.0:36152",
      "remote_address": "203.0.113.10:4433",
      "srtt_ms": 0.232,
      "min_rtt_ms": 0.047,
      "cwnd_bytes": 49748,
      "bytes_in_flight": 0,
      "rx_bytes": 118,
      "tx_bytes": 1652,
      "pkt_sent": 16,
      "pkt_recv": 18,
      "pkt_lost": 0,
      "last_error": null
    }
  ]
}
```

Members:

| Member | Description |
|--------|-------------|
| `schema_version` | Version of this result's layout (`"1.0"`). |
| `timestamp` | Time of the reply, UTC, millisecond resolution. `session.connected_at` and `session.next_retry_at` are instants expressed on this same clock. Every `uptime_seconds` is a duration measured on a clock that wall-clock changes (NTP, a manual change) do not move. |
| `client_process` | `version`, `pid`, `instance_id` (section 4), `uptime_seconds` (seconds since the client process started; in persistent mode it keeps counting across sessions) of the client process, and `state` (`"running"`). |
| `session.generation` | The number of the latest session start (section 6.14). 0 until the first start. It takes the start's number before the start is attempted and before the start's first event, and a close does not change it. An automatic retry (`reconnecting`) is not a new start and keeps the number; `reconnect_count` counts the retries. |
| `session.state` | One of `starting` (reserved for a client that has no session object yet; the current client answers only after it has started connecting, so it does not report it), `connecting`, `authenticating`, `tunnel_ready`, `connected`, `reconnecting`, `closed`. A client in persistent mode reads `closed` before its first session and between sessions. |
| `session.health` | `healthy` while `state` is `connected`, otherwise `unknown`. |
| `session.connected_at` | The instant the session was established, or `null` when not connected. It stays the same value for the life of the session. A change of the system clock larger than about two seconds moves it with the clock; a smaller change is not followed, so it can differ from `timestamp` minus `uptime_seconds` by up to about two seconds. |
| `session.uptime_seconds` | Whole seconds the session has been established, always the true elapsed time (no system clock change affects it); 0 when not connected. |
| `session.reconnect_count` | Number of times the session was established again after it had been established once. Failed attempts are not counted. A new session (section 6.14) starts again at 0. |
| `session.next_retry_at` | The instant the next attempt starts, expressed on the clock of `timestamp`. It stays the same value for the length of the wait. A change of the system clock larger than about two seconds moves it with the clock; a smaller change is not followed. Not null only while `state` is `reconnecting`. |
| `session.last_error` | `null`, or `{"code": <number>, "message": "<text>"}` for the last connection failure. Cleared when a session is established again, and in persistent mode also when a new session starts and when `session.disconnect` or `session.reconnect` stops the session (section 6.14). See section 7. |
| `server` | `host` and `port` as configured (`host` is `""` if its name is not valid UTF-8), `resolved_address` (null until the address is resolved), and `authenticated` (true in `tunnel_ready` and `connected`). |
| `tunnel` | `name` (`""` if unknown or not valid UTF-8), `state` (`up` or `down`), `mtu`, `ipv4` and `ipv6` (null when none), and the flag pairs `routes`, `dns`, `kill_switch`. |
| `traffic` | Session counters (section 6.8). `null` when no client exists. |
| `multipath.scheduler` | `requested` is the scheduler in the client configuration. `applied` is the one the server reports. It is null until the server tells the client, and again from the start of each new session. |
| `multipath.congestion_control` | Configured congestion controller name. |
| `multipath.configured_path_count`, `active_path_count`, `standby_path_count` | Number of entries in `paths`, and how many of them are `active` and `standby`. |
| `multipath.redundant_paused` | `null` when redundant mode (`[Multipath] Redundant`) is off. Otherwise `true` while the client sends each packet once because no path can carry the traffic alone, and `false` while it sends copies on every path. When `session.state` changes to or from `connected`, it returns to `false` with no event (section 8.2). |
| `negotiated` | `reorder` (the reorder buffer, `[Reorder]`) and `hybrid` (the hybrid TCP lane, `[Hybrid]`) on the current connection, each `"on"`, `"refused"` or `"off"`. `reorder` is `off` when the client did not ask for it, `refused` when it asked and the server did not accept (reorder off on the server, or a server that speaks another version of it), and `on` when the server accepted. `hybrid` is `off` when the connection has no TCP lane: `[Hybrid]` is off, `Tcp = raw`, or the client was built without the lane or could not create it. The TCP lane is not negotiated: `on` means only that the server has not refused it so far. Against a server that does not serve TCP boost, each TCP connection through the lane is reset (the server answers its request with status 501), and `hybrid` reads `refused` from the first one until the connection ends. Both members are `null` unless `session.state` is `tunnel_ready` or `connected`. |
| `paths` | The same objects as `path.list` (section 6.5). Empty when there is no client. |

A name that is not valid UTF-8 (`server.host`, `tunnel.name`, a path's `interface`) is reported as `""`.

The path states and the three path counts describe the last connection until the next attempt starts. While `session.state` is `reconnecting`, paths can still read `active`. Treat them as meaningful only while `session.state` is `connected`.

The flag pairs `routes` (`managed`, `applied`), `dns` (`managed`, `applied`)
and `kill_switch` (`enabled`, `active`) follow one rule per member: a boolean
when the platform reports it, `null` when it reports it but has no value now,
and **the member is left out** when the platform does not report it. A client
must treat a missing member like `null`.

The endpoint opens when the client starts connecting, so the first state a program can read is `connecting`. A client in persistent mode with no server in its startup configuration opens it at once. Between sessions it answers `closed`, with `traffic` set to `null` and an empty `paths` array. Until the endpoint opens there is no socket, and `mqvpnctl` exits with code 5 (cannot connect). A client with no session object at all answers `starting`, `traffic` set to `null` and an empty `paths` array; the current client does not do this.

During a reconnect, the session part looks like this (a test endpoint with a
fixed fake state; the values are made up):

```json
{
  "generation": 1,
  "state": "reconnecting",
  "health": "unknown",
  "connected_at": null,
  "uptime_seconds": 0,
  "reconnect_count": 2,
  "next_retry_at": "2025-10-23T11:34:09.000Z",
  "last_error": {
    "code": 1007,
    "message": "authentication failed"
  }
}
```

### 6.5 `path.list`

No parameters.

```json
{
  "paths": [
    {
      "handle": 1,
      "path_id": 0,
      "interface": "eth0",
      "state": "active",
      "local_address": "0.0.0.0:56218",
      "remote_address": "203.0.113.10:4433",
      "srtt_ms": 1.452,
      "min_rtt_ms": 0.074,
      "cwnd_bytes": 47611,
      "bytes_in_flight": 0,
      "rx_bytes": 2498,
      "tx_bytes": 1018,
      "pkt_sent": 33,
      "pkt_recv": 67,
      "pkt_lost": 0,
      "last_error": null
    },
    {
      "handle": 2,
      "path_id": 1,
      "interface": "wlan0",
      "state": "active",
      "local_address": "0.0.0.0:36152",
      "remote_address": "203.0.113.10:4433",
      "srtt_ms": 0.232,
      "min_rtt_ms": 0.047,
      "cwnd_bytes": 49748,
      "bytes_in_flight": 0,
      "rx_bytes": 118,
      "tx_bytes": 1652,
      "pkt_sent": 16,
      "pkt_recv": 18,
      "pkt_lost": 0,
      "last_error": null
    }
  ]
}
```

The result holds the path objects of section 6.6. The list contains every path
the client has a slot for. A path whose network interface has disappeared
stays in the list with `state` set to `closed` until its slot is used again
or the client stops. An empty list is a valid result.

### 6.6 `path.get`

| Param    | Type    | Required | Description |
|----------|---------|----------|-------------|
| `handle` | integer | yes      | The `handle` of a path from `path.list`. |

**Request**

```json
{"jsonrpc":"2.0","id":2,"method":"path.get","params":{"handle":1}}
```

**Result**

```json
{
  "handle": 1,
  "path_id": 0,
  "interface": "eth0",
  "state": "active",
  "local_address": "0.0.0.0:56218",
  "remote_address": "203.0.113.10:4433",
  "srtt_ms": 1.452,
  "min_rtt_ms": 0.074,
  "cwnd_bytes": 47611,
  "bytes_in_flight": 0,
  "rx_bytes": 2498,
  "tx_bytes": 1018,
  "pkt_sent": 33,
  "pkt_recv": 67,
  "pkt_lost": 0,
  "last_error": null
}
```

| Member | Description |
|--------|-------------|
| `handle` | Number that identifies the path slot in this client. Use it for `path.get`. |
| `path_id` | The path ID inside the QUIC connection. It is also 0 when the connection has no live path for the slot. |
| `interface` | Name of the network interface the path is bound to. `""` when it is not valid UTF-8. |
| `state` | `adding`, `active`, `degraded`, `standby`, `closed` or `unknown`. |
| `local_address` | The address the path's socket is bound to, as `a.b.c.d:port` or `[v6]:port`. For a path bound to an interface this is the wildcard address (`0.0.0.0:56218`), not the address of the interface. `null` when unknown. |
| `remote_address` | The server address the client resolved, with the port. `null` until resolved. |
| `srtt_ms`, `min_rtt_ms` | Smoothed and smallest round-trip time of the path, in milliseconds, as numbers with a fraction. 0 when the path has no live QUIC path. |
| `cwnd_bytes`, `bytes_in_flight` | Congestion window and bytes sent but not yet acknowledged. |
| `rx_bytes`, `tx_bytes` | Bytes received and sent on the path. |
| `pkt_sent`, `pkt_recv`, `pkt_lost` | Packet counts of the path. |
| `last_error` | `null`, or `{"code": <number>, "message": "<text>"}`: the reason the path did not come up or was closed. 1004 `SERVER_UNREACHABLE` when the server did not answer on this path in time (message `no answer from the server on this path`), 1016 `PATH_UNUSABLE` when the path could not send or its interface went away (message `could not send on this interface`, `interface is down`, `interface lost its link`, `interface lost its address`, `interface was removed` or `interface is not usable`). Cleared when the path becomes `active` or `standby`; `could not send on this interface` is also cleared when the next connection attempt starts. |

The per-path counters and the session counters of `traffic` are counted
separately. The per-path counters count application packets only and are
those of the path's QUIC path: a `closed` path stays in the list, but its
counters read 0 once the QUIC connection has removed that QUIC path, and a
path that comes back counts from 0 again. So the session counters are at
least the sum over the paths, and both grow together.

**Errors**

| Code | When |
|------|------|
| -32602 `invalid params` | `handle` is missing or is not an integer. `error.data.details.param` is `"handle"`. |
| 1009 `path not found` | No path has this handle. The message is `path <handle> not found`. |
| 1000 `unavailable` | The client does not exist yet. |

### 6.7 `stats.get`

No parameters.

```json
{
  "rx_bytes": 2843,
  "tx_bytes": 9946,
  "dgram_sent": 20,
  "dgram_recv": 20,
  "dgram_lost": 0,
  "dgram_acked": 20,
  "srtt_ms": 1,
  "udp_tx_sends": 65,
  "udp_tx_datagrams": 84
}
```

The first six members are the `traffic` counters (section 6.8). `srtt_ms` is
the smoothed round-trip time of the session in whole milliseconds.
`udp_tx_datagrams` divided by `udp_tx_sends` is the average number of UDP
datagrams per send call.

### 6.8 `traffic` counters

`rx_bytes`, `tx_bytes`, `dgram_sent`, `dgram_recv`, `dgram_lost` and
`dgram_acked` are cumulative counters of the session. They are the first six
members of `stats.get` and the members of `traffic` in `status.get`.
`rx_bytes` and `tx_bytes` count the UDP payload received from and handed to
the sockets of every path, for every kind of traffic (datagram, TCP boost,
handshake and acknowledgements).

### 6.9 `stats.hybrid`

No parameters. All members are counters of the hybrid TCP lane
(see [Hybrid Mode](../website/guide/hybrid-mode.md)). The values are 0 when the
lane carries nothing.

```json
{
  "pkts_lane_tcp": 0,
  "pkts_lane_dgram": 0,
  "pkts_lane_raw": 0,
  "pkts_lane_tcp_dropped": 0,
  "tcp_flows_active": 0,
  "tcp_flows_total": 0,
  "tcp_flows_rejected": 0,
  "raw_markers_active": 0
}
```

### 6.10 `stats.reorder`

No parameters. The members describe the reorder buffer. They are 0 when the
buffer is not in use.

```json
{
  "delivered": 0,
  "too_late_drop": 0,
  "duplicate_drop": 0,
  "per_flow_limit_drop": 0,
  "pool_drop": 0,
  "reset_discard": 0,
  "gap": 0,
  "gap_filled": 0,
  "gap_timeout": 0,
  "gap_overflow": 0,
  "gap_demote": 0,
  "gap_reset": 0,
  "ack_demote": 0,
  "window_slide": 0,
  "residence_max_us": 0,
  "buffered_p50_ms": 0.0,
  "buffered_p99_ms": 0.0,
  "residence_buckets": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}
```

The first 15 members are integers. `buffered_p50_ms` and `buffered_p99_ms`
are the median and the 99th percentile of the time a packet waited in the
buffer, in milliseconds, as numbers with a fraction. They count only packets
that the buffer delivered after holding them, not packets that passed in
order. The times come from a histogram: a value is the upper bound of its
bucket (1, 2, 4, 8, 16, 32, 64, 128, 256 or 512 ms), or the longest wait
(`residence_max_us` in milliseconds) above 512 ms. Both are 0 when no packet
was held.

`residence_buckets` is that histogram: an array of 12 integers, the number of
delivered packets in each bucket. Each delivered packet is counted in exactly
one bucket. Bucket 0 counts packets that passed without waiting. Buckets 1 to
10 count packets that waited more than the previous bucket's bound and at most
their own: 1, 2, 4, 8, 16, 32, 64, 128, 256 and 512 ms. Bucket 11 counts
packets that waited more than 512 ms. The counts are cumulative for the
current connection: they restart at 0 when the connection is established
again (also within one session, see `session.reconnect_count`) and are 0
while the reorder buffer is not in use. A client treats a decrease as a reset.

### 6.11 `events.list`

Reads events from the event log (section 8), oldest first.

| Param   | Type             | Required | Description |
|---------|------------------|----------|-------------|
| `since` | integer          | no       | Return only events with a `sequence` greater than this. Default 0 (from the oldest event in the log). |
| `limit` | integer          | no       | The most events to return: 1 to 100. Default 100. |
| `types` | array of strings | no       | Return only events whose `type` matches one of these patterns (section 8.3). 1 to 16 patterns. Without it, every type is returned. |

**Request**

```json
{"jsonrpc":"2.0","id":2,"method":"events.list","params":{"since":5,"limit":2}}
```

**Result**

```json
{
  "events": [
    {
      "sequence": 6,
      "session_generation": 1,
      "timestamp": "2026-12-04T15:39:55.312Z",
      "severity": "info",
      "type": "session.authenticating",
      "message": "Session state changed to authenticating",
      "data": {"state": "authenticating", "previous_state": "connecting"}
    },
    {
      "sequence": 7,
      "session_generation": 1,
      "timestamp": "2026-12-04T15:39:55.468Z",
      "severity": "info",
      "type": "path.active",
      "message": "Path state changed to active",
      "data": {"handle": 1, "interface": "eth0", "state": "active"}
    }
  ],
  "oldest_sequence": 1,
  "latest_sequence": 11
}
```

| Member | Description |
|--------|-------------|
| `events` | The matching events, in `sequence` order. Empty when there is none. |
| `oldest_sequence` | The `sequence` of the oldest event in the log. 0 when the log is empty. |
| `latest_sequence` | The `sequence` of the newest event in the log. 0 when the log is empty. |

- When `since` is older than the log, reading starts at `oldest_sequence`.
  When `since` is `latest_sequence` or greater, `events` is empty.
- `limit` counts the returned events, after the `types` filter.
- To read everything, repeat the call with `since` set to the `sequence` of
  the last event returned, until `events` is empty.

**Errors**

| Code | When |
|------|------|
| -32602 `invalid params` | `since` is not an integer of 0 or more, `limit` is not an integer from 1 to 100, or `types` is not an array of 1 to 16 strings of 1 to 47 bytes. `error.data.details.param` names the parameter. |
| 1000 `unavailable` | The client has no event log. |

### 6.12 `events.subscribe`

Asks the endpoint to send each new event on this connection as an
`events.notify` notification.

| Param   | Type             | Required | Description |
|---------|------------------|----------|-------------|
| `since` | integer          | no       | Also send the events in the log with a `sequence` greater than this, before the new ones. Without it, only events recorded after the subscription are sent. |
| `types` | array of strings | no       | Send only events whose `type` matches one of these patterns (section 8.3). Same rules as in `events.list`. |

**Request**

```json
{"jsonrpc":"2.0","id":3,"method":"events.subscribe","params":{"since":11}}
```

**Result**

```json
{"stream_id":1,"latest_sequence":11}
```

- `stream_id` identifies the subscription in the notifications and in
  `stream.cancel`.
- `latest_sequence` is the newest `sequence` in the log at the time of the
  reply.
- The reply comes before the first notification.
- The subscription ends with `stream.cancel` or when the connection closes.
- A connection has at most one subscription. A second `events.subscribe` on
  the same connection returns `busy` (-32004). Open another connection for a
  second subscription.

A notification for one event:

```json
{"jsonrpc":"2.0","method":"events.notify","params":{"stream_id":1,"event":{"sequence":12,"session_generation":1,"timestamp":"2026-12-04T15:39:56.031Z","severity":"info","type":"path.active","message":"Path state changed to active","data":{"handle":2,"interface":"wlan0","state":"active"}}}}
```

`event` is an event record (section 8.1). For `stream.overflow`, see
section 8.5.

**Errors**

| Code | When |
|------|------|
| -32602 `invalid params` | `since` or `types` is not valid (as in `events.list`). |
| -32004 `busy` | This connection already has a subscription. |
| 1000 `unavailable` | The client has no event log. |

### 6.13 `stream.cancel`

Ends the subscription of this connection.

| Param       | Type    | Required | Description |
|-------------|---------|----------|-------------|
| `stream_id` | integer | yes      | The `stream_id` from `events.subscribe`. |

**Request**

```json
{"jsonrpc":"2.0","id":4,"method":"stream.cancel","params":{"stream_id":1}}
```

**Result**

```json
{}
```

Notifications that are still queued are discarded, and no notification
follows the reply. The connection stays open and can subscribe again.

**Errors**

| Code | When |
|------|------|
| -32602 `invalid params` | `stream_id` is missing, is not an integer, or is not the subscription of this connection. `error.data.details.param` is `"stream_id"`. |

### 6.14 Session control: `session.connect`, `session.disconnect`, `session.reconnect`

These methods start and stop the connection of a client that runs in
**persistent mode** (`[ClientManagement] Persistent = true`, see
[Configuration](../website/guide/configuration.md#clientmanagement-client-only)).
In persistent mode the client process stays running when a session ends, and
waits for the next `session.connect`. Its startup configuration does not need
a server address; when it has one, the client starts a session with it at
startup, as in the default mode. A client that is not in persistent mode does
not list the capability `session` and answers each of these methods with
`unsupported` (-32006).

**Each method answers at once.** It checks the request and schedules the work;
the outcome is never in the reply. `session.connect` and `session.reconnect`
return the number of the start they scheduled, `session_generation` (see
"Session generation" below). The reply is queued on the caller's connection
before the scheduled work runs, and on that connection it comes before every
event the request causes. The client starts or stops the session before it
handles the next request on any connection. The reply is not guaranteed to
arrive before the session starts, and nothing orders it against the replies
and events of another connection: use `session_generation` to tell which start
a status or an event belongs to. A program reads the outcome from `status.get`
(section 6.4) or from the events (section 8):

- `session.state` reads `connected`: the session is up.
- `session.state` reads anything other than `connected` and
  `session.last_error` is not `null`: this attempt failed. With reconnection
  enabled the state is `reconnecting` and the client keeps trying; otherwise
  it is `closed`. A failure the client does not retry (1003, 1005, 1014,
  described below) reads `closed` even with reconnection enabled.
- `session.state` reads `closed` and `session.last_error` is `null`: the
  session was stopped on request (for example by another program's
  `session.disconnect`) before it connected.

Because `session.last_error` is cleared when a new session starts, a value
read after `session.connect` belongs to the new attempt while
`session.generation` equals the `session_generation` of the reply.

#### `session.connect`

| Param    | Type   | Required | Description |
|----------|--------|----------|-------------|
| `config` | object | no       | The settings of the new session. Without it, the startup configuration is used. |

**Request**

```json
{"jsonrpc":"2.0","id":5,"method":"session.connect","params":{"config":{"server_addr":"vpn.example.com:443","auth_key":"<PSK>","paths":["eth0","wlan0"]}}}
```

**Result**

```json
{"session_generation":1}
```

`config` is a client configuration object with the keys of a JSON client
configuration file (see
[Configuration](../website/guide/configuration.md)). The session's settings
are the defaults plus this object. Nothing comes from the startup
configuration file or the command line, except:

- every `client_mgmt_*` key and `log_level`: the startup values always apply,
  and these keys in `config` are ignored;
- `"mode": "client"` is accepted. A server configuration (`"mode": "server"`
  or a `listen` key) is refused.

The object is checked as a configuration file is checked at startup. A key
the client does not know is ignored, and some invalid values only produce a
warning in the client log and keep their default. Strings are UTF-8. On
Windows the interface names (`paths`, `backup_paths`, `tun_name`) stay UTF-8
end to end: any name Windows allows for an adapter, up to 256 UTF-16 code
units, can be given, whatever the system code page. This API, its events and
the client log carry the whole name, except two kinds of log line, which show
a shortened name cut at a character boundary: the engine's own lines (those
marked `[lib]`, such as `handshake stalled … on path[N] (…)`) show at most
its first 15 bytes, and the `bind-winsock:` lines at most its first 63. A
name with
characters outside the system code page can be given here or in a
configuration file, but not on the `mqvpn` command line. A name in
`paths` or `backup_paths` that is longer is not refused here: the start then
fails with 1014, as for an interface that does not exist (see below).

Each `dns` entry must be an IPv4 or IPv6 address. A host name, or an address
with a zone such as `fe80::1%eth0`, is refused. On Windows a `tun_name` that
contains `"` is refused, and so is one longer than Wintun takes, 127 UTF-16
code units (`the TUN name cannot be longer than 127 characters on Windows`).

The whole request line, `config` included, is at most 64 KiB (section 1).

**Errors**

| Code | When |
|------|------|
| -32602 `invalid params` | `config` is present and is not an object. `error.data.details.param` is `"config"`. |
| 1002 `CONFIG_INVALID` | The settings are not valid. The message is the first line of the reason, as the client prints it at startup. It uses the startup wording, which names command-line options (for example `--server is required for client mode` when `config` has no `server_addr`), and it can contain values the caller sent; it never contains `auth_key`. On Windows, a `config` with no `paths` gives `paths is required on Windows: …`, because Windows has no default interface. Without `config`, a startup configuration with no server address gives `no server address in the startup configuration`. |
| 1015 `SESSION_ACTIVE` | A session exists, in any state, `reconnecting` included. Call `session.disconnect` first. |

#### `session.disconnect`

No parameters. The result is `{}`. Stops the session, whatever its state.
With no session it does nothing and still succeeds.

#### `session.reconnect`

No parameters. The result is `{"session_generation":<n>}`, as for
`session.connect`. Stops the session and starts a new one with
the same settings, as one step: no other request is handled between the stop
and the start.

| Code | When |
|------|------|
| 1001 `NOT_CONNECTED` | There is no session. |

#### Session generation

Each session start has a number, its generation. `session.generation` in
`status.get` (section 6.4) and `session_generation` in each event record
(section 8.1) tell which start a value belongs to.

- A generation means something only together with `instance_id` (section 4).
  The numbers of two runs of the client process are not related.
- Within one process, generations strictly increase. They do not always grow
  by 1.
- The start a request scheduled has exactly the `session_generation` of its
  reply. A start with a smaller number began before the request; a start with
  a larger number is a later start, for example one another program asked
  for.
- Before the reply to the next request on any connection, `status.get`
  reports the returned number in `session.generation`, unless the client
  process is exiting. Every event of that start carries the number.

#### A new session

Each start, by `session.connect` or `session.reconnect`, begins a new session:

- `session.last_error`, `session.reconnect_count`, `session.connected_at`,
  `session.uptime_seconds`, `session.next_retry_at`,
  `multipath.scheduler.applied` and `negotiated` start again from their empty
  values.
- `client_process.uptime_seconds` and the event log (section 8), with its
  `sequence` numbers, carry on.

A close that was asked for (`session.disconnect` or `session.reconnect`)
clears `session.last_error`, and its `session.closed` event has severity
`info` and `last_error` `null`. A stop signal to the process records no new
reason either. A session
that ends by itself (the server is gone, a failure with reconnection
disabled) keeps its `last_error`, and the process waits for the next
`session.connect`.

A start can fail before the client reports any state change. The client then
records `session.closed` with `previous_state` `closed` and the reason in
`last_error`: 1005 when the server address cannot be resolved, 1014 when the
session cannot be set up (for example an interface in `paths` that does not
exist). This `session.closed` and `session.generation` already carry the
number of the new start.

During `session.reconnect`, the events of the old session's close keep the old
number; the events of the new start carry the new one.

The tunnel setup on this machine (the virtual interface, routes, kill switch)
can also fail after the connection to the server is made. The session then
closes from the state it was in, its `session.closed` carries that
`previous_state`, and `last_error` is 1003. The client does not retry this
failure, even with reconnection enabled.

#### Limits

- The server name is resolved while the session starts, and the client does
  not answer any request until the resolution ends.
- When a session stops, a failure to undo a host change (routes, DNS, kill
  switch) that the client does not detect stays in place until the next
  session starts.
- On Linux, the kill switch of a client process that was killed (for
  example with SIGKILL) is removed when a persistent client starts and when
  a session starts. It stays while its process ID belongs to a running
  process: another program that reused the ID, or the killed client until
  its parent reaps it.
- Between sessions there is no tunnel and no kill switch: traffic goes out
  directly.

---

## 7. `session.last_error`

`session.last_error` is `null` or an object with `code` and `message`.

- **Branch on `code`. The `message` is for display only** and can change
  between releases or be translated.
- The codes the current client sets:

| Code | Cause |
|------|-------|
| 1003 `TUN_UNAVAILABLE` | The tunnel could not be set up on this machine (message `tunnel setup failed`). |
| 1004 `SERVER_UNREACHABLE` | A connection attempt ended because its connection handshake did not finish in time, for example because nothing answers at the server address or no path reaches it (message `handshake timed out: no answer from the server`). When the path the handshake was on could not send or its interface went away, the message is instead `handshake timed out: ` followed by that path's `last_error` message (section 6.6), for example `handshake timed out: interface is down`. With reconnect on, each attempt that ends this way reports it in the `session.reconnecting` that follows. |
| 1005 `DNS_RESOLUTION_FAILED` | A session start could not resolve the server address (message `could not resolve the server address`). |
| 1006 `TLS_HANDSHAKE_FAILED` | The server certificate was rejected (the TLS handshake failed). |
| 1007 `AUTH_FAILED` | The client received the server's 401 or 403 answer to the tunnel request. |
| 1012 `CONNECTION_CLOSED` | The connection closed with no tunnel request failing first: the server closed it, or it stopped answering after the handshake. It does not say that the server is unreachable. |
| 1013 `PROTOCOL_UNSUPPORTED` | The tunnel request failed with another answer from the server, or the connection closed before the client read the answer. A pre-shared key the server rejects usually ends here: the server closes the connection before the client reads its 401 or 403 answer. |
| 1014 `ENGINE_FAILED` | Any other failure. For example, the server assigns an IPv6 address and the inner MTU is below 1280 (message `invalid argument`); every library error outside the cases above also reads 1014. A session start that fails for any reason other than an unresolvable server address, before or after the client is created, reads 1014 with the message `session setup failed`: for example the library refuses a configuration value, memory runs out, or an interface in `paths` does not exist. |

- 1003, 1005 and the `session setup failed` case of 1014 are readable in
  persistent mode (section 6.14). In the default mode such a failure ends the
  client process.
- An earlier client reports the case of 1004 as 1012. A client of this API
  shows 1004 like 1012.
- A client must treat a code it does not know like 1014, and must not rely on
  1007 to detect a wrong key. New codes can be added in a later release.

---

## 8. Events

The client records each change of the session state, of a path's state and,
in redundant mode, of `multipath.redundant_paused` as an event, in an event
log. A program reads the log with `events.list` and
receives new events with `events.subscribe`.

- The log keeps the newest 1024 events. When it is full, each new event
  replaces the oldest one.
- Recording starts when the client process starts, before the endpoint opens,
  so the first events of a session are in the log when a program connects.
- The log lives in the client process. When the client restarts, the log is
  empty, `sequence` starts again at 1 and `instance_id` (section 4) changes.

### 8.1 Event record

```json
{"sequence":9,"session_generation":1,"timestamp":"2026-12-04T15:39:55.500Z","severity":"info","type":"session.connected","message":"Session state changed to connected","data":{"state":"connected","previous_state":"tunnel_ready"}}
```

| Member | Description |
|--------|-------------|
| `sequence` | Number of the event: 1 for the first event after the client starts, then one more for each event, whatever its type. |
| `session_generation` | The value of `session.generation` (section 6.4) when the event was recorded. `client.started` carries 0. |
| `timestamp` | Time the event was recorded, UTC, millisecond resolution, in the format of `status.get`'s `timestamp`. It follows the system clock, so a clock change can make it go backwards. Use `sequence` for the order. |
| `severity` | `info`, `warning` or `error`. |
| `type` | What happened (section 8.2). |
| `message` | Short English text for display. It can change between releases. Branch on `type`, not on `message`. |
| `data` | An object with the details of the event. Its members depend on `type`; `{}` when there are none. |

### 8.2 Event types

| Type | Severity | `data` members |
|------|----------|----------------|
| `client.started` | `info` | none |
| `session.connecting`, `session.authenticating`, `session.tunnel_ready`, `session.connected` | `info` | `state`, `previous_state` |
| `session.reconnecting` | `warning` | `state`, `previous_state`, `last_error` |
| `session.closed` | `error` when `last_error` is not null, otherwise `info` (a close that was asked for) | `state`, `previous_state`, `last_error` |
| `session.reconnect_scheduled` | `info` | `delay_seconds`, `next_retry_at` |
| `path.adding`, `path.active`, `path.standby` | `info` | `handle`, `interface`, `state`, optional `last_error` |
| `path.degraded`, `path.closed` | `warning` | `handle`, `interface`, `state`, optional `last_error` |
| `multipath.redundant_paused` | `warning` | none |
| `multipath.redundant_resumed` | `info` | none |

- `client.started` is the first event the client records. It is recorded
  once, when the client process starts.
- A `session.*` event is recorded when the session state changes. The part
  after `session.` is the new state, in the words of `session.state` in
  `status.get` (section 6.4). `state` is the new state and `previous_state`
  the old one. The first `session.connecting` has `previous_state` set to
  `starting`; in persistent mode the first state change of every session,
  the first one included, has `previous_state` set to `closed`. No
  `session.starting` event is recorded. A session start that fails before
  any state change records `session.closed` with `previous_state` `closed`
  (section 6.14).
- `last_error` is `null` or `{"code": <number>, "message": "<text>"}`, the
  same value as `session.last_error` (section 7).
- `session.reconnect_scheduled` is recorded when the client sets the time of
  its next attempt. `delay_seconds` is the wait in seconds and `next_retry_at`
  the instant the attempt starts, on the clock of `timestamp`.
- A `path.*` event is recorded when the state of a path changes. The part
  after `path.` is the new state, in the words of a path's `state` (section
  6.6). `handle` is the path's `handle`, `interface` the name of its network
  interface (`""` when it is not known or not valid UTF-8), and `state` the
  new state. `last_error` is the path's `last_error` (section 6.6) at the time
  of the event; it is absent when that is `null`.
- When a connection ends with a failure (one that sets `session.last_error`),
  a `path.*` event is also recorded, with no state change, for each path whose
  `last_error` says the server did not answer on it or it could not send. Its
  `state` is the path's current state and its `last_error` the reason. Its
  `message` says that the path did not come up, not that its state changed;
  like every `message` it is for display only (section 8.1), and the reason is
  in `last_error`, not in `message`. It is
  recorded before the `session.reconnecting` or `session.closed` event of the
  failure. None is recorded when the tunnel setup failed (1003): that is no
  path's doing.
- `multipath.redundant_paused` and `multipath.redundant_resumed` are recorded
  only in redundant mode, when `multipath.redundant_paused` in `status.get`
  (section 6.4) changes to `true` and back to `false`. When `session.state`
  changes to or from `connected`, the value returns to `false` with no
  `multipath.redundant_resumed` event. A program that shows the paused state
  clears it also on every `session.*` event.

Example `data` members:

```json
{"state":"reconnecting","previous_state":"connected","last_error":{"code":1012,"message":"connection closed"}}
```

```json
{"delay_seconds":5,"next_retry_at":"2026-12-04T15:41:07.204Z"}
```

```json
{"handle":2,"interface":"wlan0","state":"closed"}
```

```json
{"handle":1,"interface":"eth0","state":"adding","last_error":{"code":1004,"message":"no answer from the server on this path"}}
```

### 8.3 Type patterns

The `types` parameter of `events.list` and `events.subscribe` takes patterns:

- an exact type, such as `session.connected`;
- `*`, which matches every type;
- a prefix followed by `.*`, such as `path.*`, which matches every type that
  starts with the prefix and the dot.

An event is returned when it matches at least one pattern. A pattern that
matches no type is not an error.

### 8.4 Order

- `sequence` gives the order in which the client recorded the events.
- In a session, the path the connection starts on reports `path.active`
  (`path.standby` when it is a backup path) before `session.tunnel_ready`,
  and so before `session.connected`. The other paths become active after
  `session.connected`.
- A path event is recorded for each internal step of a path, and several
  steps share one state. The same type can therefore follow itself for one
  path, for example two `path.adding` events.
- When a reconnect is scheduled, `session.reconnect_scheduled` follows
  `session.reconnecting`. A client must not wait for it.
- In persistent mode a `session.closed` can be followed by a
  `session.connecting` with `previous_state` `closed`: a new session
  (section 6.14). `session.reconnect` records both, in this order.

### 8.5 Subscriptions and overflow

After `events.subscribe`, the endpoint sends each matching event as an
`events.notify` notification (section 6.12).

- The reply to `events.subscribe` comes before the first notification.
- The connection can still send requests. Their replies come back in request
  order, and notifications can come between them (section 3).
- A connection has one subscription at most.
- The endpoint keeps a queue of notifications for each subscription: up to 256
  events and 256 KiB. A program that reads slowly fills it. When the queue is
  full, new events are not queued; the endpoint counts them instead.

The endpoint reports the count in a `stream.overflow` notification, which it
sends before the events still in the queue:

```json
{"jsonrpc":"2.0","method":"stream.overflow","params":{"stream_id":1,"dropped_events":42}}
```

The events still in the queue are older than the dropped ones, and the events
queued after the notification are newer. The notification does not say where
the gap is: compare `sequence` numbers to find it, and read the missing events
again with `events.list`. An event that has left the log (section 8) cannot be
read again.

### 8.6 Following events without missing any

On one connection:

1. Call `events.list` with `since` set to 0, or to the last `sequence` the
   program has seen. Repeat with `since` set to the last `sequence` returned
   until `events` is empty.
2. Call `events.subscribe` with `since` set to the last `sequence` seen. The
   endpoint first sends the events recorded since then, then each new one.
3. If a `stream.overflow` arrives, read the missing events with `events.list`
   on the same connection, and skip a notification whose `sequence` the
   program has already seen.

Because `since` in step 2 covers the events recorded between steps 1 and 2,
no event is missed and none is received twice. Use the same `types` in every
call. `mqvpnctl events --follow` does steps 1 and 2 only: on an overflow it
reports the dropped count and carries on, without reading the missing events.

A stored `sequence` is valid only while `instance_id` (section 4) is
unchanged. A program that keeps it across connections compares the
`instance_id` of `system.hello` with the one it stored. When they differ, it
starts again with `since` set to 0 and drops the session generation it
remembers.

---

## 9. Compatibility

Within one CMP major version (`1.x`):

- The numbers and names of error codes, the names of methods and the meaning
  of existing members do not change.
- Adding members to a result, adding methods and adding error codes are
  compatible changes. A client must ignore members it does not know. It must
  treat a `session.last_error` or path `last_error` code it does not know like
  1014.
- A new method is announced in `capabilities`.
- Adding event types, adding members to an event's `data` and adding
  top-level members to an event record are compatible changes. A client must
  ignore event types and members it does not know, and must not treat the
  list of types in section 8.2 as complete.
- A member added after 1.0 is detected by its presence. Added members do not
  change `schema_version`. Added so far: `residence_buckets` in
  `stats.reorder` (section 6.10); `negotiated` in `status.get` (section 6.4);
  `last_error` in the `data` of a `path.*` event (section 8.2); a non-null
  `last_error` in a path object (section 6.6), which was always `null` before;
  a `path.*` event recorded with no state change, at the end of a failed
  connection, carrying the path's `last_error` (section 8.2).

A change that breaks these rules uses a new major version. A client uses it
only when it offers that version in `cmp_versions` (section 4); a client that
does not gets `protocol incompatible`.

---

## 10. `mqvpnctl`

`mqvpnctl` is a command-line client of this API. It does not link the mqvpn
library; it speaks the protocol of this document.

```
mqvpnctl [--endpoint EP] [--timeout SEC] [--json] <command>
```

| Command | Methods used |
|---------|--------------|
| `version` | `system.hello` |
| `status` | `status.get` |
| `paths` | `path.list` |
| `paths show HANDLE\|IFACE` | `path.list` |
| `stats` | `stats.get` |
| `stats hybrid`, `stats reorder` | `stats.hybrid`, `stats.reorder` |
| `status --watch [--interval SEC]` | `status.get`, repeated |
| `events [--since N] [--type PATTERN]... [--follow]` | `events.list`, then `events.subscribe` with `--follow` |
| `connect [--config FILE] [--no-wait]` | `session.connect`, then `status.get`, repeated |
| `disconnect` | `session.disconnect` |
| `reconnect [--no-wait]` | `session.reconnect`, then `status.get`, repeated |

Every command opens a connection and sends `system.hello` with
`cmp_versions` set to `["1.0"]`. Most commands then send one request and close
the connection. The others:

- `status --watch` keeps the connection and sends `status.get` every
  `--interval` seconds (1 to 3600, default 2) and prints each result. It runs
  until it is interrupted, an error occurs, or the endpoint closes the
  connection (`endpoint closed the connection`, exit code 1). Without `--json`, it adds
  the line `Rate: rx <X> Mbit/s, tx <Y> Mbit/s` after `Uptime`. `mqvpnctl`
  computes it from `traffic.rx_bytes` and `traffic.tx_bytes` of two results
  in a row (1 Mbit/s = 1 000 000 bit/s). The first round, and a round where a
  counter went down, print `Rate: -`. On Linux and macOS, with text output
  on a terminal, the screen is cleared before each round; otherwise rounds
  are separated by an empty line.
  `--interval` without `--watch` is a usage error.
- `events` calls `events.list` with `limit` 100 until a page is empty, and
  prints each event. `--since N` starts the list after sequence `N`; with
  `--follow`, later events are printed whatever their sequence.
  `--type PATTERN` (up to 16 times) is passed as `types` (section 8.3).
  With `--follow` it then calls `events.subscribe` on the same connection,
  with `since` set to the last sequence printed (section 8.6), and
  prints each notification until the endpoint closes the connection
  (exit code 1). `--follow` has no time limit.
  Without `--json`, each event is one line,
  `TIMESTAMP SEVERITY TYPE MESSAGE`, followed by `: ` and the `message` of
  `data.last_error` when the event has one, then by ` (INTERFACE)` for a path
  event that has an interface name, and a `stream.overflow` prints `mqvpnctl: N events were dropped` on
  stderr.
- `connect`, `disconnect` and `reconnect` need a client in persistent mode
  (section 6.14); another client answers `unsupported` (exit code 1).
  `connect --config FILE` reads `FILE` as a JSON object and sends it as
  `config`. The file and `config` as sent are each at most 60 KiB; `config`
  is written again in compact form and can be longer than the file (`1e9` is
  sent as `1000000000.0`). A file that cannot be read, is too large, or is
  not a JSON object is refused before anything is sent (exit code 2, code -32602
  with `--json`, message `cannot read the config file`,
  `config file is too large` or `config file is not a JSON object`). Only
  JSON is accepted, not the INI format.
- `connect` and `reconnect` then call `status.get` on the same connection
  every 200 ms until the session settles (section 6.14), and exit 0 when
  `session.state` is `connected`. The whole wait, connecting to the
  endpoint included, is limited to 30 seconds, or to `--timeout` seconds;
  past it they exit 8 with `timed out waiting for the client` (code -32005
  with `--json`), or with `timed out connecting to <endpoint>` when the time
  runs out while still connecting to the endpoint. A failed attempt exits 6 with the message of
  `session.last_error`; without `--json`, when the state is `reconnecting`,
  `; the client keeps retrying` is added to it. With `--json` the error object
  carries the code and message of `session.last_error` and does not tell a
  failed attempt from one the client keeps retrying; read `status.get` for
  that. A session stopped on request before it connected exits 6 with the
  message `cancelled` (code 1001). On success, the text output is
  `State: connected` and the `--json` output is the `status.get` result.
- `--no-wait` returns after the reply: exit 0, no text output, and with
  `--json` the result of the reply, `{"session_generation":<n>}`.
  `disconnect` never waits and exits 0 also when there is no session.

| Option | Description |
|--------|-------------|
| `--endpoint EP` | Endpoint path (section 2). |
| `--timeout SEC` | Seconds to wait in each step (connect, hello, request): 1 to 3600. Without it the steps wait 2, 2 and 5 seconds. For `connect` and `reconnect` without `--no-wait`, it limits the whole wait instead (default 30 seconds). |
| `--json` | Print the result as one line of JSON. |
| `-h`, `--help` | Print the usage text and exit 0. |

`paths show ARG` reads the path list. A number is a handle first: if a path has
that handle, it is shown. Otherwise, and for any other text, `ARG` is matched as an
interface name (so an interface named `7` can be selected when no path has the
handle 7). The first path with this interface name that is not `closed` is
shown, or the first match if all matches are `closed`. No match gives
`path not found` (1009, exit code 6).

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success. |
| 1 | Another failure: the connection broke after it was made, the endpoint returned an error that has no code of its own below (for example `busy`), or the output could not be written. |
| 2 | Usage error: unknown command, option or argument, a bad `--timeout`, an endpoint path that is too long, or a `--config` file that cannot be used. For the first three the usage text goes to stderr, with or without `--json`, and stdout stays empty. For a path that is too long or a `--config` file, see below. |
| 4 | Permission denied: the socket cannot be opened by this user, or the endpoint returned `permission denied`. |
| 5 | Cannot connect: no socket at the endpoint, or nothing listens on it (client not running or the endpoint is disabled). |
| 6 | The endpoint returned a domain error (code 1000 to 1999), for example `path not found` or `session active`; or the session that `connect` or `reconnect` waited for failed or was cancelled. |
| 8 | Timeout: connecting, or waiting for a reply; for `connect` and `reconnect`, the session did not settle in time. |
| 9 | Protocol error: the reply is not valid, or the versions are incompatible. |

The codes 3 and 7 are not used.

### `--json` output

- **Success:** one line on stdout. For `status`, `paths` (the object of
  `path.list`), `paths show` (one path object, as in `path.get`) and `stats` it is the
  `result` member of the reply, unchanged. `version --json` prints a summary
  object, shown below. Nothing is printed on stderr.
- `status --watch --json` prints one such line for each round.
- `events --json` prints one line with every event read:
  `{"schema_version":"1.0","events":[...],"oldest_sequence":<n>,"latest_sequence":<n>}`.
  `oldest_sequence` comes from the first `events.list` reply and
  `latest_sequence` from the last one.
- `events --follow --json` prints one event record (section 8.1) per line, and
  `{"overflow":{"dropped_events":<n>}}` for a `stream.overflow`.
- **Failure:** one line on stdout and nothing on stderr:
  `{"error":{"code":<number>,"message":"<text>","data":{"name":"<NAME>"}}}`.
  For an error returned by the endpoint, the `error` object is copied from the
  reply. For a failure inside `mqvpnctl` (cannot connect, timeout), `mqvpnctl`
  fills the same shape with a code from section 5: 1000 for cannot connect or
  a broken connection, -32003 for permission denied, -32005 for a timeout, -32002
  for an invalid reply, -32602 for an endpoint path that is too long or a
  `--config` file that cannot be used (exit code 2). The exit code is set as in the table above.
- If a message would contain bytes that are not valid UTF-8 (for example a
  name typed on the command line), the error object carries the fixed message
  of its code instead.
- A usage error about the command line (unknown command, option or argument,
  bad `--timeout`; exit code 2) prints the usage text on stderr, with or without
  `--json`, and nothing on stdout. Only the too-long endpoint path and a
  `--config` file that cannot be used print an error object with `--json`.

Without `--json`, a failure prints `mqvpnctl: <message>` on stderr. A path that
is too long prints `mqvpnctl: endpoint path too long for AF_UNIX` when it
does not fit the OS limit for a socket path (108 bytes or more on Linux), and
`mqvpnctl: endpoint path too long` when it is 280 bytes or longer; with `--json`
the same text is the `message`. `paths show` with no match prints
`mqvpnctl: path 99 not found` for a number and `mqvpnctl: path "eth9" not found`
for a name.

`mqvpnctl version --json`:

```json
{
  "schema_version": "1.0",
  "client": {"name": "mqvpnctl", "version": "0.22.0"},
  "endpoint": {
    "name": "mqvpn-client",
    "version": "0.22.0",
    "cmp_version": "1.0",
    "role": "user",
    "capabilities": ["status", "paths", "stats", "events"]
  }
}
```

A failure with `--json`, with the client not running (exit code 5):

```json
{"error":{"code":1000,"message":"cannot connect to /run/mqvpn/client.sock (client not running?)","data":{"name":"MQVPN_CLIENT_UNAVAILABLE"}}}
```
