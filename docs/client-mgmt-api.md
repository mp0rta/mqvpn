# mqvpn Client Management API — Wire Protocol Reference

A running mqvpn client can expose a local management endpoint. Programs on the
same machine, such as `mqvpnctl` or a GUI, connect to it to read the
connection state, the paths and the traffic counters. This document is the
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
  request order.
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

`mqvpnctl` takes the endpoint from `--endpoint`, then from the environment
variable `MQVPN_CLIENT_ENDPOINT`, then from the OS default.

### Access control

- **Linux and macOS:** the socket's group is `SocketGroup` (default: the
  client's group) and its mode is `SocketMode` (default `0660`). The parent directory must be owned by root
  (or by the user the client runs as) and must not be writable by group or
  others. Otherwise the endpoint is not created and the client keeps running
  without it.
- **Windows:** the socket and its directory allow only SYSTEM and
  Administrators. Run the client and `mqvpnctl` from an elevated (Administrator)
  prompt. `SocketMode` and `SocketGroup` are ignored.

A connection from a permitted user has the role `admin`. In CMP 1.0 every
method requires the role `admin`.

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
  "endpoint_version": "0.21.0",
  "cmp_version": "1.0",
  "role": "admin",
  "capabilities": ["status", "paths", "stats"]
}
```

- `cmp_version` is one of the versions the caller sent in `cmp_versions`.
  The endpoint replies with a version it speaks that is in the caller's list.
  If there is none, it returns `protocol incompatible`.
- `endpoint_version` is the mqvpn version of the client.
- `role` is the role of this connection (`admin`).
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
protocol errors of CMP. Codes 1000 to 1014 describe the state of the client; they
are the codes used in `session.last_error` and in the domain errors of
section 6.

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

The table has 27 codes. An endpoint sends only some of them today:

- **Protocol errors sent by the endpoint:** -32700, -32600, -32601, -32602,
  -32603, -32000 (a reply that would exceed 256 KiB is replaced by this error),
  -32001, -32002, -32003, -32004. A request line over 64 KiB gets
  `invalid request` with the message `request line exceeds 65536 bytes`, and the
  connection is then closed.
- **-32005 `TIMEOUT`** is produced by `mqvpnctl` for its own timeouts. The
  endpoint does not send it. **-32006 `UNSUPPORTED`** is reserved for a
  platform that cannot provide a method; no current platform returns it.
- **1000 and 1009** are the domain errors of the read methods (section 6).
- **1006, 1007, 1012, 1013, 1014** appear in `session.last_error` of the
  current client (section 7). **1004** is reserved for it: the current client
  does not set it, and a client of this API must still handle it.
- **1001, 1002, 1003, 1005, 1008, 1010, 1011** are defined and not sent by
  any current client.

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

A method that is not in the table returns `method not found` (-32601).

**Read methods do not report the VPN state as an error.** A client that is
reconnecting, has lost every path or has never connected still answers.
The state is in the result. The only domain errors the read methods return are:

- `path.get` with a handle that is not in the path list: `path not found` (1009).
- `path.list`, `path.get`, `stats.get`, `stats.hybrid` and `stats.reorder`
  when the client has not been created yet: `unavailable` (1000).
  `status.get` answers without a client: it reports the session state
  `starting` (see section 6.4 for when a client can report it).

Every read method can also return the protocol errors of section 5, for
example `invalid params` for a `params` that is not an object, or
`internal error` when the endpoint runs out of memory.

### 6.1 `system.version`

```json
{"endpoint_name":"mqvpn-client","endpoint_version":"0.21.0","cmp_version":"1.0"}
```

`cmp_version` is the version this endpoint implements.

### 6.2 `system.capabilities`

```json
{"capabilities":["status","paths","stats"]}
```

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
    "version": "0.21.0",
    "pid": 4242,
    "uptime_seconds": 3,
    "state": "running"
  },
  "session": {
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
    "rx_bytes": 1680,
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
    "standby_path_count": 0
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
| `client_process` | `version`, `pid`, `uptime_seconds` (seconds since the client process started) of the client process, and `state` (`"running"`). |
| `session.state` | One of `starting` (reserved for a client that has no session object yet; the current client answers only after it has started connecting, so it does not report it), `connecting`, `authenticating`, `tunnel_ready`, `connected`, `reconnecting`, `closed`. |
| `session.health` | `healthy` while `state` is `connected`, otherwise `unknown`. |
| `session.connected_at` | The instant the session was established, or `null` when not connected. It stays the same value for the life of the session. A change of the system clock larger than about two seconds moves it with the clock; a smaller change is not followed, so it can differ from `timestamp` minus `uptime_seconds` by up to about two seconds. |
| `session.uptime_seconds` | Whole seconds the session has been established, always the true elapsed time (no system clock change affects it); 0 when not connected. |
| `session.reconnect_count` | Number of times the session was established again after it had been established once. Failed attempts are not counted. |
| `session.next_retry_at` | The instant the next attempt starts, expressed on the clock of `timestamp`. It stays the same value for the length of the wait. A change of the system clock larger than about two seconds moves it with the clock; a smaller change is not followed. Not null only while `state` is `reconnecting`. |
| `session.last_error` | `null`, or `{"code": <number>, "message": "<text>"}` for the last connection failure. Cleared when a session is established again. See section 7. |
| `server` | `host` and `port` as configured (`host` is `""` if its name is not valid UTF-8), `resolved_address` (null until the address is resolved), and `authenticated` (true in `tunnel_ready` and `connected`). |
| `tunnel` | `name` (`""` if unknown or not valid UTF-8), `state` (`up` or `down`), `mtu`, `ipv4` and `ipv6` (null when none), and the flag pairs `routes`, `dns`, `kill_switch`. |
| `traffic` | Session counters (section 6.8). `null` when no client exists. |
| `multipath.scheduler` | `requested` is the scheduler in the client configuration. `applied` is the one the server reports. It is null until the server tells the client. |
| `multipath.congestion_control` | Configured congestion controller name. |
| `multipath.configured_path_count`, `active_path_count`, `standby_path_count` | Number of entries in `paths`, and how many of them are `active` and `standby`. |
| `paths` | The same objects as `path.list` (section 6.5). Empty when there is no client. |

A name that is not valid UTF-8 (`server.host`, `tunnel.name`, a path's `interface`) is reported as `""`.

The path states and the three path counts describe the last connection until the next attempt starts. While `session.state` is `reconnecting`, paths can still read `active`. Treat them as meaningful only while `session.state` is `connected`.

The flag pairs `routes` (`managed`, `applied`), `dns` (`managed`, `applied`)
and `kill_switch` (`enabled`, `active`) follow one rule per member: a boolean
when the platform reports it, `null` when it reports it but has no value now,
and **the member is left out** when the platform does not report it. A client
must treat a missing member like `null`.

The endpoint opens when the client starts connecting, so the first state a program can read is `connecting`. Until then there is no socket, and `mqvpnctl` exits with code 5 (cannot connect). A client with no session object at all answers `starting`, `traffic` set to `null` and an empty `paths` array; the current client does not do this.

During a reconnect, the session part looks like this (a test endpoint with a
fixed fake state; the values are made up):

```json
{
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
| `interface` | Name of the network interface the path is bound to. On Windows the name is converted to UTF-8. |
| `state` | `adding`, `active`, `degraded`, `standby`, `closed` or `unknown`. |
| `local_address` | The address the path's socket is bound to, as `a.b.c.d:port` or `[v6]:port`. For a path bound to an interface this is the wildcard address (`0.0.0.0:56218`), not the address of the interface. `null` when unknown. |
| `remote_address` | The server address the client resolved, with the port. `null` until resolved. |
| `srtt_ms`, `min_rtt_ms` | Smoothed and smallest round-trip time of the path, in milliseconds, as numbers with a fraction. 0 when the path has no live QUIC path. |
| `cwnd_bytes`, `bytes_in_flight` | Congestion window and bytes sent but not yet acknowledged. |
| `rx_bytes`, `tx_bytes` | Bytes received and sent on the path. |
| `pkt_sent`, `pkt_recv`, `pkt_lost` | Packet counts of the path. |
| `last_error` | Always `null`. Reserved for a per-path error. |

The per-path counters and the session counters of `traffic` are counted
separately; do not expect them to add up.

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
  "rx_bytes": 1680,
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

No parameters. All members are counters of the reorder buffer. They are 0 when
the buffer is not in use.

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
  "residence_max_us": 0
}
```

---

## 7. `session.last_error`

`session.last_error` is `null` or an object with `code` and `message`.

- **Branch on `code`. The `message` is for display only** and can change
  between releases or be translated.
- The codes the current client sets:

| Code | Cause |
|------|-------|
| 1006 `TLS_HANDSHAKE_FAILED` | The server certificate was rejected (the TLS handshake failed). |
| 1007 `AUTH_FAILED` | The client received the server's 401 or 403 answer to the tunnel request. |
| 1012 `CONNECTION_CLOSED` | The connection closed with no tunnel request failing first: the server is gone or unreachable, or the handshake never completed. |
| 1013 `PROTOCOL_UNSUPPORTED` | The tunnel request failed with another answer from the server, or the connection closed before the client read the answer. A pre-shared key the server rejects usually ends here: the server closes the connection before the client reads its 401 or 403 answer. |
| 1014 `ENGINE_FAILED` | Any other failure. For example, the server assigns an IPv6 address and the inner MTU is below 1280 (message `invalid argument`); every library error outside the cases above also reads 1014. |

- **Reserved, not set by the current client:** 1004 `SERVER_UNREACHABLE` (the
  client never reports a timeout; an unreachable server gives 1012).
- A client must treat a code it does not know like 1014, and must not rely on
  1007 to detect a wrong key. New codes can be added in a later release.

---

## 8. Compatibility

Within one CMP major version (`1.x`):

- The numbers and names of error codes, the names of methods and the meaning
  of existing members do not change.
- Adding members to a result, adding methods and adding error codes are
  compatible changes. A client must ignore members it does not know. It must
  treat a `session.last_error` code it does not know like 1014.
- A new method is announced in `capabilities`.

A change that breaks these rules uses a new major version. A client uses it
only when it offers that version in `cmp_versions` (section 4); a client that
does not gets `protocol incompatible`.

---

## 9. `mqvpnctl`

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

Every command opens a connection, sends `system.hello` with `cmp_versions`
set to `["1.0"]`, sends one request and closes the connection.

| Option | Description |
|--------|-------------|
| `--endpoint EP` | Endpoint path (section 2). |
| `--timeout SEC` | Seconds to wait in each step (connect, hello, request): 1 to 3600. Without it the steps wait 2, 2 and 5 seconds. |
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
| 2 | Usage error: unknown command, option or argument, a bad `--timeout`, or an endpoint path that is too long. For the first three the usage text goes to stderr, with or without `--json`, and stdout stays empty. For a path that is too long, see below. |
| 4 | Permission denied: the socket cannot be opened by this user, or the endpoint returned `permission denied`. |
| 5 | Cannot connect: no socket at the endpoint, or nothing listens on it (client not running or the endpoint is disabled). |
| 6 | The endpoint returned a domain error (code 1000 to 1999), for example `path not found`. |
| 8 | Timeout: connecting, or waiting for a reply. |
| 9 | Protocol error: the reply is not valid, or the versions are incompatible. |

The codes 3 and 7 are not used.

### `--json` output

- **Success:** one line on stdout. For `status`, `paths` (the object of
  `path.list`), `paths show` (one path object, as in `path.get`) and `stats` it is the
  `result` member of the reply, unchanged. `version --json` prints a summary
  object, shown below. Nothing is printed on stderr.
- **Failure:** one line on stdout and nothing on stderr:
  `{"error":{"code":<number>,"message":"<text>","data":{"name":"<NAME>"}}}`.
  For an error returned by the endpoint, the `error` object is copied from the
  reply. For a failure inside `mqvpnctl` (cannot connect, timeout), `mqvpnctl`
  fills the same shape with a code from section 5: 1000 for cannot connect or
  a broken connection, -32003 for permission denied, -32005 for a timeout, -32002
  for an invalid reply, -32602 for an endpoint path that is too long (exit
  code 2). The exit code is set as in the table above.
- If a message would contain bytes that are not valid UTF-8 (for example a
  name typed on the command line), the error object carries the fixed message
  of its code instead.
- A usage error about the command line (unknown command, option or argument,
  bad `--timeout`; exit code 2) prints the usage text on stderr, with or without
  `--json`, and nothing on stdout. Only the too-long endpoint path prints an
  error object with `--json`.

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
  "client": {"name": "mqvpnctl", "version": "0.21.0"},
  "endpoint": {
    "name": "mqvpn-client",
    "version": "0.21.0",
    "cmp_version": "1.0",
    "role": "admin",
    "capabilities": ["status", "paths", "stats"]
  }
}
```

A failure with `--json`, with the client not running (exit code 5):

```json
{"error":{"code":1000,"message":"cannot connect to /run/mqvpn/client.sock (client not running?)","data":{"name":"MQVPN_CLIENT_UNAVAILABLE"}}}
```
