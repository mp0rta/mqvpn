# mqvpnctl

`mqvpnctl` shows what a running mqvpn client is doing: whether it is connected, which network connections (paths) it uses, how fast each one answers, and how much data has passed. When the client runs in persistent mode, `mqvpnctl` can also connect, disconnect and reconnect it.

## Turn it on

The client does not offer this by default. Add this to the client configuration and restart the client:

```ini
[ClientManagement]
Enabled = true
```

To start and stop the connection with `mqvpnctl`, also set `Persistent = true` (see [Connect and disconnect](#connect-and-disconnect)). The other keys (`Endpoint`, `SocketMode`, `SocketGroup`) are described in [Configuration → `[ClientManagement]`](./configuration#clientmanagement-client-only). The default socket path is `/run/mqvpn/client.sock` on Linux, `/var/run/mqvpn/client.sock` on macOS and `%ProgramData%\mqvpn\client.sock` on Windows.

On Linux and macOS, run `mqvpnctl` as root or as a user in the socket's group. On Windows, run `mqvpnctl` from an elevated (Administrator) prompt, or as a member of the socket's group (`SocketGroup`). The client itself needs an elevated prompt, or runs as a [desktop service](./desktop-service).

If you set a different `Endpoint`, tell `mqvpnctl` where it is with `--endpoint PATH` or the `MQVPN_CLIENT_ENDPOINT` environment variable.

## Commands

### `mqvpnctl status`

Shows the connection and the paths.

```
$ mqvpnctl status
State: connected
Server: vpn.example.com:4433 (203.0.113.10)
Tunnel: mqvpn0 up 10.0.0.2 mtu 1382
Uptime: 3s
Scheduler: wlb (server applied: minrtt)
Last error: -
Next retry: -

HANDLE   IFACE            STATE      RTT        RX             TX
1        eth0             active     1.45 ms    2498           1018
2        wlan0            active     0.23 ms    118            1652
```

| Line | Meaning |
|---|---|
| `State` | `starting`, `connecting`, `authenticating`, `tunnel_ready`, `connected`, `reconnecting` or `closed`. |
| `Server` | The server name and port from your configuration, and the address it resolved to. |
| `Tunnel` | The name of the virtual network interface, whether it is up, its address and its MTU (the largest packet it carries). |
| `Uptime` | Seconds since the connection was made. `-` when not connected. |
| `Scheduler` | How the client spreads traffic over the paths. If the server uses a different one, it is shown in parentheses. |
| `Last error` | The last reason a connection failed, with its code. `-` if none. A wrong key usually shows as `protocol error` (see Troubleshooting). |
| `Next retry` | When the client tries again. Shown only while `reconnecting`. |

The path table has one row per path:

| Column | Meaning |
|---|---|
| `HANDLE` | A number for the path. Use it with `mqvpnctl paths show`. |
| `IFACE` | The network interface of the path. |
| `STATE` | `active`, `standby` (kept in reserve), `degraded`, `adding` or `closed`. |
| `RTT` | Round-trip time: how long a packet takes to reach the server and come back. |
| `RX`, `TX` | Bytes received and sent on the path. |

A path whose interface has disappeared stays in the table as `closed` until the same slot is used again or the client stops. While `State` is `reconnecting`, the table still shows the paths of the last connection, so trust the path states only when `State` is `connected`.

#### Keep the status on screen

`mqvpnctl status --watch` shows the status again every 2 seconds, until you press Ctrl+C. `--interval SECONDS` changes the wait (1 to 3600 seconds). On Linux and macOS terminals, the screen is cleared before each update. Elsewhere, an empty line separates the updates.

```
$ mqvpnctl status --watch --interval 5
State: connected
Server: vpn.example.com:4433 (203.0.113.10)
Tunnel: mqvpn0 up 10.0.0.2 mtu 1382
Uptime: 128s
Rate: rx 12.4 Mbit/s, tx 1.3 Mbit/s
Scheduler: wlb (server applied: minrtt)
Last error: -
Next retry: -

HANDLE   IFACE            STATE      RTT        RX             TX
1        eth0             active     1.45 ms    151023417      14200133
2        wlan0            active     0.23 ms    48871202       5021954
```

The extra `Rate` line is the speed of the whole connection since the previous update: data received (`rx`) and sent (`tx`), in megabits per second. It shows `-` on the first update, because there is nothing to compare with yet.

### `mqvpnctl paths`

Shows the path table only. `mqvpnctl paths show HANDLE` or `mqvpnctl paths show IFACE` shows every detail of one path. A number is taken as a handle first. If no path has that handle, it is taken as an interface name:

```
$ mqvpnctl paths show eth0
handle: 1
path_id: 0
interface: eth0
state: active
local_address: 0.0.0.0:56218
remote_address: 203.0.113.10:4433
srtt_ms: 1.45
min_rtt_ms: 0.07
cwnd_bytes: 47611
bytes_in_flight: 0
rx_bytes: 2498
tx_bytes: 1018
pkt_sent: 33
pkt_recv: 67
pkt_lost: 0
last_error: -
```

`srtt_ms` is the recent average round-trip time and `min_rtt_ms` the shortest one seen. `cwnd_bytes` is how much data the path may have in transit at once, and `bytes_in_flight` is how much is in transit now. `pkt_*` count packets. `local_address` is the address the path's socket is bound to. For a path bound to an interface this is the wildcard address `0.0.0.0`.

### `mqvpnctl stats`

Shows the traffic counters of the whole connection.

```
$ mqvpnctl stats
rx_bytes: 1680
tx_bytes: 9946
dgram_sent: 20
dgram_recv: 20
dgram_lost: 0
dgram_acked: 20
srtt_ms: 1
udp_tx_sends: 65
udp_tx_datagrams: 84
```

`rx_bytes` and `tx_bytes` are bytes received and sent. `dgram_*` count datagrams sent, received, lost and acknowledged. `srtt_ms` is the round-trip time of the connection. `mqvpnctl stats hybrid` shows the counters of [hybrid mode](./hybrid-mode), and `mqvpnctl stats reorder` those of the reorder buffer. Both are 0 when the feature carries nothing.

### `mqvpnctl events`

Shows what has happened to the connection: when the client started, each change of the connection state, and each change of a path. The client keeps the last 1024 events. They start again from the beginning when the client restarts.

```
$ mqvpnctl events
2026-12-04T15:39:55.120Z info client.started Client started
2026-12-04T15:39:55.121Z info path.adding Path state changed to adding (eth0)
2026-12-04T15:39:55.121Z info path.adding Path state changed to adding (wlan0)
2026-12-04T15:39:55.124Z info session.connecting Session state changed to connecting
2026-12-04T15:39:55.312Z info session.authenticating Session state changed to authenticating
2026-12-04T15:39:55.468Z info path.active Path state changed to active (eth0)
2026-12-04T15:39:55.470Z info session.tunnel_ready Session state changed to tunnel_ready
2026-12-04T15:39:55.500Z info session.connected Session state changed to connected
2026-12-04T15:39:55.512Z info path.adding Path state changed to adding (wlan0)
2026-12-04T15:39:56.031Z info path.active Path state changed to active (wlan0)
```

Each line shows the time (UTC), how serious the event is (`info`, `warning` or `error`), the kind of event, and a short description. When the event has a reason, such as why a connection attempt failed, the description is followed by a colon and the reason, for example `Path did not come up: no answer from the server on this path`. Events about a path end with the network interface in parentheses. A path can show `path.adding` more than once while it is being set up.

The kinds of events:

| Kind | Meaning |
|---|---|
| `client.started` | The client started. |
| `session.connecting` … `session.closed` | The connection state changed. The word after `session.` is the new state, as in the `State` line of `mqvpnctl status`. |
| `session.reconnect_scheduled` | The client could not connect, or lost the connection, and set a time to try again. |
| `path.adding` … `path.closed` | A path changed, or a path did not come up when a connection attempt failed. The word after `path.` is the path's state, as in the `STATE` column of `mqvpnctl status`. |

Options:

- `--follow` keeps running after the list and prints each new event as it happens, until you press Ctrl+C.
- `--type KIND` shows only one kind of event. A kind that ends in `.*` matches every kind that starts the same way: `mqvpnctl events --type 'path.*'` shows only path events. You can give `--type` up to 16 times.
- `--since N` shows only the events after event number `N`. The numbers appear in the `--json` output as `sequence`. `--since` applies to the events the client already has. With `--follow`, events that happen later are always printed.

If `mqvpnctl events --follow` cannot keep up, the client skips some events and `mqvpnctl` prints `mqvpnctl: 42 events were dropped`. Run `mqvpnctl events` to see the full list.

### Connect and disconnect

`mqvpnctl connect`, `mqvpnctl disconnect` and `mqvpnctl reconnect` work only when the client runs in persistent mode:

```ini
[ClientManagement]
Enabled = true
Persistent = true
```

In persistent mode the client keeps running when the connection ends, and waits for `mqvpnctl connect`. `[Server] Address` may be left out of its configuration. If it is there, the client connects at startup, as usual. A client without `Persistent = true` answers these commands with `unsupported` (exit code 1).

Anyone who can open the socket can connect the client to a server of their choice, with their own DNS servers and routes. Choose `SocketGroup` with care.

```
$ mqvpnctl connect
State: connected
```

- `mqvpnctl connect` connects with the settings the client started with. It waits until the connection is up and prints `State: connected`, or prints why it failed. If the client is already connected, or is trying to reconnect, it fails with `session active`: run `mqvpnctl disconnect` first.
- `mqvpnctl connect --config FILE` connects with the settings in `FILE` instead. The file must be a JSON client configuration, as described in [Configuration](./configuration), of at most 60 KiB. The same limit applies to the settings as `mqvpnctl` sends them: a number written as `1e9` is sent as `1000000000.0`, so a file with many such numbers can go over it. The INI format is not accepted. The connection uses only the settings in this file and the defaults; the `[ClientManagement]` settings and the log level stay as the client started.
- `mqvpnctl disconnect` ends the connection, or stops the client trying to reconnect. It does not wait, and it succeeds also when the client is not connected.
- `mqvpnctl reconnect` ends the connection and connects again with the same settings, then waits like `connect`. It fails with `not connected` when there is no connection to restart.

`connect` and `reconnect` wait up to 30 seconds. `--timeout SECONDS` changes how long they wait in total. Add `--no-wait` to return as soon as the client has accepted the command; then check the result with `mqvpnctl status`.

When a connection attempt fails, `mqvpnctl` prints the reason (the same as `Last error` in `mqvpnctl status`) and exits with code 6. If the client keeps trying to reconnect, the message ends with `the client keeps retrying`. If someone else disconnected the client while `mqvpnctl` was waiting, it prints `cancelled`.

While the client is not connected, nothing goes through the VPN and `KillSwitch` blocks nothing: traffic goes out directly. `mqvpnctl status` shows `State: closed`.

### `mqvpnctl version`

Shows the version of `mqvpnctl` and of the client, and which parts of the API the client offers.

## For scripts

Add `--json` to print the result as one line of JSON. The field names are described in the [client management API reference](https://github.com/mp0rta/mqvpn/blob/main/docs/client-mgmt-api.md).

```
$ mqvpnctl stats --json
{"rx_bytes":1680,"tx_bytes":9946,"dgram_sent":20,"dgram_recv":20,"dgram_lost":0,"dgram_acked":20,"srtt_ms":1,"udp_tx_sends":65,"udp_tx_datagrams":84}
```

On a failure, `--json` prints `{"error":{"code":...,"message":"..."}}` on standard output. Scripts should check the exit code.

| Exit code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Another failure. |
| 2 | Wrong command or option. The usage text is printed on standard error, also with `--json`. Also a `--config` file that cannot be read, is too large or is not a JSON object. |
| 4 | Permission denied. |
| 5 | Cannot connect to the client. |
| 6 | The client reported an error, for example an unknown path, or the connection that `connect` or `reconnect` waited for failed. |
| 8 | Timeout. For `connect` and `reconnect`, the connection was not up in time. |
| 9 | The reply was not valid, or the versions do not match. |

Use `--timeout SECONDS` to change how long `mqvpnctl` waits in each step. For `connect` and `reconnect`, it is the limit for the whole wait.

`mqvpnctl connect --json` and `mqvpnctl reconnect --json` print the output of `mqvpnctl status --json` once connected. On a failure, the error object has the code and message of the last error, and does not say whether the client keeps retrying; run `mqvpnctl status --json` to find out.

## Troubleshooting

**`mqvpnctl: cannot connect to /run/mqvpn/client.sock (client not running?)`** (exit code 5). There is no socket at that path. The client is not running, it has not started connecting yet, `[ClientManagement] Enabled` is not `true`, or the client uses another `Endpoint`. The client logs why it could not create the socket, for example when the socket's directory is writable by other users.

**`mqvpnctl: permission denied connecting to ...`** (exit code 4). Your user may not open the socket. Run `mqvpnctl` as root, or as a user in the socket's group (`SocketGroup`). If you were just added to the group, sign out and sign in again. On Windows, use an elevated prompt or a member of the group. If members of the group still get this error on Windows, a policy may have removed the "Bypass traverse checking" right from users (see [Desktop service](./desktop-service)).

**`mqvpnctl: timed out ...`** (exit code 8). The client did not answer in time. Try a longer `--timeout`.

**`mqvpnctl: unsupported`** (exit code 1) after `connect`, `disconnect` or `reconnect`. The client does not run in persistent mode. Set `Persistent = true` under `[ClientManagement]` and restart the client.

**`mqvpnctl: session active`** (exit code 6). The client is already connected, or is trying to reconnect. Run `mqvpnctl disconnect` first.

**`mqvpnctl connect` does not answer for a while.** The client looks up the server name while it starts the connection, and does not answer any `mqvpnctl` command until the lookup ends.

**`mqvpnctl: path 99 not found`** (exit code 6). The handle or interface name is not in `mqvpnctl paths`.

**`Last error` shows `protocol error` although the key is wrong.** The server closes the connection before the client reads its "authentication failed" answer, so the client usually reports `protocol error` (code 1013). Check the key in the server's log and configuration.
