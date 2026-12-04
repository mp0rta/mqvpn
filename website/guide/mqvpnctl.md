# mqvpnctl

`mqvpnctl` shows what a running mqvpn client is doing: whether it is connected, which network connections (paths) it uses, how fast each one answers, and how much data has passed. It only reads. It cannot change the connection.

## Turn it on

The client does not offer this by default. Add this to the client configuration and restart the client:

```ini
[ClientManagement]
Enabled = true
```

The other keys (`Endpoint`, `SocketMode`, `SocketGroup`) are described in [Configuration → `[ClientManagement]`](./configuration#clientmanagement-client-only). The default socket path is `/run/mqvpn/client.sock` on Linux, `/var/run/mqvpn/client.sock` on macOS and `%ProgramData%\mqvpn\client.sock` on Windows.

On Linux and macOS, run `mqvpnctl` as root or as a user in the socket's group. On Windows, open an elevated (Administrator) prompt for both the client and `mqvpnctl`.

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
| 2 | Wrong command or option. The usage text is printed on standard error, also with `--json`. |
| 4 | Permission denied. |
| 5 | Cannot connect to the client. |
| 6 | The client reported an error, for example an unknown path. |
| 8 | Timeout. |
| 9 | The reply was not valid, or the versions do not match. |

Use `--timeout SECONDS` to change how long `mqvpnctl` waits in each step.

## Troubleshooting

**`mqvpnctl: cannot connect to /run/mqvpn/client.sock (client not running?)`** (exit code 5). There is no socket at that path. The client is not running, it has not started connecting yet, `[ClientManagement] Enabled` is not `true`, or the client uses another `Endpoint`. The client logs why it could not create the socket, for example when the socket's directory is writable by other users.

**`mqvpnctl: permission denied connecting to ...`** (exit code 4). Your user may not open the socket. Run `mqvpnctl` as root, or as a user in the socket's group (`SocketGroup`). On Windows, use an elevated prompt.

**`mqvpnctl: timed out ...`** (exit code 8). The client did not answer in time. Try a longer `--timeout`.

**`mqvpnctl: path 99 not found`** (exit code 6). The handle or interface name is not in `mqvpnctl paths`.

**`Last error` shows `protocol error` although the key is wrong.** The server closes the connection before the client reads its "authentication failed" answer, so the client usually reports `protocol error` (code 1013). Check the key in the server's log and configuration.
