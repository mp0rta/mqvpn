# mqvpnctl

`mqvpnctl` は、動作中の mqvpn クライアントの様子を表示するツールです。接続できているか、どのネットワーク接続（パス）を使っているか、各パスの応答の速さ、流れたデータ量がわかります。クライアントを常駐モードで動かしている場合は、`mqvpnctl` から接続・切断・再接続もできます。

## 有効にする

この機能は既定では無効です。クライアントの設定に次を追加して、クライアントを再起動してください。

```ini
[ClientManagement]
Enabled = true
```

`mqvpnctl` から接続を開始・終了するには、`Persistent = true` も設定します（[接続と切断](#connect-and-disconnect)を参照）。そのほかのキー（`Endpoint`、`SocketMode`、`SocketGroup`）は[設定 → `[ClientManagement]`](./configuration#clientmanagement-client-only)を参照してください。ソケットの既定のパスは、Linux が `/run/mqvpn/client.sock`、macOS が `/var/run/mqvpn/client.sock`、Windows が `%ProgramData%\mqvpn\client.sock` です。

Linux と macOS では、root か、ソケットのグループに属するユーザーで `mqvpnctl` を実行します。Windows では、管理者として開いたプロンプトから、またはソケットのグループ（`SocketGroup`）に属するユーザーで `mqvpnctl` を実行します。クライアント本体は管理者として開いたプロンプトから実行するか、[デスクトップ用サービス](./desktop-service)として動かします。

`Endpoint` を変更した場合は、`--endpoint パス` か環境変数 `MQVPN_CLIENT_ENDPOINT` で `mqvpnctl` に場所を伝えます。

## コマンド

### `mqvpnctl status`

接続とパスの状態を表示します。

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

| 行 | 意味 |
|---|---|
| `State` | `starting`、`connecting`、`authenticating`、`tunnel_ready`、`connected`、`reconnecting`、`closed` のいずれか。 |
| `Server` | 設定したサーバー名とポート、および名前解決したアドレス。 |
| `Tunnel` | 仮想ネットワークインターフェースの名前、稼働状態、アドレス、MTU（一度に運べる最大のパケットサイズ）。 |
| `Uptime` | 接続してからの秒数。接続していないときは `-`。 |
| `Scheduler` | クライアントがパスへ通信を振り分ける方式。サーバーが別の方式を使っている場合は、かっこ内に表示します。 |
| `Last error` | 最後に接続が失敗した理由とそのコード。なければ `-`。キーが間違っているときは、通常 `protocol error` と表示されます（トラブルシューティングを参照）。 |
| `Next retry` | 次に再接続を試す時刻。`reconnecting` の間だけ表示します。 |

パスの表は、パス 1 本につき 1 行です。

| 列 | 意味 |
|---|---|
| `HANDLE` | パスの番号。`mqvpnctl paths show` で使います。 |
| `IFACE` | パスのネットワークインターフェース。 |
| `STATE` | `active`、`standby`（待機中）、`degraded`、`adding`、`closed` のいずれか。 |
| `RTT` | 往復時間。パケットがサーバーに届いて戻ってくるまでの時間です。 |
| `RX`、`TX` | そのパスで受信・送信したバイト数。 |

インターフェースがなくなったパスは、同じ枠が再利用されるかクライアントが停止するまで、`closed` として表に残ります。`State` が `reconnecting` の間、表には最後の接続のパスがそのまま表示されます。パスの状態は、`State` が `connected` のときだけ信頼してください。

#### 状態を表示し続ける

`mqvpnctl status --watch` は、Ctrl+C を押すまで 2 秒ごとに状態を表示し直します。間隔は `--interval 秒数` で変更できます（1〜3600 秒）。LinuxとmacOSのターミナルでは、表示し直すたびに画面を消去します。それ以外では、更新の間に空行を入れます。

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

追加される `Rate` の行は、前回の表示からの接続全体の速度です。受信（`rx`）と送信（`tx`）を、メガビット毎秒で表示します。最初の表示では比べる値がまだないため、`-` になります。

### `mqvpnctl paths`

パスの表だけを表示します。`mqvpnctl paths show HANDLE` または `mqvpnctl paths show IFACE` は、1 本のパスの詳細を表示します。数字は、まず番号として扱います。その番号のパスがなければ、インターフェース名として扱います。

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

`srtt_ms` は最近の往復時間の平均、`min_rtt_ms` は観測した中で最短の往復時間です。`cwnd_bytes` はそのパスが一度に送信中にできるデータ量、`bytes_in_flight` は今送信中のデータ量です。`pkt_*` はパケット数です。`local_address` はパスのソケットが結び付いているアドレスです。インターフェースに結び付けたパスでは、ワイルドカードアドレス `0.0.0.0` になります。

### `mqvpnctl stats`

接続全体の通信量のカウンターを表示します。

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

`rx_bytes` と `tx_bytes` は受信・送信したバイト数です。`dgram_*` は、送信・受信・損失・確認応答されたデータグラムの数です。`srtt_ms` は接続全体の往復時間です。`mqvpnctl stats hybrid` は[TCP boost](./hybrid-mode) のカウンター、`mqvpnctl stats reorder` は並べ替えバッファのカウンターを表示します。その機能で通信がなければ、どちらも 0 です。

### `mqvpnctl events`

接続に起きたことを表示します。クライアントの起動、接続状態の変化、パスの変化がわかります。クライアントは直近の 1024 件のイベントを保持します。クライアントを再起動すると、最初からやり直しになります。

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

各行には、時刻（UTC）、重要度（`info`、`warning`、`error`）、イベントの種類、短い説明が並びます。接続に失敗した理由のように、イベントに理由があるときは、説明の後にコロンと理由が続きます（例: `Path did not come up: no answer from the server on this path`）。パスのイベントは、行の最後にネットワークインターフェースをかっこで示します。パスの準備中に `path.adding` が複数回出ることがあります。

イベントの種類:

| 種類 | 意味 |
|---|---|
| `client.started` | クライアントが起動した。 |
| `session.connecting` … `session.closed` | 接続状態が変わった。`session.` の後の語が新しい状態で、`mqvpnctl status` の `State` 行と同じ語です。 |
| `session.reconnect_scheduled` | 接続できなかった、または接続が切れたため、クライアントが再接続の時刻を決めた。 |
| `path.adding` … `path.closed` | パスが変わった。または、接続の試みが失敗し、パスがつながらなかった。`path.` の後の語はパスの状態で、`mqvpnctl status` の `STATE` 列と同じ語です。 |

オプション:

- `--follow` を付けると、一覧を表示した後も終了せず、新しいイベントが起きるたびに表示します。Ctrl+C を押すまで続きます。
- `--type 種類` を付けると、その種類のイベントだけを表示します。`.*` で終わる種類は、同じ文字列で始まる種類すべてに一致します。たとえば `mqvpnctl events --type 'path.*'` はパスのイベントだけを表示します。`--type` は 16 回まで指定できます。
- `--since N` を付けると、番号 `N` より後のイベントだけを表示します。番号は `--json` の出力に `sequence` として出ます。`--since` が効くのは、クライアントがすでに持っているイベントです。`--follow` を付けた場合、その後に起きたイベントは常に表示します。

`mqvpnctl events --follow` の表示が追いつかないと、クライアントは一部のイベントを送らずに飛ばし、`mqvpnctl` は `mqvpnctl: 42 events were dropped` と表示します。すべてのイベントを見るには `mqvpnctl events` を実行してください。

### 接続と切断 {#connect-and-disconnect}

`mqvpnctl connect`、`mqvpnctl disconnect`、`mqvpnctl reconnect` は、クライアントを常駐モードで動かしているときだけ使えます。

```ini
[ClientManagement]
Enabled = true
Persistent = true
```

常駐モードのクライアントは、接続が終わっても終了せず、`mqvpnctl connect` を待ちます。設定の `[Server] Address` は省略できます。書いてある場合は、通常どおり起動時に接続します。`Persistent = true` でないクライアントは、これらのコマンドに `unsupported` を返します（終了コード 1）。

ソケットを開けるユーザーは、好きなサーバーに、独自の DNS サーバーとルートでクライアントを接続させられます。`SocketGroup` は慎重に選んでください。

```
$ mqvpnctl connect
State: connected
```

- `mqvpnctl connect` は、クライアントが起動したときの設定で接続します。接続できるまで待って `State: connected` と表示するか、失敗した理由を表示します。すでに接続している、または再接続を試している最中のときは、`session active` で失敗します。先に `mqvpnctl disconnect` を実行してください。
- `mqvpnctl connect --config ファイル` は、代わりにそのファイルの設定で接続します。ファイルは [設定](./configuration)で説明している JSON 形式のクライアント設定で、60 KiB までです。`mqvpnctl` が送る形の設定にも同じ上限があります。`1e9` と書いた数値は `1000000000.0` として送られるため、こうした数値が多いファイルは上限を超えることがあります。INI 形式は使えません。接続に使うのはこのファイルの設定と既定値だけです。`[ClientManagement]` の設定とログレベルは、クライアントの起動時のままです。
- `mqvpnctl disconnect` は接続を終わらせます。再接続を試している最中なら、それをやめさせます。完了を待たずに戻り、接続していないときも成功します。
- `mqvpnctl reconnect` は接続をいったん終わらせて同じ設定で接続し直し、`connect` と同じように待ちます。やり直す接続がないときは `not connected` で失敗します。

`connect` と `reconnect` は最大 30 秒待ちます。待つ時間の合計は `--timeout 秒数` で変更できます。`--no-wait` を付けると、クライアントがコマンドを受け付けた時点で戻ります。結果は `mqvpnctl status` で確認してください。

接続に失敗すると、`mqvpnctl` は理由（`mqvpnctl status` の `Last error` と同じもの）を表示し、終了コード 6 で終わります。クライアントが再接続を続けている場合は、メッセージの最後に `the client keeps retrying` が付きます。待っている間にほかの人がクライアントを切断した場合は、`cancelled` と表示します。

接続していない間は VPN を通る通信はなく、`KillSwitch` による遮断も働きません。通信は VPN を通らずに直接出ていきます。`mqvpnctl status` には `State: closed` と表示されます。

### `mqvpnctl version`

`mqvpnctl` とクライアントのバージョン、およびクライアントが提供する API の範囲を表示します。

## スクリプトから使う

`--json` を付けると、結果を 1 行の JSON で出力します。項目名は[クライアント管理 API リファレンス](https://github.com/mqvpn/mqvpn/blob/main/docs/client-mgmt-api.md)にあります（英語）。

```
$ mqvpnctl stats --json
{"rx_bytes":1680,"tx_bytes":9946,"dgram_sent":20,"dgram_recv":20,"dgram_lost":0,"dgram_acked":20,"srtt_ms":1,"udp_tx_sends":65,"udp_tx_datagrams":84}
```

失敗したときは、`--json` を付けていると標準出力に `{"error":{"code":...,"message":"..."}}` を出力します。スクリプトでは終了コードを確認してください。

| 終了コード | 意味 |
|---|---|
| 0 | 成功。 |
| 1 | そのほかの失敗。 |
| 2 | コマンドまたはオプションの誤り。`--json` を付けていても、使い方の説明を標準エラー出力に表示します。`--config` のファイルが読めない、大きすぎる、JSON オブジェクトでない場合もこのコードです。 |
| 4 | 権限がない。 |
| 5 | クライアントに接続できない。 |
| 6 | クライアントがエラーを返した（例: 存在しないパス）。または、`connect` や `reconnect` で待っていた接続が失敗した。 |
| 8 | タイムアウト。`connect` と `reconnect` では、時間内に接続できなかった。 |
| 9 | 応答が不正、またはバージョンが合わない。 |

`--timeout 秒数` で、`mqvpnctl` が各段階で待つ時間を変更できます。`connect` と `reconnect` では、待つ時間全体の上限になります。

`mqvpnctl connect --json` と `mqvpnctl reconnect --json` は、接続できたら `mqvpnctl status --json` と同じ内容を出力します。失敗したときのエラーには最後のエラーのコードとメッセージが入りますが、クライアントが再接続を続けているかどうかはわかりません。`mqvpnctl status --json` で確認してください。

## トラブルシューティング

**`mqvpnctl: cannot connect to /run/mqvpn/client.sock (client not running?)`**（終了コード 5）。そのパスにソケットがありません。クライアントが動いていない、接続をまだ始めていない、`[ClientManagement] Enabled` が `true` でない、またはクライアントが別の `Endpoint` を使っています。ソケットを作れなかった理由（たとえばソケットを置くディレクトリに他のユーザーが書き込めるなど）は、クライアントのログに出ます。

**`mqvpnctl: permission denied connecting to ...`**（終了コード 4）。このユーザーではソケットを開けません。root か、ソケットのグループ（`SocketGroup`）に属するユーザーで実行してください。グループに追加されたばかりなら、一度サインアウトしてサインインし直してください。Windows では、管理者として開いたプロンプトか、グループに属するユーザーで実行します。Windows でグループのメンバーでもこのエラーになる場合は、ポリシーでユーザーから「走査チェックのバイパス」の権利が外されている可能性があります（[デスクトップ用サービス](./desktop-service)を参照）。

**`mqvpnctl: timed out ...`**（終了コード 8）。クライアントが時間内に応答しませんでした。`--timeout` を長くして試してください。

**`connect`、`disconnect`、`reconnect` で `mqvpnctl: unsupported`**（終了コード 1）。クライアントが常駐モードで動いていません。`[ClientManagement]` に `Persistent = true` を設定して、クライアントを再起動してください。

**`mqvpnctl: session active`**（終了コード 6）。クライアントはすでに接続しているか、再接続を試しています。先に `mqvpnctl disconnect` を実行してください。

**`mqvpnctl connect` の応答がしばらく返ってこない。** クライアントは接続を始めるときにサーバー名を名前解決します。それが終わるまで、`mqvpnctl` のどのコマンドにも応答しません。

**`mqvpnctl: path 99 not found`**（終了コード 6）。指定した番号またはインターフェース名が `mqvpnctl paths` にありません。

**キーが間違っているのに `Last error` が `protocol error` になる。** クライアントが「authentication failed」の応答を読む前に、サーバーが接続を閉じるためです。そのためクライアントは通常 `protocol error`（コード 1013）と報告します。サーバーのログと設定でキーを確認してください。
