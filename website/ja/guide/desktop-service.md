# デスクトップ用サービス

::: info v0.22.0 で予定
デスクトップ用サービスは mqvpn v0.22.0 で入る予定です。リリース済みのバージョンにはまだ含まれていません。
:::

mqvpn のデスクトップアプリは、管理者権限のない一般ユーザーとして動きます。アプリから VPN を操作できるように、クライアントはシステムのサービスとしてバックグラウンドで動き、アプリは管理用ソケットを通じてクライアントとやり取りします（[`[ClientManagement]`](./configuration#clientmanagement-client-only)を参照）。mqvpn はサービスの定義ファイルを同梱しており、サービスの設定はデスクトップアプリのインストーラーが行います。以下は、アプリを使わずに設定する場合の手順です。サービスを操作できるユーザーは、`sudo` や管理者として開いたプロンプトなしで `mqvpnctl` も使えます。

サービスは接続していない状態で起動し、アプリまたは `mqvpnctl connect --config FILE` が接続を始めるのを待ちます。設定ファイル `desktop.conf` の内容は次のとおりです（macOS ではグループが `admin` です）。

```ini
[ClientManagement]
Enabled = true
Persistent = true
SocketGroup = mqvpn
```

サービスを操作できる人は、好きなサーバーに、独自の DNS サーバーとルートで VPN を接続できます。このコンピューターのネットワーク設定を変えてよい人にだけ、この権限を与えてください。

| | Linux | macOS | Windows |
|---|---|---|---|
| サービス | `mqvpn-desktop.service` | `dev.mp0rta.mqvpn.client` | `mqvpn` |
| 操作できる人 | `mqvpn` グループのメンバー | `admin` グループのメンバー（管理者アカウント） | ローカルグループ `mqvpn` のメンバー |
| ログ | システムのジャーナル（`journalctl -u mqvpn-desktop`） | `/var/log/mqvpn-client.log` | `C:\ProgramData\mqvpn\logs\client.log` |

macOS と Windows では、ログが 1 MiB に達すると名前の末尾に `.1` を付けたファイルに移り、新しいログが始まります。

ログを読むには、どの OS でも管理者の権限が必要です。Linux では `sudo` か `systemd-journal` グループへの所属、macOS では `sudo`、Windows では管理者アカウントが要ります。サービスを操作できるだけでは読めません。

## Linux

`mqvpn` deb は `mqvpn-desktop.service` を無効の状態でインストールし、`mqvpn` グループを作ります。手で設定する場合は次のとおりです。

```bash
sudo systemctl enable --now mqvpn-desktop
sudo usermod -aG mqvpn "$USER"
```

- `mqvpn` グループに追加されたら、一度サインアウトしてサインインし直してください。それまではアプリも `mqvpnctl` も `permission denied` になります。
- デスクトップ用サービスの実行中は、`mqvpn-client@...` ユニットを動かさないでください。既定の設定では同じトンネル名を使うため、どちらかが失敗します。
- `mqvpn` パッケージを更新しても、デスクトップ用サービスは再起動しません。そのため、更新で VPN 接続が切れることはありません。新しいバージョンは、サービスかコンピューターを次に再起動したときから動きます。
- `mqvpn` パッケージを削除しても、デスクトップ用サービスは停止も無効化もされません。先に `sudo systemctl disable --now mqvpn-desktop` を実行してください。

## macOS

リリースのアーカイブには、launchd の定義ファイル `dev.mp0rta.mqvpn.client.plist` と `desktop.conf` が入っています。インストール方法はアーカイブ内の `README.txt` にあります。

- ログファイルを開く前に起きたエラーは `/var/log/mqvpn-client.stderr` に書かれます。mqvpn が起動・接続・切断のたびに実行する `pfctl` のメッセージもここに書かれます。
- 別の mqvpn クライアントがすでに動いている場合など、クライアントがエラーで止まり続けると、launchd が約 10 秒ごとに起動し直します。もう一方のクライアントを止めるか、サービスを削除してください。

## Windows

サービスは `mqvpn.exe --service --config <フォルダー>\desktop.conf` を実行します。リリースのアーカイブには `desktop.conf` が入っており、`mqvpn` グループの作り方とサービスの登録方法はアーカイブ内の `README.txt` にあります。

- `mqvpn` グループに追加されたら、一度サインアウトしてサインインし直してください。
- ログのフォルダーを開けるのは管理者だけです。
- グループのメンバーは、Windows のユーザー権利「走査チェックのバイパス」を使ってソケットにたどり着きます。この権利は既定ですべてのユーザーにあります。このコンピューターのポリシーで外されている場合、メンバーは接続できず、`mqvpnctl` は `permission denied` と表示します。その場合、サービスを使えるのは管理者だけです。

::: warning `C:\ProgramData\mqvpn` を自分で作らないでください
このフォルダーは、mqvpn が想定どおりのアクセス権で作ります。別のアクセス権でフォルダーがすでにあると、サービスは起動しません（`sc.exe start` がエラー 1053 で失敗します）。ログもこのフォルダーに置かれるため、その場合はログも残りません。フォルダーを削除してから、サービスを起動し直してください。mqvpn がフォルダーを作り直します。（所有者が SYSTEM か Administrators で、アクセス許可の項目が SYSTEM と Administrators へのフル コントロールだけのフォルダーなら、そのまま使えます。）
:::

## サーバー証明書

サービスはあなたのアカウントでは動いていないため、あなたのアカウントだけで信頼した証明書は見えません。

- Windows では、サービスはサーバーの証明書をコンピューターの証明書ストアで確認します。個人用のストア（「現在のユーザー」）に入れたプライベート認証局（CA）は使われません。「ローカル コンピューター」の「信頼されたルート証明機関」に追加するか、`Pin` を使ってください。
- Linux と macOS では、サービスは `sudo` で起動したときと同じく `/etc/ssl` で確認します。自分のシェルで設定した `SSL_CERT_FILE` や `SSL_CERT_DIR` はサービスには届きません。プライベート CA の証明書を使うサーバーには `Pin` を使ってください。

アプリが接続に使う設定では、`Pin` は `pin` キーです。
