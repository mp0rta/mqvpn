# TCP boost

アプリで **TCP boost** と表示される機能は、設定ファイルの `[Hybrid]` セクションで設定します。実装上はハイブリッドモードとも呼ばれます。

ハイブリッドモードは内側 TCP 接続をクライアント上でローカル終端し（組み込みの [lwIP](https://savannah.nongnu.org/projects/lwip/) スタックを使用）、datagram の CONNECT-IP パスの代わりに専用の HTTP/3 リクエスト**ストリーム**で中継します。

ハイブリッドモードが必要なのは、素のマルチパスがフローの datagram を複数パスに分散し、単一の内側 TCP フローがパス間の並び替わり（reordering）をロスと解釈して送信を絞ってしまうためです。TCP ストリームレーンはこの内側 TCP のエンドツーエンド前提を外し、QUIC のストリーム層が順序を復元するため、**単一の TCP フローでも全パスの帯域を集約できます**。ベンチマークでは 2×100 Mbps のボンドで単一 `iperf3` フローが 96 Mbps（raw）から約 187 Mbps（hybrid）に向上しています。[ベンチマーク](../benchmarks/#ハイブリッド-tcp-レーン集約-v0-9-0)を参照してください。

トレードオフはフローあたりの小さなオーバーヘッド（ローカル TCP 終端 + ストリームフレーミング）と、中継フローの TCP ハンドシェイクに応答するのが最終的な宛先ではなくクライアント自身になる点です。サーバが宛先への接続に失敗した場合、アプリには後からリセットとして伝わります。

## パケットの分類

分類はクライアントでパケット単位に行われ、レーンの判定は TCP フローごとに SYN 時点で固定されます。

```
TUN packet
  │
  ▼
classifier (per packet: protocol + Tcp mode + carve-outs for the tunnel subnet and the server address)
  │
  ├─ TCP, Tcp=stream (or Tcp=auto with ≥2 active paths)
  │     └─▶ tcp lane (client-side lwIP) ─▶ HTTP/3 request stream ─▶ server egress connect()
  ├─ UDP (parseable)
  │     └─▶ datagram lane (existing reorder/STAMP path) ─▶ CONNECT-IP DATAGRAM
  └─ everything else (incl. TCP under Tcp=raw, or Tcp=auto with <2 active paths)
        └─▶ raw lane (existing, unchanged) ─▶ CONNECT-IP DATAGRAM
```

デフォルトの `Tcp = auto` では、SYN 時点でアクティブパスが 2 本以上ある場合のみ TCP フローがストリームレーンに乗ります。単一パスのクライアントはレーンのオーバーヘッドに見合う利得がないため、従来の datagram パスのままです。判定はフローごとに 1 回だけ行われ、再評価されません。

## 有効化

ハイブリッドモードは**デフォルト無効**で、既存のデプロイメントの挙動は変わりません。両側で有効化する必要があります。install.sh が生成するサーバ設定では、最初から有効になっています。サーバ側で有効になっていない場合、TCP レーンに乗る TCP 接続はすべてリセットされます。このときクライアントのログに `server does not serve TCP boost` と出て、[`mqvpnctl --json status`](./mqvpnctl) の `negotiated` に `"hybrid": "refused"` と表示されます。

### サーバ

```ini
# /etc/mqvpn/server.conf
[Hybrid]
Enabled = true
# 中継 TCP がプライベートレンジに到達する必要がある場合のみ
# EgressAllow = 10.0.5.0/24
```

### クライアント

```ini
# /etc/mqvpn/client.conf
[Hybrid]
Enabled = true
# stream | raw | auto（デフォルト）
Tcp = auto
```

JSON の場合は `"hybrid": {"enabled": true, "tcp": "auto"}` が等価です。全キーのリファレンス（フロー上限、タイムアウト、egress ACL）は[設定 → `[Hybrid]`](./configuration#hybrid)を参照してください。

## サーバ側 egress ACL

中継された TCP はサーバから通常の外向き `connect()` として出ていくため、サーバは**プライベートレンジ宛をデフォルト拒否する egress ACL** を強制します。何も設定しなくても RFC1918・ループバック・リンクローカル宛は拒否され、拒否のたびにサーバのログに `refused by the egress ACL` と出ます（`LogLevel` が既定の `info` か `debug` のとき）。これは、侵害された（または設定を誤った）クライアントが VPN サーバを内部ネットワークへの踏み台として使うことに対する安全側デフォルトです。

サーバのホスト自身に設定されているアドレス宛も同じく拒否されます。そのときログの行は `(server's own address)` で終わり、サーバが判定できなかったときは `(could not check whether it is the server's own address)` で終わります。NAT を通してしか持たない公開アドレス（クラウドや、独自のネットワークを持つコンテナで動かすサーバでよくある形）は対象外です。0.22.0 以降のクライアントは接続先のサーバアドレスにはこれまでどおり届きます。そのアドレスへの TCP を TCP レーンの外で送るためです。それより古いクライアントではそこも拒否されます。一方のアドレスファミリー（IPv4 か IPv6）で接続したクライアントがもう一方のファミリーのサーバアドレスに届くのは、サーバの `EgressAllow` がそのアドレスを含む場合だけです。たとえば `EgressAllow = 203.0.113.5/32`（IPv6 アドレスなら `/128`）を追加してください。ホストのそれ以外のアドレスにレーン経由で届かせるには `EgressAllow` で許可してください。その指定や、ホストのアドレスを含む `EgressAllow` の範囲（たとえばサーバの LAN の `/24`）は、そのアドレスのすべてのポートを開きます。`EgressAllow` が先に判定されるため、`EgressDeny` で除くことはできません。そのアドレスを閉じたままにするには、範囲をそのアドレスを含まないように分けてください。

中継 TCP が正当にプライベート宛先へ到達する必要がある場合は、明示的に穴を開けます。

```ini
[Hybrid]
Enabled = true
EgressAllow = 10.0.5.0/24
# 公開アドレスの範囲も拒否する。EgressAllow が先に判定されるので、
# EgressAllow に含まれるアドレスは EgressDeny にあっても許可される
EgressDeny = 203.0.113.0/24
```

内部に IPv4 アドレスを含む IPv6 アドレスが 2 種類あり、その IPv4 アドレスも IPv4 の規則で判定されます。NAT64（`64:ff9b::/96`）では、変換装置がその IPv4 ホストへの接続に置き換えます。6to4（`2002::/16`）では、IPv6 の通信が IPv4 に包まれて、その IPv4 アドレスにある 6to4 ルータへ運ばれます。`2002:808:808::1` は `8.8.8.8` への接続ではなく、`8.8.8.8` は途中のルータです。このため、`64:ff9b::a00:505` は `10.0.5.5` と同じく既定で拒否され、その IPv4 範囲を `EgressAllow` に書いた場合だけ許可されます。上の例では両方が許可されます。IPv6 の `EgressAllow` では、`::/0` であっても許可されません。認識するのはこの 2 つの標準のプレフィックスだけです。サーバのネットワークが別のプレフィックスで NAT64 を運用している場合は、そのプレフィックスを `EgressDeny` で拒否し、IPv6 の `EgressAllow` にも含めないでください。

## モニタリング

クライアントでは `mqvpnctl stats hybrid` またはクライアント管理 API の `stats.hybrid` を使います。サーバでは control API の `get_stats` で TCP フローのカウンタ（`tcp_flows_active`、`tcp_flows_total`、`tcp_flows_rejected`）を確認できます。レーン別パケットカウンタ（`pkts_lane_*`）はクライアント側の分類を数えるもので、サーバでは常に 0 です。フィールドの意味は [docs/control-api.md §5.4](https://github.com/mqvpn/mqvpn/blob/main/docs/control-api.md) を参照してください。

## iOS ビルド

iOS ビルド（`ios/build-ios.sh`）では、iOS Network Extension のメモリ上限に収めるため、lwIP のフットプリントを削減した構成（`MQVPN_LWIP_IOS_PROFILE` ビルドフラグ: 他プロファイルの 512 KiB ウィンドウに対し約 256 KiB、フロー上限 64）でレーンをコンパイルします。Android ビルドは専用プロファイル（desktop と同じウィンドウ + 512 pcb プール = 256 フロー上限）を使用します。desktop / router ビルドは 8192 pcb プールで 4096 フロー上限です。このプロファイルは [`[Advanced] RecvRateLimit`](./configuration#advanced) とセットで使います。小さくした lwIP のウィンドウが内側の TCP のメモリを抑え、`RecvRateLimit` が QUIC 接続の保持する受信データ（最大 16 MiB に TCP 接続 1 本あたり 68 KiB を足した量）を抑えるので、iOS クライアントは両方を設定します。どのクライアントでもサーバでも、受信側が読まなくなった TCP 接続は送信側を止めるので、未読データが際限なくたまることはありません。予算計算と実測値の詳細は
[docs/hybrid_h2_memory_budget.md §5](https://github.com/mqvpn/mqvpn/blob/main/docs/hybrid_h2_memory_budget.md) を参照してください。

## 既知の制限

- **プライベート宛先への TCP には明示的な `EgressAllow` が必要です。** クライアントはサーバの ACL を参照できないため、サーバの egress `connect()` が試行される前に lwIP が内側 SYN にローカルで応答します。ACL による拒否は即時の接続拒否ではなく、後からの RST としてアプリケーションに現れます。
- **`/24` より広いクライアントアドレスプールでは、クライアント間の VPN 内 TCP が拒否されることがあります。** クライアントが TCP レーンから除外するのは、自分自身の `/24`（と接続先のサーバアドレス）だけです。より広いプールを使う場合は、プールを `/24` 以下に狭めるか、接続を開始するクライアントで `Tcp = raw` を指定してください。`EgressAllow` では解決できません。サーバは `EgressAllow` を見る前にトンネルサブネット宛てを拒否するためです（この構成ではサーバが起動時に警告をログします）。
- lwIP が配送できない一部の IPv6 形式（v4-mapped、マルチキャスト、未指定送信元）は TCP レーンではなく raw レーンにルーティングされます。
- **接続先のサーバアドレスへの TCP は通常のトンネル経路を通ります。** TCP レーンを使わないので、同時に複数の回線を使うことはなく、サーバ側の `EgressAllow` でも変わりません。
