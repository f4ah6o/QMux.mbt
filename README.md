# qmux.mbt

`f4ah6o/qmux` は、順序と信頼性を保証する双方向バイトストリームを多重化する MoonBit ライブラリです。対象は **draft-ietf-quic-qmux-02**。コアは MoonBit 標準ライブラリだけを使い、JS、Wasm GC、Native で同じ API を提供します。TLS、ソケット、単調時計の管理はホストが担当します。

## 最初のストリーム

以下は、クライアントとサーバーの最初のレコードをメモリ経由で交換し、ひとつの双方向ストリームで送信する例です。同じ手順に応答側の処理を加えた実行可能な例が `usage_test.mbt` にあります。別パッケージから使う場合は `moon.pkg` の import に `"f4ah6o/qmux"` を追加します。

```moonbit
let client = @qmux.Connection::new(Client)
let server = @qmux.Connection::new(Server)
for record in client.take_output() { server.receive(record[:], _ => ()) }
for record in server.take_output() { client.receive(record[:], _ => ()) }

guard client.open_stream(Bidi) is Some(id) else { fail("no credit") }
assert_true(client.write(id, b"hello", fin=true) == 5)
let events = []
for record in client.take_output() {
  server.receive(record[:], ev => events.push(ev))
}
assert_true(events == [@qmux.Data(id, b"hello", true)])
```

## 通信路への組み込み

1. 通信路でアプリケーションプロトコルと使用ドラフトを合意し、`Connection::new` の直後に `take_output()` で自分のパラメーターを送ります。TLS の例はテストアプリ専用の ALPN `echo-qmux-02` を使います。
2. 任意のバイト断片を `receive(chunk, emit, now_ms=...)` に渡します。同じ Connection の操作は直列化し、コールバックではイベントを受け取ります。受信側が特定ストリームのデータを消費するまで他のストリームの読み取りを停止すると、クレジット更新が処理できなくなります。
3. `open_stream` は新しいストリームの ID を返します。ストリーム数の上限に達すると `None` を返します。`write` は一度に受理したバイト数を返します。残りのスライスを再送し、クレジット待ちでは `Credit` を待ちます。`fin=true` は渡したデータの末尾まで受理した時点で送出します。長さゼロの FIN も送れます。
4. `grant_data`、`grant_stream_data`、`grant_streams` の単位は接続開始以来の**絶対上限**です。アプリが消費したバイト数や解放できるストリーム数に合わせて上限を増やします。終わったストリームの最終サイズなどは接続終了まで保持するため、長時間の接続では累計ストリーム数に応じてメモリを見積もります。
5. 自動応答も含め、キューにあるレコードを `take_output()` で順番に取り出します。ホストは部分書き込み時の未送信部分を保持し、各レコードの書き込みが完了した時点で `record_sent(now_ms)` を呼びます。ホストの送信キューが詰まったらアプリの新規書き込みを抑制します。受信処理は継続します。
6. `new`、`receive`、`record_sent`、`tick` には同じ単調時計のミリ秒を渡します。`tick` が真、または `phase() == Closing` になったら、残ったレコードを送って送信方向を閉じます。相手からの EOF には `end_input()`、通信路終了や TLS fatal alert には `transport_closed()` を使用します。`Transport(code, frame)` を受け取った場合はキューにある CONNECTION_CLOSE を送ります。

## 対応範囲

| 項目 | 動作 |
| --- | --- |
| レコード・パラメーター | 62 ビット varint、分割受信、複数レコード・複数フレーム、最初の QX_TRANSPORT_PARAMETERS、サイズ・重複・禁止パラメーターの検査 |
| ストリーム | client/server、bidi/uni、暗黙のオープン、順序と方向の検査、FIN、RESET_STREAM、STOP_SENDING、接続・ストリームのフロー制御とストリーム数制限 |
| 接続制御 | QX_PING の要求・応答、アイドルタイムアウト、正常終了・プロトコル違反による終了 |
| DATAGRAM | `max_datagram_frame_size` で受信可能サイズを広告。送信側は相手のレコードと DATAGRAM 両方の上限を検査します。送信済みバイトは下位通信路の順序・再送保証に従います |
| RESET_STREAM_AT | `reset_stream_at=true` を広告した相手への部分リセット。必要なプレフィックスをアプリに渡してからリセットを通知します。単体テストで検証しています |
| TLS | Node.js の TLS 1.3 上で証明書とアプリ固有 ALPN を検証する相互接続テストを同梱。実通信を検証したターゲットは JS です |
| 版・早期データ | 対応版は draft-02。0-RTT と過去ドラフトとのネゴシエーションは未実装です |

既定のローカル設定はレコード本文 16,382 バイト、接続受信枠 1 MiB、各ストリーム受信枠 64 KiB、bidi/uni 各 16 本です。DATAGRAM と RESET_STREAM_AT は既定で無効です。相手がパラメーターを省略した場合は仕様上の既定値を適用します。ローカルに広告可能なレコードサイズは 16,382 ～ 1,073,741,823 バイトです。

ドラフト §4.2 のフレーム型の数値と ASCII 表記には食い違いがあります。この実装は図の数値 `0x3f5153300d0a0d0a` を使用します。型フィールドの先頭 4 バイトは `ff 51 53 30` です。実際の通信路上では、その前にレコード長が入ります。Go 実装との相互接続と固定バイト列のテストで確認しています。

## 検証

MoonBit 1.0.0-rc1（moonc 3c0520448）、Node.js 24 および Go 1.27.4 で確認しています。展開したプロジェクトのルートで実行します。

```sh
moon fmt --check
moon test --target js
moon test --target wasm-gc
moon test --target native
moon build --target js interop/endpoint
(cd interop/peer && go test -count=1 -v)
```

相互接続テストは `trev.zip/llc/trevrpc/trevrpc-go/qmux` v1.13.0 に固定しています。Go モジュールの初回取得にはネットワークが必要です。通信テストはループバック上で一時証明書を生成し、両側の役割を入れ替え、ストリームと DATAGRAM のエコーと接続終了を検証します。

## 参照

- [QMux draft-02](https://www.ietf.org/archive/id/draft-ietf-quic-qmux-02.html)
- [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) / [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html)
- [Stream Resets with Partial Delivery draft-11](https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-11.html)
- [相互接続に使う Go 実装](https://pkg.go.dev/trev.zip/llc/trevrpc/trevrpc-go/qmux@v1.13.0)
