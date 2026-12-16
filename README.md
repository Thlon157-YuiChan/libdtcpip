# libdtcpip

pydtcpip (自由な DTCP-IP 実装) を Go に移植したライブラリです。DTCP-IP の認証・復号・GET Move と C 共有ライブラリを提供します。DLNA の発見・一覧取得は含まず、`huin/goupnp` 等と併用します。

## ビルド / テスト

```bash
go build ./...
go test ./...
go vet ./...
```

共有ライブラリ (Linux):

```bash
go build -buildmode=c-shared -tags cshared -o libdtcpip.so ./shared
```

## 使い方 (Go)

```go
creds, _ := dtcpip.NewDeviceStore("").LoadCredentials("credentials.env")
client := dtcpip.NewDTCPClient(creds, dtcpip.EmptySRM(), nil, 30*time.Second)
mi, _ := client.Probe(resource, nil)
client.Stream(resource, onData, nil, onEvent)
```

`Resource` には URL と DTCP エンドポイント (DTCPHost/DTCP1Port/CleartextSize) を設定してください。

## スコープ

- 実装済み: crypto/SRM/PCP/AKE/Move, DTCPClient, FileSink, DeviceStore, C 共有ライブラリ
- 未実装: DLNA 発見・一覧, 受信側 (DubbingReceiver), TUI/CLI

## ライセンス

LGPL-3.0 (see LICENSE)
