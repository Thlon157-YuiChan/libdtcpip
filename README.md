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

## 実装範囲について

本ライブラリは DTCP-IP の送信側機能に焦点を当てています。認証 (AKE)、保護パケット (PCP) の読み取りと復号、GET Move による録画受信と finalization、Move の再開、ストリーミング、ファイル保存 (FileSink)、認証情報と SRM の永続化 (DeviceStore)、および C 共有ライブラリとしての公開を実装しています。一方で DLNA の発見・一覧取得、受信側 (DubbingReceiver/NAS)、TUI/CLI は対象外であり、DLNA は goupnp などの外部ライブラリと併用する想定です。

## 謝辞

本プロジェクトは [tsukumijima/pydtcpip](https://github.com/tsukumijima/pydtcpip) (MIT License, Copyright (c) 2026 tsukumi) を Go に移植したものです。このプロジェクトは pydtcpip がなくては存在しませんでした。移植元 pydtcpip の開発者である tsukumi 氏に心より感謝申し上げます。
詳細は `NOTICE` を参照してください。

## 免責事項

本プロジェクトは非公式の独立した実装であり、DTCP-IP に関連する標準化団体や規格策定組織、各社との関係は一切ありません。第三者の特許権、商標権、その他の知的財産権に関するライセンスを付与するものではなく、非侵害の保証も存在しません。利用にあたっては、適用される法令および各権利者の条件を遵守してください。

本プロジェクトは著作権保護を破壊・迂回するためのものではありません。正当な認証情報を用いた相互認証を行う設計であり、著作権保護の迂回・回避を目的とした機能は含みません。

## ライセンス

元 MIT ライセンスの表示は `NOTICE` ファイルを参照してください。

LGPL-3.0 (see LICENSE)
