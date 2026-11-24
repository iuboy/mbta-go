module github.com/iuboy/mbta-go

// go 1.26.10：stdlib 安全基线——GO-2026-6617（net/http HPACK 竞态）等 8 条在
// go1.26.9 修复；GO-2026-6809（crypto/x509 不信任被攻陷的中间证书）在
// go1.26.10 修复。CI 以 go-version-file 取该版本，升级本指令即升级 CI 的
// stdlib 扫描基线（govulncheck 硬门禁）。与 pollux-go（go.work）保持一致。
go 1.26.11

require (
	github.com/emmansun/gmsm v0.45.4
	github.com/iuboy/pollux-go v0.1.2-2
	github.com/klauspost/compress v1.20.3
	github.com/oklog/ulid/v2 v2.1.2
	github.com/pierrec/lz4/v4 v4.1.33
	github.com/prometheus/client_golang v1.25.0
	github.com/prometheus/client_model v0.6.3
	github.com/quic-go/quic-go v0.65.0
	go.opentelemetry.io/proto/slim/otlp v1.11.1
	go.opentelemetry.io/proto/slim/otlp/profiles/v1development v0.4.1
	golang.org/x/crypto v0.59.0
	golang.org/x/sync v0.25.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/prometheus/common v0.72.1 // indirect
	github.com/prometheus/procfs v0.22.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

// mbta/2（RFC 8998 GM-QUIC）：quic-go 解析到 pollux-go 仓库内的 fork 子树
// （git subtree，GM CryptoSetup；见 docs/plan-quic-upgrade.md §7）。
// 路径相对本 go.mod——同级目录须有 pollux-go clone（与 go.work 同一前提）。
replace github.com/quic-go/quic-go => ../pollux-go/quic-go
replace github.com/iuboy/pollux-go => ../pollux-go
