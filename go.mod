module github.com/iuboy/mbta-go

// go 1.27.5：stdlib 安全基线——2026-12-08 安全批 6 条随 go1.27.5 发布
// （GO-2026-7037 media type 解析过量分配、7038 encoding/json 错误驻留、
// 7039 mime/multipart 头驻留、7049 HTTPS 代理 HTTP/2 连接错挂 authority、
// 7051 net/http IDNA CPU 耗尽、7052 ReverseProxy trailer CPU 耗尽；
// 7037–7049 不回移 1.26 线；7051/7052 的 x/net 侧修于 v0.64.0，go.mod 已钉
// v0.65.0）。go 指令同时受目录 replace 的 pollux-go（含 quic-go fork 子树）
// 的 go 1.27.5 声明约束。CI 以 go-version-file 取该版本，升级本指令即升级
// CI 的 stdlib 扫描基线（govulncheck 硬门禁）。
go 1.27.5

require (
	github.com/emmansun/gmsm v0.45.7
	github.com/iuboy/pollux-go v0.1.2-2
	github.com/klauspost/compress v1.21.0
	github.com/oklog/ulid/v2 v2.1.2
	github.com/pierrec/lz4/v4 v4.2.0
	github.com/prometheus/client_golang v1.25.0
	github.com/prometheus/client_model v0.6.3
	github.com/quic-go/quic-go v0.65.0
	go.opentelemetry.io/proto/slim/otlp v1.12.0
	go.opentelemetry.io/proto/slim/otlp/profiles/v1development v0.5.0
	golang.org/x/crypto v0.62.0
	golang.org/x/sync v0.25.0
	google.golang.org/protobuf v1.36.12
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/prometheus/common v0.72.1 // indirect
	github.com/prometheus/procfs v0.22.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// mbta/2（RFC 8998 GM-QUIC）：quic-go 解析到 pollux-go 仓库内的 fork 子树
// （git subtree，GM CryptoSetup；见 docs/plan-quic-upgrade.md §7）。
// 路径相对本 go.mod——同级目录须有 pollux-go clone（与 go.work 同一前提）。
replace github.com/quic-go/quic-go => ../pollux-go/quic-go

replace github.com/iuboy/pollux-go => ../pollux-go
