# Changelog

本文件记录 mbta-go 的显著变更。

## 版本策略（2026-11-07 起）

r3 协议重写是一次完整的世系更替：**库版本自 v0.1.0-0 重新起算**，此前的
v0.1.0–v0.7.0 标签已从仓库（本地与 GitHub）移除，其变更条目保留在本文档
末尾仅作历史记录。新世系的版本号恒为 `v0.1.<patch>-<rev>`：

- **只有 patch（`0.1.x` 的 x）与 rev（`-0` 的数字）两位会递增**；major/minor
  （`0.1`）不再演进——包括破坏性变更在内的一切变更都只走 patch/rev 节奏。
- **默认进行破坏性变更，无兼容要求**：除非维护者在变更指令中显式要求保持
  兼容，API/proto/wire 的破坏性调整不需升 minor、不需兼容别名、不需迁移
  期——调用方随版本更新同步修正。破坏性内容仍须在本文档「破坏性变更」
  小节逐条列出（知情记录，而非兼容承诺）。
- 同一 patch 内的修正递增 rev（`v0.1.2-0` → `v0.1.2-1`）；新变更发布递增
  patch 并将 rev 复位 0。
- 目标版本号已被占用（打标/推送时发现重复）即视为冲突：rev 向后延续至下一
  个未占用值（`v0.1.2-x` → `v0.1.2-x+1` …），已发布版本号永不重用或覆盖。

## [v0.1.1-0] - 2027-01-01

### 依赖（2027-01-01 例行巡检）

- Go 指令基线 1.26.11 → **1.27.5**：2026-12-08 stdlib 安全批 6 条（GO-2026-7037
  media type 解析过量分配、7038 encoding/json 错误驻留、7039 mime/multipart 头
  驻留、7049 HTTPS 代理 HTTP/2 连接错挂 authority、7051 net/http IDNA CPU 耗尽、
  7052 ReverseProxy trailer CPU 耗尽；7037–7049 不回移 1.26 线）；pollux-go 与
  其 quic-go fork 子树声明 go 1.27.5，为依赖图硬下限。CI govulncheck（v1.11.0）
  复扫零命中。
- 钉值同步（tidy 使 go.mod 反映 MVS 实际值，此前由 pollux-go 目录 replace 带入
  但未落钉）：`emmansun/gmsm v0.45.7`、`golang.org/x/crypto v0.62.0`、
  `golang.org/x/net v0.65.0`（≥ GO-2026-7051/7052 的 x/net 修复线 v0.64.0）、
  `x/sys v0.51.0`。主动升级：`klauspost/compress v1.21.0`、`pierrec/lz4/v4 v4.2.0`、
  OTLP slim proto `v1.12.0` / profiles `v0.5.0`。
- CI 工具链：`checkout@v6`、`setup-go@v6`、`golangci-lint-action@v9`（lint pin
  v2.15.0 → v2.16.0）、`action-gh-release@v3`——均为 node20 → node24 运行时批次；
  `buf-setup-action` 新增 buf 版本 pin v1.76.0（原装 latest，不可复现）。

### 新特性（2026-11-24 第六批：控制平面认证——审查 P1-5 完整解）

- **控制帧 MAC 尾接**（维护者四项裁决：方案 A / 拆连 / 命令默认关 / 一次全
  控制帧）：握手完成后的全部已注册控制域帧附认证 trailer `{seq u64, mac 12B}`，
  `mac = HMAC(profileHash, ctrl_mac_key, frame_type‖payload‖seq)[:12]`。双向
  独立密钥（`mbta/ctrl-c2s` / `mbta/ctrl-s2c` 追加 Expand，不改 §2.3 split
  布局，恒派生无能力门）；seq 双向独立严格递增（发送侧串行化保证 wire 顺序 =
  seq 顺序），防重放。spec §1.2a/§2.3a 新增规范性小节。豁免面：HELLO（密钥
  前提）、HELLO_ACK（finished 认证）、HELLO_NAK（拒绝语义）、未注册类型
  （§1.2 跳过语义）。
- **威胁面收窄**：TLS 终止点（不可信转发者）伪造 `RESULT(durable)`（提前释放
  载荷）、注入 `COMMAND`（升级/重启/卸载）、伪造 `CREDIT`/`REDIRECT` 在
  构造上不可行——完整性不再依赖传输层。

### 破坏性变更（2026-11-24 第六批）

- **wire 格式变更**：控制域已注册帧 payload 后附 20B 认证 trailer——新旧实现
  不互通（两代不并存，属预期）。
- **MAC 校验失败/seq 重放 = `control_auth_bad`（新错误码 43）拆连**
  （fail-closed，不帧级丢弃）。
- **`control_commands` 默认关闭**：从默认协商表移除；命令部署经 facade
  `WithCommandRegistry` 显式启用注册面时注入协商资格。

### 新特性（2026-11-24 第五批：QUIC binding 重构为双加密学分支——mbta/1 + mbta/2）

- **三个加密学版本分支并存**（维护者终版裁决，plan-quic-upgrade.md §7.4；非
  兼容结构，面向不同密码学部署）：`mbta/1`（QUIC + TLS 1.3，主力）、`mbta/2`
  （QUIC + RFC 8998 国密，主力）、`mbta-ntls/1`（TCP + TLCP，主力）；
  `mbta-tls/1`（TCP + TLS 1.3）为保留分支。分支由配置凭证二选一表达
  （`TransportServerConfig.TLSCredentials` → mbta/1、`.GMCredentials` →
  mbta/2，双填/缺填构造期报错），每监听恒单分支。
- **mbta/2 分支**：`quic-go` 解析到 pollux-go 仓库内的 fork 子树（go.mod 目录
  replace，同级 clone 即可；GMCryptoSetup 经四轮安全审查），传输层 SM2 证书 +
  SM4-GCM/SM3 握手；TLS 层票据签发采用 1h 轮换 TEK（票据对 MBTA 语义惰性，
  0-RTT 恒关）。

### 破坏性变更（2026-11-24 第五批）

- **包名 `v1/` → `quic/`**：QUIC binding 双分支合并单包。传输配置类型换名：
  `v1.QUICServerConfig`/`QUICClientConfig` → `quic.TransportServerConfig`/
  `TransportClientConfig`，凭证字段二选一（`TLSCredentials`/`GMCredentials`，
  取代单一 `Credentials`）；凭证类型按分支拆分：`TLSServerCredentials`/
  `TLSClientCredentials`（mbta/1，支持 mTLS）与 `GMServerCredentials`/
  `GMClientCredentials`（mbta/2，SM2 专用，不支持 mTLS——客户端认证由
  MBTA token_proof 承担）。
- **facade 版本常量与选项**：`VersionQUIC`（"quic"，mbta/2）+ `VersionV1`
  （"v1"，mbta/1）双常量；`WithQUIC`/`WithQUICCredentials`（mbta/2）与
  `WithV1`/`WithV1Credentials`（mbta/1）双监听并存；`WithoutV1` 删除
  （监听面默认全关，改由 With* 显式启用——无监听启用时 NewServer 报错）。
- **默认 profile 映射废止**：facade 不再按 binding 推断 profile（原 v1=intl /
  ntls=gm）——新增 `WithClientProfile`（客户端）/`WithProfile`（服务端），
  未显式设置时构造期报错。`ProfileFor`/`NTLSProfileFor` 删除。
- **QUIC 依赖供应链变更**：quic-go 与 pollux-go 均经 go.mod 目录 replace 解析
  到同级 clone（quic-go 为 pollux-go 维护的 fork：上游 + GM CryptoSetup +
  上游未合入的 #4303 竞态修复）；fork 信任面覆盖全部 QUIC 用户，知情记录。

### 新特性（2026-11-24 第四批：OTLP 直通批次 2——旧模型删除 + P3 快赢）

- **Batch 负载仅 OTLP 直通**（方案 B 裁决 3 落地）：旧 SignalBatch 平行模型整体
  删除，`Batch.payload` 恒为 OTLP Data 消息（proto 编码）。`Batch` 新增 reserved
  3/4（旧 trace/events_count，字段号与名称均不复用）与 reserved 10/11；空壳
  `Codec` 枚举删除（编号保留不复用）；payload 编码恒 `PAYLOAD_ENCODING_OTLP_PROTOBUF`。
- **P3 帧写合并**：`Frame.Write` 将 header+varint 长度+payload 合并单缓冲单次
  写出（TCP 系小帧少一次 syscall 与半写窗口）。
- **P3 AEAD 复用**：`SessionKeys` 派生时缓存 `cipher.AEAD`，Seal/Open 不再每次
  重复 `NewAEAD`（Wipe 同步释放）。

### 破坏性变更（2026-11-24 第四批：批次 2 删除旧模型）

- **删除旧模型 wire 面**：`proto/signal.proto`/`corepb/signal.pb.go`/`core/signal.go`
  删除；`Batch.encoding` 零值（旧 SignalBatch）不再有效——接收端对零值 encoding
  与零值 kind 一律 `batch_invalid`（fail-closed）。旧实现发来的批次被新服务端拒绝，
  新客户端的批次被旧服务端拒绝（两批发版间不互通，属预期）。
- **删除 proto/CBOR 双 codec**：`core/codec*.go`、`CodecFor`、`RegisterCodec` 与
  `cbor` 能力语义删除（常量保留，append-only；协商选中后无效果）。`trace_context`
  能力同理失效（W3C 上下文改经 OTLP Span 原生字段与约定属性 `w3c.tracestate`
  承载，spec 附录 B.1）。
- **发送 API 换面**（facade/v1/ntls/internal/protocol 四层对称）：`SendBatch`/
  `SendDatagram`（SignalBatch 形态）删除，替换为 `SendOTLP`/`SendLogs`/
  `SendMetrics`/`SendTraces`/`SendProfiles`/`SendDatagramOTLP`；`WithTraceContext`
  发送选项删除（trace 面不再由 MBTA 校验）。
- **Sink 供给路径换面**：`BatchEvent.Decoded` 删除，替换为按 `Meta.Kind` 类型化的
  `Logs/Metrics/Traces/Profiles`；`BatchEvent.Raw` = OTLP payload 原始字节；
  `BatchMeta` 删除 `EventsCount`/`Trace`。
- **校验面收缩**：`core/validation.go` 删除 W3C trace 校验与 SignalBatch 字符串
  字段校验（`ValidateBatchTraceContext` 等）——payload 内字符串不再由 MBTA 过滤，
  日志注入防线外移到下游打印侧（`SanitizeForLog` 保留，spec §11.3 修订）。

### 修复（安全 / DoS，2026-11-24 第四批）

- **命令时效校验（审查 P1-5 降级解）**：COMMAND `issued_at` 早于 10min 或超前
  2min 一律拒绝（`COMMAND_ACK rejected: command expired`）——重放的历史命令帧
  不再无限期可执行。控制平面完整认证（重放会话不可下发命令）仍为开放项，见
  审查报告 P1-5。
- **会话 ID 日志十六进制化**：协议层日志中的会话标识统一 hex 编码输出（此前
  裸字节直接进日志，不可读且有日志注入面）。

### 新特性（2026-11-24 第三批：spec 批次 1 修订 + P2 配置面）

- **spec 批次 1 修订补完**：§4.3 Batch 字段表双模型化（kind/encoding/signal_count/
  profiles_dev_version + 配对规则）、新增 §4.3a「OTLP 直通解码」规范性清单、
  §8.2 能力表注册 `profiles`、附录 B 改为「OTLP 承载（双模型）」规范性声明
  （直通推荐 + 旧模型历史表）并新增 B.1 约定属性（`event_id` 幂等键、
  `w3c.tracestate` 透传——裁决 1/2 落文）。
- **`WithAckTimeout(d)` 客户端选项**（审查 P2-10）：单批 RESULT 等待上限可配
  （此前硬编码 5min），binding（v1/ntls ClientConfig）与 facade 三面透传。
- **facade `Client.State()` Close 后返回 `closed`**（审查 P2-13）——此前返回
  idle，无法区分「从未连接」与「已关闭」。

### 新特性（2026-11-24：OTLP 直通批次 1——与旧模型共存）

- **Batch OTLP 直通（wire 零破坏，纯加法）**：`proto/control.proto` 新增
  `SignalKind`/`PayloadEncoding` 枚举与 Batch 字段 6–9（kind/encoding/
  signal_count/profiles_dev_version），字段 10/11 预登记 reserved；对 dev 分支
  `buf breaking` 零报告。encoding 零值 = 旧 SignalBatch 模型（完全兼容），
  `PAYLOAD_ENCODING_OTLP_PROTOBUF` = payload 直通承载 OTLP Data 消息
  （LogsData/MetricsData/TracesData/ProfilesData；依赖
  `go.opentelemetry.io/proto/slim/otlp v1.11.1` + profiles `v0.4.1`——仅
  protobuf-go，不引入 grpc）。批次 2（下一 patch）删除旧模型并转 reserved。
- `core/otlp.go`：直通解码与结构限流单点 `DecodePayload`（encoding/kind/dev_version
  fail-closed、RecursionLimit 收紧至 64、实际条数 ≤10000 且与自报 signal_count
  交叉核对、属性 key 校验保留/值形态不限——对齐 OTLP v1.9.0 取消属性值限制；
  未知字段保留）。`KindOf`/`CountOtlpRecords`/`CurrentProfilesDevVersion(=1)`
  供发送面使用。
- 客户端 `SendOTLP(ctx, msg, opts...)`（facade + v1 + ntls 三面对称）：kind 由
  消息类型推导、signal_count 按实际记录数填充、PROFILES 自动携带 development
  version 并要求 `profiles` 能力已协商（新能力，默认不在默认策略中）、payload
  超出协商 max_batch_bytes 本地预检报错（不烧 seq/额度）。
- 服务端 `BatchEvent` 类型化：直通批次按 `Meta.Kind` 供给 `Logs/Metrics/Traces/
  Profiles` 之一（Raw = OTLP payload 原始字节，未知字段保留可逐字节转发）；
  `Meta` 新增 Kind/Encoding/SignalCount/ProfilesDevVersion。
- 新发送选项 `core.WithCorrelation(id)`：Batch.correlation 至此有发送面入口
  （此前 spec §11.6 的 correlation 幂等收敛无参考实现可用，审查 P1-4）。

### 破坏性变更（2026-11-24 第二批）

- **`core.CorrelationDeduper` 去重键改为 (agentID, correlation) 复合**：
  `Dedup(agent, correlation)`/`Seen(agent, correlation)` 签名变更——不同 agent
  的相同句柄此前会互相吞掉（审查 P1-4）。调用方把现有 key 拆为 (agent, corr)
  两个实参即可。
- **服务端可靠通道并发满改为背压**：BATCH 处理并发（TCP 8 / QUIC 64）满时阻塞
  等槽位（受连接 ctx 约束），废止「released(server_draining) 直拒」——直拒把
  攒批突发变成大规模重投（实测窗口 64 > 并发 8 时约半数首投被拒）。发送速率
  本就该由 credit 约束，并发槽只约束处理并行度；tcp-binding §7 同步修订。
- **会话确认点移位（审查 P1-3 半解）**：`SessionConnected` 事件与命令通道注册
  从 HELLO_ACK 发出移至服务端首个成功解密的 data 帧——重放 HELLO 的会话（无
  密钥）此前可接管在线表与命令路由（实测 COMMAND 投递到重放会话）。纯命令型
  agent 在首条数据前不可命令寻址（参考实现的 agent 均持续发送遥测）。spec
  新增 §3.4a。
- **E2E 基准 credit 纪律**（审查 P2-12）：raw harness 按「在途 ≤512」节流、
  facade 基准对 window_exceeded 指数退避——间歇性 `credit exhausted` 崩溃与
  sink 哨兵跌破修复。

### 依赖（2026-11-24 第二批）

- 新增 `go.opentelemetry.io/proto/slim/otlp v1.11.1`、
  `go.opentelemetry.io/proto/slim/otlp/profiles/v1development v0.4.1`。



- quic-go v0.64.0 → **v0.65.0**（上游最新正式版）。API 无断裂（上游唯一的 breaking
  变更在 http3，本库不使用）；upgrade 前后握手/大批次/RESULT 时延三项基准经 6 样本
  秩和检验无统计显著差异（吞吐基准间歇性失败，见审查报告 P2-12，未对比）。
  v0.65.0 的 DATAGRAM 帧不再饿死 ACK/控制帧重传（#5970）对 DGRAM 路径有利。
  **go.work 推荐形态变更**：`use .` + `replace pollux-go => ../pollux-go`（详见
  CONTRIBUTING）——旧形态 `use (. ../pollux-go)` 会经 pollux-go 的子树 replace
  把本地 quic-go 换成 fork，与 CI/下游解析不一致。

### 破坏性变更

- **transport 接口扩展（internal/protocol，binding 实现方可见）**：新增可选接口
  `DataQuiescer`（服务端：data 逻辑通道见底判定）与 `DataCloser`（客户端：CLOSE 之前
  结束 data 发送方向）。未实现时各自回退到旧行为（静默窗口兜底 / 无操作）。
- **客户端结果回调新增本地合成 level**：`ResultHandler` 的 level 除 wire 枚举名外，
  新增 `"timeout"`（RESULT 等待超时，此前已有但未文档化）与 `"unknown"`（会话在终态
  RESULT 到达之前终结——对端关闭、读错误、Close 排空超时）。unknown 为新增通知面：
  此前这些批次无任何回调，静默丢失。
- **服务端停机语义**：`Start` 返回前 MUST 等待在途连接收尾（上限
  binding.DefaultShutdownDrainTimeout = 40s）——此前立即返回，在途批次的最终回执
  只在进程恰好存活时发出。同步等待 Close 的调用方需知晓新语义。
- **v1 Listener.Close 语义收紧**：现在会关闭共享 UDP socket（行为不变），但新增
  `Listener.StopAccepting`（只停接受、不断连接）且 binding 停机编排依赖先后者——
  直接操作 listener 的部署须改用 Server.Close/ctx 取消路径。

### 修复（安全 / DoS）

- **pre-auth 握手总时限**：新增 HandlerConfig.PreAuthHandshakeTimeout（默认 30s），
  认证完成前控制帧读取受总时限约束——此前仅有逐帧读超时，持续发送无害帧的未认证
  对端可无限占用并发槽位（审查 P1-1）。
- **认证前帧上限**：认证前接收帧受握手帧上限（64KiB）约束，不再沿用 16MiB 数据面上限。
- **认证前 data 帧不排队**：两个 binding 对认证前到达的 data 域帧读出即弃——此前
  TCP 上灌满 data 通道（8×16MiB）即可让逐帧读超时失效、无限期钉住连接槽位与内存
  （实测约 159MiB/连接；审查 P1-1）。

### 修复（正确性）

- **优雅关闭不再丢数据（审查 P0-1）**：客户端先进入 Draining、结束 data 发送方向
  （QUIC FIN）再发 CLOSE（携带与本端 DrainTimeout 一致的排空预算）；服务端处理
  CLOSE 前先等 data 面静默（先于 CLOSE 到达的批次全部完成准入处置），此后才进入
  排空；QUIC transport 关闭改为先 FIN control stream、等对端关闭或有界宽限期
  （3s）后才发 CONNECTION_CLOSE——此前写完最终帧立即关闭，排队中的帧被丢弃
  （零丢包下实测 20 次优雅关闭 15 次拿不齐 durable 回执；「发完即 Close」在 TCP
  上丢 24%、QUIC 上全部丢失）。服务端 ctx 取消的停机路径同编排：先停止接受、等
  在途连接收尾、最后释放监听资源（v1 须最后关共享 UDP socket）。
- **连接中断 / 排空超时通知应用**：会话终结时未终态批次逐个以 level="unknown"
  上报 ResultHandler 并可经 `Client.PendingSeqs` 查询——此前直接清账本，零通知。
- **CloseConn 幂等**：ntls 客户端连接已被对端关闭时 `Close()` 返回 nil（此前
  返回 "use of closed network connection"，40% 的正常关闭被误报为错误）。
- **QUIC data 读 goroutine 感知连接收尾**（core.ReadCtxLimit）：停机时 data 读
  立即退出——此前等到 QUIC 空闲超时（10s），把 Handle 收尾（sink 排空、最终回执
  下发）整体拖住，是停机回执丢失的第二根因。

### 文档

- spec §3.7 补「CLOSE 与数据的先后」规范性清单；§9.3 pre-auth 策略补握手总时限、
  认证前帧上限与 data 帧不排队三条。
- 回归测试 13 项：conformance 关闭语义 4 + 握手总时限 2、ntls pre-auth 3、
  v1 真实 QUIC 关闭语义 3 + pre-auth 1——全部在未修复基线上验证失败、修复后通过。



### 新特性（2026-11-07 追加）

- **TLCP wire 恢复 ALPN 版本身份（spec §0.1）**：上游 pollux-go v0.1.0-0 支持 TLCP ALPN 协商（RFC 7301）后，ntls 双侧 TLCP Config 声明 `mbta-ntls/1`（客户端提议 + 服务端偏好；客户端 ALPN 信任门拒绝服务端选择未提议协议）——此前「TLCP 无 ALPN 协商」的上游限制偏差消除，`NegotiatedProtocol()` 端到端断言见 `ntls/alpn_test.go`。

### 依赖

- 上游同步：`github.com/iuboy/pollux-go v0.5.2 → v0.1.2-2`（世系重置后含 quic-go subtree v0.65.0、TLCP ALPN 协商、HandshakeContext 中途取消、`VerifyDualCertSignatures` 真验签、Deprecated/无认证 sm4 模式清理、第四轮安全审计修复——2 P1/6 P2/P3 批——与清单外收尾；本仓消费面无 API 破坏）。
- Go 指令基线 1.26.9 → **1.26.10**：GO-2026-6809（crypto/x509 不信任被攻陷的中间证书）在 1.26.10 修复，CI govulncheck 硬门禁基线随之清零。
- 其余升级至最新：`emmansun/gmsm v0.45.2`、`fxamacker/cbor/v2 v2.10.0`、`golang.org/x/net v0.62.0`（x/crypto、x/sync、compress、lz4、ulid、prometheus、protobuf 已为最新）。

> 本节聚合 r3 协议重写与 2026-10 全面代码审查（docs/code-review-2026-10-22.md）
> 的修复成果；2026-11 对抗性检查的修复一并计入。

### 破坏性变更

- **API 面破坏性收口（2026-11 对抗性检查裁决，默认破坏性策略下执行）**：
  - `v1.Listen(ctx, cfg)` → `v1.Listen(cfg)`：ctx 是签名死参数（listener 创建非阻塞），与 `ntls.Listen(cfg)` 统一同构；`binding.RunSpec.Listen` 闭包签名同步 `func() (L, error)`。
  - `v1.StreamPicker`/`v1.DataStream`/`v1.NewSingleStream` 转为未导出（`streamPicker`/`dataStream`/`newSingleStream`）：传输写路径只接受内建 deadline 包装，导出的「扩展点」是假象（自定义实现被 WriteFrame 显式拒绝）。
  - `core.New(reg)` Deprecated 别名删除（语义不明，`core.NewMetrics` 是唯一正名）。
  - `v1.Server`/`ntls.Server` 对 `binding.Server` 的 embedding 改为未导出字段：内嵌提升曾把 `binding.Server.Run(ctx, RunSpec)` 泄漏进公共 API（RunSpec 是 internal 类型，外部无法构造合法实参）。
- **ntls `TLSMode bool` → `Mode` 枚举**（无兼容别名）：`ServerConfig`/`ClientCredentials` 删除 `TLSMode bool` 字段，改用 `Mode`（`ModeTLCP` 零值缺省 / `ModeTLS13`；未注册值构造期 fail-fast）。一个 bool 同时切换 ALPN/密码栈/证书形态的设计无法扩展第三种模式。`NTLSProfileFor` 签名同步改为 `func(mode ntls.Mode) corepb.Profile`。迁移：`TLSMode: true` → `Mode: ntls.ModeTLS13`；`TLSMode: false` → 删除字段或 `Mode: ntls.ModeTLCP`。
- **`core.Outcome` 零值语义**：零值由 `OutcomeAccepted` 改为 `OutcomeUnspecified`——sink done 漏设 Level 时协议层按 released(internal) 处置并告警（此前静默合成 accepted，durable 模式下数据未落盘却回执已持久化）。handler MUST 显式设置 `Level`。
- **corepb 生成代码 package 名 `mbta` → `corepb`**：与目录一致（`go_package` 的 `;corepb`）。未起别名的 `import "github.com/iuboy/mbta-go/corepb"` 调用方需把 `mbta.` 前缀改为 `corepb.`；带别名的调用方不受影响。
- **`ServerPolicy` 部分配置 fail-fast**：`IsZero` 修复后，仅配置个别字段的策略不再被静默丢弃回退默认（此前单独配置 `DatagramRateBytes` 会被覆盖为不限速），改为 NewServer 构造期报错。存量调用方需补全字段或显式传零值结构。

### 新特性

- **运维命令通道扩展至 ntls binding**：`ntls.ServerConfig` 增 `Commands` 字段（此前仅 v1 支持，facade 对 ntls-only 部署静默失效）——双 binding 均可经 `WithCommandRegistry` + `Registry.SendCommand` 寻址 agent。

### 修复

- **安全**：ntls TLCP 服务端配置 `CAFile` 即启用 mTLS（此前 `ClientAuth` 缺省 NoClientCert，mTLS 静默失效）；服务端去重 `accepted` 集合加上限（认证后内存 DoS）；SignalBatch 校验层接入接收管线（signal_type/条数/控制字符/trace 格式此前不设防直达 sink）；CBOR 解码上限收紧（默认 131072 → 256/10000/16 层）；QUIC 认证前帧读 30s 上限（此前 control 5min、data 无界）；`guardedCounter` 拦截 NaN/+Inf；认证失败日志不再打印攻击者可控的原始 capabilities。
- **正确性**：客户端写失败拆连接（流去同步防护对齐服务端）；CREDIT 单零维度不再误拆连接；reaper 超时回收后迟到 RESULT 不再二次回调（durable 的 ACCEPTED→DURABLE 双派发保留）；命令幂等窗口满时环形淘汰（此前整体清空致重发窗口内重复执行）；命令 pending 按 (agentID, commandId) 隔离（跨 agent 同 ID 不再串线）；DGRAM 默认限速 8MB/s（此前 0=不限）；服务端停机路径 released 回执不再被已取消 ctx 静默丢弃。
- **行为修正**：facade Server ctx 取消正常退出后 `started` 复位（可直接重启）；binding `starting` 态 Close 等待收敛后再关闭（此前返回 nil 但服务器继续监听）；`SessionDisconnected` 仅对已认证连接派发。
- **注释审查遗留修复**：`ChunkID` 降级路径两次 `PutUint64` 写入区间重叠（`u[8:16]` 覆盖 `u[6:14]` 的字节 8..13，与注释意图不符），改为时间戳 + 取反 XOR 折叠的非重叠布局；`sink_failures_total`/`batch_latency_seconds` 的 prometheus Help 文案对齐 r3 语义（v1 的 "ACK"/"handler error" 措辞）；`touchZstdDictLocked` 清理未使用参数。
- **文档对齐**：spec 与实现收敛——§1.2 帧注册表补 COMMAND/COMMAND_ACK（13→15 个）、§8.2 能力表补 `control_commands`、§5.4 credit 攒批改为「100ms 懒定时发放任意 >0 回收量」（阈值方案废止，v2-design H5 同步）、PING/PONG 与 §9.2 更新为双 binding 应用层心跳（废止 QUIC「MUST NOT 发 PING」初版裁决，随 0.7.0 心跳特性）。
- **ctx/_ 审查修复**：`CoreClient.teardownPhase` 的 cause 死参数改为 Debug 观测日志（close 路径的 "user close" 此前无痕）；binding 在 ctx 取消时关闭 listener 失败不再静默吞错；QUIC DATAGRAM 接收循环改用连接自身 ctx（退出语义不再单一依赖 ReceiveDatagram 报错）；`Transport.SendFrame` 的无 deadline 写超时兜底契约与 `SendControlFrame` 的分离 ctx 语义写入接口文档（防新 binding 漏写兜底导致拆除期写永久阻塞）。
- **提示词工程规范化**：AGENTS.md 重写为逐项对码核实版（概览/环境陷阱/实有 make 目标/安全不变量/代码约定/架构地图，GitNexus 自动块保留）；CLAUDE.md 改为 `@AGENTS.md` 导入（原两文件逐字等同 44 行，双维护漂移风险）；新增 docs/prompt-engineering.md（编写规则、修改 checklist、本仓库历史教训）；修正 CONTRIBUTING.md 失实内容（不存在的 `make test-conf`、未 pin 的 lint 版本），证书生成说明改为实有的 `make gen-certs`。

## [0.7.0] - 2026-10-19

> 以下 0.1.0–0.7.0 条目属旧世系（r3 之前），仅作历史记录保留——对应标签已移除。

### 破坏性变更

- **时间字段毫秒→纳秒**（4ce8791）：`SignalRecord` 的 time/observed/start/end 与 `Ping`/`Pong` 的 `*_unix_ms` → `*_unix_ns`。proto 字段号不变（wire 二进制兼容），但 JSON 名与数值语义破坏性变更——跨进程时间统一纳秒。构造点 `UnixMilli`→`UnixNano`，构造/断言/示例全部随动。

### 新特性

- **运维命令通道**（58da826/3d38623/014c016/4230ced）：COMMAND/COMMAND_ACK 帧对 + `control_commands` 能力位（客户端 fail-fast 拒绝未知能力）+ `RULESET_APPLY` 命令类型（安全检测规则包签名信封下发）+ facade `WithCommandRegistry` 透传。READY 即登记命令路由，OnSession(CONNECTED) 后接收方即可向 agent 下发命令。
- **应用层心跳**（394beba）：双 binding（v1 QUIC / ntls TCP）注入，消除 QUIC control stream 5 分钟空闲断连。
- **会话生命周期契约**（22cc9dc）：OnSession conformance 测试锁定 nil 容忍与事件投递。

### 安全

- **代码级安全审查修复**（b5978cd）：proof 失败告警 token 原文前缀 → SHA-256 指纹（first_fingerprint，零原文暴露）；新增 `core.SessionKeys.Wipe()` 服务端干净收敛路径密钥擦除（abandon/客户端侧不擦除的裁决见实现注释）；token 高熵要求（≥128bit）升格规范 MUST（spec §2.2 要点 9 + README）。
- **Go 基线 1.26.9 + vuln 硬门禁恢复**（99e0402）：清零 8 条 stdlib 漏洞（GO-2026-6617 等），移除 Vulnerability scan 的 continue-on-error。
- **DISCONNECTED 回调 nil 守卫**（59d79a7/46b8e41）。

### 依赖

- pollux-go v0.4.4→v0.5.2（tlcp 安全加固批承接：空套件回退对齐默认姿态/入口套件校验/ALPN 信任门/CKE 预言机消除；smx509 IP 名称约束缺口已知事项入档）、quic-go v0.61.0→v0.64.0、gmsm v0.45.0、x/crypto v0.58.0、cbor v2.9.6、klauspost/compress v1.20.3、pierrec/lz4 v4.1.33、prometheus 全家 v1.25.0 系、protobuf v1.36.11→v1.36.12（prometheus/common 硬性要求，pin-minor 策略内；CI protoc-gen-go pin 同步）、ntls TLCP ServerName 地址推导（pollux-go 新握手校验适配）。

## [0.6.0] - 2026-08-22

### chore: 无用代码与文档清理（第七轮：r3 收尾后无引用面清扫）

- **死代码删除**（全部经 GitNexus impact + 全仓 grep 验证零引用）：`CreditLedger.MarkFailed`（生产 reaper 用 `ReapExpired`，仅测试引用的死 API，连同 conformance 断言一并移除）、`CreditManager.LookupSlot`、`SettleGrant.Seq`、`CoreClient.AckMode`（连同 write-only 的 `ackMode` 字段与握手 Store）、`CoreClient.DictID`、`SessionEvent.Hostname/InstanceID/AgentVersion/OS`（r3 HELLO 无对应 wire 字段、handler 从未填充，扩展元数据经 HELLO.meta 自由携带）。
- **过时注释修正**：v1/quic_transport.go 旧帧名（ACK/NACK/WINDOW/THROTTLE/AUTH_OK → r3 RESULT/CREDIT/PONG/DICT/CLOSE/ABORT）；AUTH_OK 术语（→ HELLO_ACK）；core/codec.go 已删除的 JSON codec 提及；client_control.go 对已删 MarkFailed 的提及。
- **文档修正**：docs/performance-optimization.md 全量重写（原为 r3 前实现笔记，引用已删除的 delivery.go/ack_tracker.go/flow.go/RawEventSink 接口族/AUTH_OK 密钥下发/0-RTT 等大量失效内容）；docs/README.md「已知实现差距」三条已关闭项移除（100ms 定时攒批/客户端压缩启发/Draining 显式入口均已实现）；mbta-core-spec.md 重复的 §11.5 编号修正（部署模型 → §11.6）；v2-design.md 悬空引用 §4.3/§4.4 修正；根 README 服务端选项表补 `WithZstdDict`；CHANGELOG §11.5 引用同步；.golangci.yml 移除指向不存在的 core/capability.go 的 goconst 豁免；Makefile `.PHONY` 补全（test-all/tidy/help）；AGENTS.md/CLAUDE.md 索引计数刷新。

### 协议 r3 重设计（破坏性，直接在 v1 代码库原地重构，不引入新版本号）

按 docs/v2-design.md（r3 实施版）执行的全量协议重写，**无向后兼容**（无生产部署）：

- **帧格式**：`[type(1)][flags(1)][varint len]`（~4B vs 旧 ~14B）；type 高位为通道域（control 0x00-0x7F / data 0x80-0xFF）；删除 magic/version/ChannelID/MoreFollows/Coalesced 死位；flags 全保留（压缩标识移入 Envelope）。
- **握手 1-RTT**：HELLO（profile+eph+token_proof）→ HELLO_ACK（epoch+ack_mode+limits+credits+server_eph+finished）。token_proof = HMAC(token, H(transcript))——token 不上线；密钥 ECDH+transcript 派生（intl=X25519/AES-GCM，gm=SM2/SM4-GCM），**密钥永不上 wire**（删除 AUTH_OK 明文下发）；HELLO_ACK 全字段入链（防 TLS 终止点篡改 limits/credits）；epoch 服务端按 agent 单调分配。
- **流控 credit 单机制（模型 B）**：RESULT 不隐含返还，返还一律经 CREDIT 帧；服务端 reaper（60s）回收 stuck inflight；客户端 reaper 只标记不回补（防账本发散）；DGRAM 豁免 credit 但限并发+令牌桶。
- **去重（集合制窗口）**：`[low, cap]`，low=连续已接受前缀+1（乱序不推进）、cap=累计发放批数；窗内乱序接受；duplicate 幂等回执；终态环 K 条（RESULT 丢失后同 seq 重发回存储 outcome）；窗外 → ABORT(window_exceeded)。删除全局 ReplayCache。
- **RESULT 统一反馈帧**：accepted/durable/rejected/released 四级（AMQP settlement 语义）；错误码 wire 上只传 varint 数字（注册表 §8）；删除 ACK/NACK/THROTTLE/WINDOW/ERROR/AUTH_* 帧族。
- **Envelope**：compress-then-encrypt；确定性 nonce = prefix(4B)‖seq(8B)（全宽 seq，无截断重用）；AD 覆盖帧 type/flags + session_id + key_epoch + seq + compression + profile。
- **Sink API**：注册式单接口 `OnBatch(SinkOptions, handler)`（Raw/Durable/Async 静态声明），替代 6 接口矩阵；done 契约（幂等/单调/deadline 合成/panic recover）为规范性 MUST。
- **状态机**：client 4 态（Idle/Ready/Draining/Closed，Closed 一等出边）/ server 3 态；zombie 会话 teardown（控制读循环致命退出统一收敛）。
- **配置单层化**：v1/ntls ServerConfig 直接承载 ServerPolicy + SinkOpts/SinkHandler；facade WithSink 替代 WithEventSink。
- **删除**：AUTH 族消息、SecureEnvelope 旧结构、ReplayCache、AckTracker ring、ThrottleState/Window/Inflight、challengeNonce 往返、session ticket 体系（0-RTT 移为演进项）、JSON codec、错误码字符串双轨+legacy 别名、接口探测矩阵。
- 测试全量重建：conformance 81 项（握手/密钥日程/envelope/credit 账本/集合窗口/sink 契约/dedup/close + capability 四项）+ integration 5 项（v1 QUIC + ntls TLCP 全链路 + 并发 + 连接背压）+ 基准 45 项（密钥日程/envelope/帧/流控/密码原语 + E2E 吞吐/延迟 + perf JSON 导出）。
- **capability 演进项落地**：`dual_integrity`（envelope 外层 HMAC，协商启用，独立 Expand 密钥段，fail-closed 对称校验）；`zstd_dict`（服务端静态字典经 DICT 帧(0x22)下发，>512B 批自动 ZSTD_DICT 压缩，字典不入 transcript——经 TLS 通道保护、篡改最坏解压失败）；客户端 `SendDatagram`（QUIC DATAGRAM 不可靠通道，豁免 credit；传输/能力不满足降级可靠路径）；压缩启发（≥4096B ZSTD、字典激活后 512B-4096B ZSTD_DICT）；QUIC 服务端 datagram 接收接入 data 通道。
- **实现差距修复**（spec/bench 审查发现）：zstd encoder 池化（4KB seal 374µs/13.5MB allocs → 微秒级）；v1.Dial UDP socket 泄漏（Conn 持有引用、全部关闭路径统一走 Close）；CREDIT 100ms 定时攒批（消除低吞吐连接的额度拖死与"服务端阈值>客户端钳制"饿死组合）；HELLO.profile 与服务端策略一致性校验；CLOSE 进入 Draining 态；CREDIT 单维零 → ABORT；服务端 session TTL 强检。
- 文档：README 按新 API 重写；mbta-core-spec.md / mbta-tcp-binding.md 按 r3 全量重写（旧 diagrams/sink-async-design 移除）；v2-design.md 为设计与三轮审查记录。

### Refactored（第六轮清理：回归验证 + 兼容代码移除 + 调用链审查）

**兼容/向后代码移除**：
- **Metrics 接口清理**：删除 9 个旧概念 counter/gauge（BatchesAcked/Nacked、Throttled、PartialAck、ReplayCacheHits/Evictions、WindowCurrent×3、ThrottleSeconds——协议中已不存在的 THROTTLE/ACK/NACK/WINDOW/ReplayCache 概念的遗留面）；新增 r3 语义 `CreditsOutstanding()`/`SinkQueueDepth()` gauge。
- **错误码别名重构**：旧 `ErrCode*` 别名收敛为显式 `Local*` 家族（`LocalConfig`/`LocalSession`/`LocalBatch` 等——不上 wire 的本地错误分类面，与 wire 注册表的语义混淆消除）；删除零引用别名（ErrCodeValidation/ErrCodeEnvelope/ErrCodeThrottle）。

**不合理分支及调用链修复**（agent 审查产出 12 项，全部修复）：
- **死分支**：客户端 profile 交叉校验恒假（hello 由本侧构造）删除；Settle alreadyTerm 死防御（stale 检查已覆盖）删除；OnCredit 恒假 clampB 检查删除；binding.Handshake 恒失败 RollbackIdle 删除（及 SmTransition/RollbackIdle 死方法）。
- **重复处理**：processBatch 的 Envelope 双重解码消除（decodeAndValidate 接受已解码引用）；makeEvent 的 Batch 重复解码消除（直接用形参 payload）；密钥日程 pskCK 三步链两处复制粘贴收敛为共用 helper；runSinkTask 手抄的 panic 契约收敛到 callHandler 单点。
- **死存储/死常量**：CoreHandler.profile 零引用字段删除；creditFlushFraction 死常量删除（阈值攒批机制已在根治版移除，注释同步修正）。
- **注释与代码矛盾**：TCP SendDatagram 虚构回退路径、ntls 客户端降级机制描述错误、reaper 阈值注释、PubBytes 首返回值恒 nil——全部修正或简化签名。
- close 状态收敛去重（teardownPhase 单层）；controlLoop 双 default 分支合并。

### Refactored（结构根治收尾：第五轮审查剩余项）

- **teardown 单一收敛序列**：`teardownPhase` 抽取为 close 与 fatalTeardown 的公共尾部（取消 lifecycle/状态收敛/清账本/唤醒 drain）——未来新增清理步骤只改一处，两条路径的步骤漂移在结构上收敛。
- **SetTransport 竞态守卫**：lifecycle 启动后注入 → panic（fail-fast 编程错误）；重复注入 → 告警覆盖。"Ready 后替换 transport 的数据竞争"与"未注入即用的 nil panic"（已有 nil 守卫）双封闭。
- **DualMAC 派生单点**：`core.DeriveSessionKeysWithCaps`（基础日程 + dual_integrity 协商追加）双端共用——两侧逐行复制的漂移面（能力名/info 串笔误 → mac 判定不对称全连拒）消除。
- **DICT 客户端防护**：未协商 zstd_dict 收到 DICT → 拒绝（越权注入）；字典尺寸 > MaxZstdDictBytes → 拒绝（CPU/注册表翻搅）。
- **Seal 对称拒绝 KeyEpoch≠0**：不再可构造"本地成功、对端必拒"的静默故障帧。
- **EpochAllocator facade 共享注入**：v1/ntls ServerConfig 新增 Epochs 字段，facade 双监听共享一份——同 agent 跨 binding 纪元单调（此前各自独立计数）。
- 测试钩子（OverrideExpiry/ResetZstdDicts/Config）doc 明示"测试专用、禁用于生产"（conformance 为外部包无法用 export_test 模式，保留为显式契约而非隐式污染）。

### Refactored（结构根治批次：设计可规避缺陷第五轮审查产出）

以「令牌化 settle + 单一真相」根治六项活缺陷与其背后的 bug 温床：

- **SettleGrant 令牌**（core/credit.go）：准入返回一次性 grant，`Accept/Settle/Release` 内部原子完成 RESULT 发送 + 终态环记录 + 额度回收——双发与漏偿在构造上不可表达（历史 RESULT 双发 ×3 的结构性根治）。stale grant（被 ForceSettle 抢先）完全 no-op（终态不可变）。
- **CreditManager 单一真相**（core/credit.go）：AdmissionWindow + handler 六计数器 + SetCap 三处真相同步合并为单锁单结构；删除公共 SetCap。占位式准入根治「Admit→Register 解密间隙并发同 seq 双接受」；`accepted` 集合查环根治「乱序前缀下幂等重发失效」（low 推进不再是正确性前提）；ForceSettle 与 grant.Settle 共享防双回收守卫。
- **六项活缺陷修复**：① sem-full 直拒 grant 化（credit 守恒闭环，不再单向泄漏）；② accepted_only 统一 enqueue-then-settle（先 ACK 后入队丢数据的顺序不可再发生）；③ 乱序终态重放幂等回执；④ facade ntls profile 推导单点化 `NTLSProfileFor`（服务端/客户端共用，TLSMode=true 组合经 facade 可互通）；⑤ 客户端写失败 `CreditLedger.Rollback` 补偿；⑥ 移除 cap 数值判定（超发防线=额度检查；seq 空间含 DGRAM 的混发误杀根治）。
- **双管线收敛**：`decodeAndValidate` 共享校验管线（BATCH/DGRAM 单一清单——DGRAM 此前缺 TTL/events 上限且尺寸检查次序在解码后）。
- **客户端收敛**：fatalTeardown 置 closed（与 close 共享终态语义）；nil-tr 守卫（未注入即 Handshake 给明确错误）；AckTimeout 实驱动（AckReaperLoop——此前 MarkFailed/ReapExpired 为死配置，超时 slot 经回调以 "timeout" 通知）。
- **资源惰性化**：sink worker 懒启动（首个成功入队触发，握手前零 goroutine）；CREDIT flush 懒 arm（首个 Settle 后一次性 100ms 定时器，替代常驻 ticker——万连接省 10k/s 唤醒）；DGRAM 限速配置化（Policy.DatagramRateBytes）。
- 测试：CreditManager 单元 8 项（守恒/双 Settle 防护/占位并发/直拒守恒等）+ 既有 conformance 全量适配（超发断言改为额度语义）。

### Fixed（遗留问题批次：规格/基准双向审查产出）

- **max_frame_bytes 接入接收路径**：服务端 transport 构造参数携带 policy 值（v1 data/control 读、ntls readLoop）；客户端经 `FrameLimitSetter` 在 HELLO_ACK 后注入协商值（clamp 16MB 硬顶）；`core.ReadFrameCtxLimit` 新增；`ServerPolicy.Validate` 加帧上限硬顶校验。
- **客户端 TTL 实检**：HELLO_ACK `expiry_unix` 存入 `CoreClient.expiry`，`SendBatch` 前置拒绝过期会话（与服务端 TTL abort 对称；此前为恒返回 0 的 stub）。
- **ntls TLSMode→profile 推导**：facade `initNTLSServer` 按传输模式推导（mbta-tls/1→intl、mbta-ntls/1→gm），消除"TLS1.3 通道上跑 SM2/SM4 应用层"的静默错配。
- **zstd 字典从进程单例改为键控注册表**：`core.ZstdDictCodec`（池化 encoder + 共享 decoder），`RegisterZstdDict` 按 (dict_id, 内容哈希) 幂等注册（LRU 上界 8 防字典洪水）；`SealParams.Dict`/`OpenEnvelope` 显式传 codec——共享的是池（性能），隔离的是选择权（正确性）；同进程多服务端/多客户端配不同字典不再互相覆盖。
- **CREDIT 100ms 定时攒批**：服务端 reaper 增加 flush ticker，任何 >0 回收量按时发放——消除低吞吐连接的额度拖死与"服务端阈值>客户端钳制"饿死组合。
- **多副本 at-least-once 边界的应用层闭环**：新增 `core.CorrelationDeduper`（进程级 LRU + 可选 TTL）；spec §11.6"部署模型与投递语义"成文（单领导处理推荐 / active-active 边界 / 重启语义）。
- zstd encoder 池化（4KB seal 374µs/13.5MB allocs → 微秒级）；v1.Dial UDP socket 泄漏修复（Conn 持有引用、全部关闭路径统一 `Conn.Close`）。
- 回归测试 +8：帧自定义上限/TTL 拒绝/定时攒批/TLSMode 推导（gm/intl）/v1 恒 intl/CorrelationDeduper 4 项。

### Fixed（第二轮深查修复批次）

- **High**：未认证连接可无限钉死并发连接槽位（DoS）——QUIC 等待首个 control
  stream 无 deadline（改 30s 超时，`firstStreamTimeout`）；TCP readLoop 无读超时
  （认证前 30s、认证后空闲超时，经新增 `protocol.AuthMarker` 钩子在 AUTH_OK 后切换）。
- **High**：`Server.Close()`（不取消 ctx）后 AcceptLoop 对 `net.ErrClosed` 无限自旋、
  Run 永不返回——现在识别 listener 关闭并退出。
- **High**：Close-before-Connect 耗尽 closeOnce 后，Connect 放行、最终 Close 变
  no-op（连接与 4 个 lifecycle goroutine 泄漏）——CoreClient 新增 closed 权威标志，
  状态机补齐任意早期态 → Closed 出边，StartLifecycle 拒绝在已关闭实例上启动。
- **High**：控制读循环致命退出（读错误/服务端 CLOSE/fatal ERROR）后会话不收敛
  （僵尸 READY：SendBatch 持续"成功"、ACK 永不到来、Close 白等满 DrainTimeout）——
  三条路径统一 teardown（取消 lifecycle + 退回 Disconnected + 清空 tracker + 拆连接）。
- **Medium**：`close()` 清零密钥与锁外 `buildAndSend` 读密钥的数据竞争（竞态窗口内
  envelope 用半零密钥算 HMAC，静默丢 batch）——密钥快照移入 sendMu 临界区。
- **Medium**：解压预分配 `Grow(len(src)*4)` 在不可压缩 16MB 帧上放大 4 倍内存
  （单帧 64MB 立即分配）——封顶 `MaxDecompressedSize+1`。
- **Medium**：`ReadFrameCtx` 的 ctx 取消不能唤醒已阻塞的读（最长挂 5 分钟；QUIC
  服务端控制读同模式）——新增 ctx.Done watcher 立即唤醒。
- **Medium**：TLCP 握手不可中途取消（pollux-go 仅入口检查一次 ctx），stalled 对端
  使 Dial 永久阻塞——对 rawConn 设整体握手 deadline。
- **Medium**：WINDOW/HELLO_ACK 携带零/负值窗口使客户端发送永久静默冻结——
  校验并忽略非法帧（保留当前限额）。
- **Medium**：帧写部分失败（短写/deadline 中断）后连接不拆除、流永久去同步——
  `core.Write` 检测短写，服务端 transport 写失败即拆连接。
- **Medium**（第一轮修复自查）：`SinkQueueMaxBytes<0` 时字节记账只扣不记（负漂移）
  ——归一化为 MaxInt64 使记账无条件配平；`enqueueSinkTask` 的 sinkDone 检查 TOCTOU
  收口（发送后二次检查，跳过 accepted 谎报）；`close_timeout_ms` 增加服务端下限 1s。
- **Low**：AckTracker 拒绝 `seq==0`（伪造 ACK 命中空槽使计数下溢、drain 白等）；
  AUTH_OK 密钥长度强校验（省略 AEAD 密钥不再静默降级 HMAC-only）；Replay 回退不
  降级已 Durable 条目（消除重复 durable ACK 窗口）；客户端会话过期前置检查；
  redirect handler ctx 挂接 lifecycleCtx；v1 Dial 本地 UDP socket 绑定 wildcard
  （修复 IPv6 对端 EINVAL）；QUIC transport Close 使用非零 error code；ntls 客户端
  写锁改 ctx 可取消信号量；SendFrame 的 ChannelID 路由文档校正；示例代码改用
  CA 校验（不再 InsecureSkipVerify）。

### Fixed（第一轮代码审查修复批次）

- **Critical**：`RawEventSink` + `AsyncDurableSink` 组合下原始 batch 字节被静默丢弃、
  且服务端仍发 durable ACK（数据丢失 + 谎报持久化）。修复：新增可选接口
  `core.RawAsyncDurableSink`（`OnRawBatchAsync`）承载 raw 异步快速路径；未实现该
  接口的组合强制完整解码后走 `OnSignalBatchAsync`（接口契约）。
- **High**：sink worker 排空无超时——卡死的 sink（不感知 ctx）使 `Handle` 永不返回，
  连接槽位（connSem）与 goroutine 永久泄漏。修复：排空改为有界等待（复用 drain
  超时），超时后取消 `sinkCtx` 并放弃等待。
- **High**：客户端窗口满时的重试风暴白白消耗 seq 产生空洞，推大 AckTracker 跨度，
  即使容量已空出发送仍被拒（连接停摆至全部排空）。修复：`SeqGenerator` 新增
  `Peek()`，`reserveInflight` 改为「Peek 构造 → CanSend → 通过后 Next 消耗」。
- **High**：CI 从未执行 `test/` 下 815 行集成/性能测试（缺 `-tags integration`）。
  新增 `integration` job：生成证书后运行 `./test/ ./v1/ ./ntls/`。
- **High**：proto 漂移校验使用 `protoc-gen-go@latest`，插件版本写进生成文件头导致
  校验随上游发版必然失败。已 pin `@v1.36.11`。
- **High**：`test/data/ntls/gen_certs.go` 输出目录基于 cwd 的 fallback 会把 PEM 写到
  仓库根。改为基于 `runtime.Caller` 的源码路径定位。
- **Medium**：`durableNotifier.seen`（sync.Map）只增不删，长连接内存无界增长。改用
  ReplayCache 状态去重（新增 `ReplayCache.MarkDurable`），顺带修复异步 durable 路径
  不回写 `ReplayDurable` 导致重试 batch 收 ACCEPTED、useAckLevel 客户端 slot 钉满
  窗口的问题。
- **Medium**：data drain 超时后 `close(sinkQueue)` 与存活 `processBatch` 的入队构成
  send-on-closed-channel panic。`sinkQueue` 永不 close，改用 `sinkDone` 通知 worker
  排空退出。
- **Medium**：sink 异步队列只按条数（256）限界，单连接内存可放大至 ~2GB。新增字节
  维度上限（默认 32MB，`SinkQueueMaxBytes` 可配）。
- **Medium**：`durable_ack` 能力未按 sink 类型门控——纯 EventSink 配置该能力时
  useAckLevel 客户端 slot 挂满 5 分钟超时。握手时按 sink 是否能产生 durable 确认
  过滤 SelectedCapabilities。
- **Medium**：DATAGRAM 路径未纳入 DoS 防护（同步调 sink 阻塞整个 dataLoop）。改走
  batchSem 并发上限 + 前置压力检查。
- **Medium**：`NewChunkID` 每次调用新建 `ulid.Monotonic` 熵源，丢失毫秒内单调性且
  热路径多 4KB 分配。恢复进程级共享 `LockedMonotonicReader`。
- **Medium**：Close 后 Connect 报误导性 "already connected"；dial 失败后状态机滞留
  `Connecting` 导致同实例重试必然失败。按状态区分报错 + dial 失败回退
  `Disconnected`。
- **Medium**：v1 客户端 control 通道写无超时（与 ntls 不对称），对端停止读控制流时
  `Close()` 卡死。补 deadline 绑定。
- **Low**：错误码新增旧 `ERR_*` wire 码别名（`MatchWireCode` 接收方向兼容 v0.x 对端）
  与 `NumOf` 大类判断助手；协商失败改用专用码 `unsupported_capability`；
  HELLO 元数据字段（hostname/instance_id/agent_version/os）补长度与控制字符校验；
  typed-nil `*core.MBTAMetrics` 防护恢复；`Server.Run` 收尾 watcher 的 listener
  关闭竞态修复；ntls TLCP 双证书/TLS1.3 单证书部分填充 fail-fast；
  facade 透传 `DrainTimeout`（`WithDrainTimeout`）；`applyPressure` 的 WINDOW 帧
  改为锁内按序发送。

### Breaking Changes（相对 v0.x）

- **错误码体系重写**：wire 字符串码从 `ERR_*` 大写风格改为 snake_case（如
  `ERR_HMAC_FAILED` → `hmac_mismatch`），数字大类码不变。`NewError/WrapError` 签名
  改为接收 `ErrorCode`；删除 `Error.Is`、全部 sentinel（`ErrSession` 等）、
  `GetErrorCode/GetErrorCodeString/WrapWireCode/NumSpool`。程序化匹配用
  `core.CodeOf(err)` / `core.NumOf(err)`，接收旧对端 wire 码经 `MatchWireCode`
  别名解析（发送方向始终用新码）。
- **v1.StreamPicker 接口简化**：`Pick(tag, source)` → `Pick()`；删除
  `AddStream/RemoveStream/Len`、`NewHashStreamPicker`、`ErrNoStreams`
  （`v1/errors.go` 整文件删除）。多流分流已移除，单 data stream 模式。
- **v1.ClientConfig** 删除 `PickStrategy`、`StreamCount`。
- **删除 `v1.DialEarly`**（0-RTT 客户端入口）与 `v1.Conn.TLSState` 字段。
- **`SetRedirectHandler` 回调签名**：`func(payload []byte)` →
  `func(ctx context.Context, payload []byte)`。ctx 带 30 秒超时，handler 必须
  监听 `ctx.Done()`（否则超时后 goroutine 泄漏）。
- **`Metrics` 字段类型**：`*core.MBTAMetrics` → `core.Metrics` 接口
  （`v1.ServerConfig`、`ntls.ServerConfig`、facade `ServerConfig`/`ClientConfig`
  及对应 `WithMetrics`/`WithClientMetrics` option）。
- **`Version` 类型化**：`string` → `ProtocolVersion`。无类型字符串常量仍可编译
  （隐式转换），传 `string` 变量处需改用 `ParseVersion`。
- **删除 `mbta.Version2` 常量**与 v2 分派逻辑（v2 仍在计划中，发布时重新引入）。
- **option 更名**：`WithClientNTLS` → `WithNTLSCredentials`。
- **`ntls.FrameVersion` 常量删除**。
