# mbta-go 全面协议审查报告（架构 / 设计 / 代码）

- 审查日期：2026-11-23
- 审查基线：dev @ 8cca33c
- **修复状态（2026-11-24）**：P0-1（优雅关闭丢数据）与 P1-1（pre-auth 钉住）已修复
  并补 13 项回归测试（全部先在未修复基线验证失败）——详情见 CHANGELOG [Unreleased]；
  P1-2 的 credit 与并发匹配部分未动，P1-3/P1-4/P1-5 与全部 P2 未动（待后续批次）。
- 范围：全部非测试源码（约 1.1 万行）+ `proto/` + spec / 设计记录，逐文件审读；测试侧审读 conformance 脚手架与相关用例
- 方法：人工逐文件审读 + 探针实测。探针经 `go test -overlay` 虚拟挂载进各包运行，仓库零改动（复现方法见第八节）。依赖库行为经实际源码查证：protobuf-go 的 `Deterministic` 文档、quic-go upstream v0.64.0 与 v0.65.0、pollux-go 的 quic-go fork（`quic-go/PATCHES.md`）。数据模型对照 OTLP v1.11.1 生成代码与 OTEP 原文。
- 环境：Apple M5 / darwin arm64 / 回环网络。所有数字来自单机回环，绝对值不代表生产，相对结论可复现。

## 〇、工具交叉验证与总体评价

| 工具 | 结果 |
|---|---|
| `make check`（fmt-check + vet + lint + test） | 全绿；lint 0 issues |
| `go test -race -cover ./...` 单包覆盖率 | 根包 22.0%、core 36.9%、binding 29.4%、conformance 76.8%、protocol 16.0%、ntls 37.7%、v1 2.0% |
| 仓库外副本，无 go.work（即 CI 配置） | 单元 + `-race` 集成全部通过 |
| `go test -bench -tags=integration ./test/`（`make bench-int`） | 间歇性失败：同一基线代码 7 次运行 4 次包级 FAIL（见 P2-12） |

**总体评价**：协议设计是扎实的——credit 模型 B、集合制去重、compress-then-encrypt、transcript 绑定、令牌化 settle 的思路清晰，注释把"为什么"讲透了。但实测发现两个应先于任何设计演进处理的问题：**优雅关闭路径会静默丢数据**（两个 binding 都有，默认配置即触发），以及 **pre-auth 阶段可被未认证对端长期钉住**。设计层面最值得改的三件事：transcript 的 canonical 编码定义、控制面完整性、流控攒批策略。

发现合计：**P0 ×1（含 4 个成因）、P1 ×5、P2 ×13、P3 若干**。标注「实测」的条目均有探针数据；未标注的来自读码。

## 一、P0（必须立即修复）

### P0-1 优雅关闭路径丢数据

**位置**：`internal/protocol/handler.go:197-198`、`internal/protocol/client.go:626-627`、`v1/quic_transport.go:294-296`、`internal/protocol/handler.go:712-766`

**实测**（零丢包、回环；sink 持久化耗时 60ms，durable 模式）：

| 场景 | TCP | QUIC |
|---|---|---|
| 发 4 批后立即 `Close()`，默认策略（accepted_only、即时 sink） | 40 次里 39/160 个批次无任何终态回调；`Close()` 24/40 次返回 "use of closed network connection" | 20/20 次服务端一个批次都没处理（sink 收到 0/4），客户端零回调，`Close()` 返回 nil |
| 发 4 批后立即 `Close()`，durable 模式 | 9/20 完整投递，5/20 结束时缺终态回执 | 同上 |
| 4 个已 ACCEPTED 的 durable 批次在途时 `Close()` | 20/20 拿齐 durable | 仅 5/20 拿齐最终 RESULT（upstream v0.64.0 为 5/20，v0.65.0 为 6/20）；Close 平均 59ms 就返回，没等到 DrainTimeout |

QUIC 结论在三个 QUIC 栈上一致：go.work 解析到的 pollux-go fork（v0.65.0 基线）、upstream v0.64.0（CI 与下游实际使用的版本）、upstream v0.65.0。

**机制**（四个成因叠加，前三个各自都足以丢数据）：

1. 服务端 `Handle` 在 `controlLoop` 返回后立即 `h.cancelDataLoop()`（`handler.go:197`）。已进入 `dataCh` 的 BATCH 被直接遗弃，没有 RESULT。CLOSE 与 BATCH 的到达顺序不保证：QUIC 上两者在不同 stream；TCP 上读循环分流入两个 channel，控制路径比数据路径快。现有 close 测试是"等 sink 收到后才发 CLOSE"（`internal/conformance/close_test.go`），从未覆盖这个交错。
2. 客户端 drain 期间对端关闭连接，读循环走 `fatalTeardown` → `teardownPhase` → `ledger.Reset()`（`client.go:627`），`drain()` 立即认为已排空，在途批次无任何通知。
3. QUIC：写完最终 RESULT 后立即 `conn.Close()`（`quic_transport.go:296`）。quic-go 的 `CloseWithError` 只打包发送 CONNECTION_CLOSE，不冲刷仍在排队的流数据，排队中的最终帧被丢弃——零丢包也丢。
4. 客户端 `CloseConn` 不幂等：连接已被对端关闭时第二次 `Close()` 返回 "use of closed network connection"。

**影响**：「发完即 Close」是 agent 退出时最常见的用法，默认配置下就丢数据，且 QUIC 上 `Close()` 返回 nil、零回调，应用无从得知。

**修复**（需四处配合，并补"CLOSE 先于批次被处理"的 conformance 用例）：

- 服务端：CLOSE 后先把 data 通道排干，每帧给终态 RESULT；spec 写明"服务端 MUST 处理完 CLOSE 之前的全部数据帧"。
- 客户端：先半关 data 流（QUIC 发 FIN）再发 CLOSE，并写入 spec；drain 被打断时把每个未决 seq 以"结果未知"通知应用，而不是清账本。
- QUIC transport：关闭前等控制流数据被确认（先 `stream.Close()` 发 FIN，再等对端关闭或留出不少于 PTO 的宽限期），最后才 `CloseWithError`。
- `CloseConn` 改幂等，`Close()` 在已拆除后返回 nil。

## 二、P1（重要，优先修）

### P1-1 pre-auth 阶段可被未认证对端长期钉住

- **位置**：`ntls/tcp_transport.go:97-101`（读循环阻塞在 channel 发送上）、`v1/quic_transport.go:158-162`（同模式）、两个 binding 均无"从接入到握手完成"的绝对期限。
- **实测**：
  - TCP：未认证连接发 9 个 16MiB 数据帧（`dataCh` 容量 8 + 读循环手中 1）后静默。pre-auth 空闲超时缩到 200ms，经过 12 倍超时（2.4s）读循环仍阻塞，`RecvControlFrame` 超时而非 EOF；服务端堆驻留约 159MiB。此后攻击者**零流量**。
  - QUIC：同样收下 9 × 16MiB（约 185MiB）。攻击者只需每 200ms 发一个 3 字节的未注册类型 control 帧，经过 12 倍 QUIC 空闲超时（`MaxIdleTimeout` 缩到 1s）handler 仍在运行。
- **机制**：读循环阻塞在 `ch <- f` 时读 deadline 不再生效，只有 transport 关闭（`t.done`）能唤醒；而 controlLoop 在等 HELLO 时同样无绝对超时。认证前的 data 帧按 16MiB 帧上限排队。
- **影响**：并发连接槽（默认 10000）与内存被未认证方占用；spec §9.3 要求"缓冲必须有界"，实际是 9 × 16MiB/连接。
- **修复**：(1) 加绝对握手期限（接入后 N 秒内未完成 HELLO 即拆）；(2) 认证前的 data 帧直接丢弃，或设很小的字节预算；(3) channel 发送等待受超时约束。

### P1-2 credit 攒批把 100ms 定时器变成吞吐硬上限；可靠通道并发满时拒绝而非背压

- **位置**：`internal/protocol/handler_batch.go:38-45`（`maybeScheduleFlush`）、`internal/protocol/handler.go:733-737`（`rejectAtCapacity`）、`core/policy.go:45-54`（初始 credit 256）与 `handler.go:24-25`（并发 8 / 64）。
- **实测**（FakeTransport，零 RTT，sink 即时结算）：

  | 窗口 W | 客户端成功发送 | 预测上限 W/100ms | 实际投递 | 被 `released(server_draining)` 拒绝 |
  |---|---|---|---|---|
  | 64 | 640/s | 640/s | 330/s | 465（48%） |
  | 256 | 2560/s | 2560/s | 1254/s | 1959（51%） |
  | 1024 | 10240/s | 10240/s | 5030/s | 7815（51%） |

  窗口 W=1 时，RESULT 到达应用后 credit 还要再等 100ms。GOMAXPROCS=1 模拟 CPU 受限时，64 批只受理 8 批、56 批被拒。真实 QUIC 传输上同样出现：E2E 基准的 raw harness 以约 15 万批/秒发送时，一次运行中 125932 批有 1392 批（1.1%）额度已全部返还但未投递到 sink（见 P2-12）。用真实客户端的 `E2E_FacadeSendBatch_Throughput` 则是另一种表现：6 次子运行各有 1 次以 `[24 window_exceeded] credit exhausted` 失败（v0.64.0 与 v0.65.0 相同）——客户端跑到 100ms 攒批前面，而 `SendBatch` 在额度耗尽时直接报错、不等待。
- **机制**：回收量只在定时器到点时发放，每连接发送上限恒为 W/100ms，与 sink 速度和 RTT 无关。攒批又让客户端在每个周期开始时突发 W 帧，撞上远小于 W 的并发槽，被拒的批次还要应用重投。初始 credit（256）与处理并发（TCP 上 8）不匹配，等于先请进来再拒出去。错误码还误用为 `server_draining`。
- **修复**：攒批改为"攒够窗口的一定比例立即发放，或定时器到点发放，二者取先"；可靠通道并发满时阻塞等待槽位，让背压传回发送端（丢弃只保留给 DGRAM）；初始 credit 与并发匹配；容量拒绝改用 `unavailable`（41）或新码。

### P1-3 握手没有客户端密钥确认：重放 HELLO 即获得已认证会话

- **位置**：`internal/protocol/handler.go:441-463`（发完 HELLO_ACK 即 `Transition(Ready)`、`authed=true`、`MarkAuthed`、注册命令通道、派发 `SessionConnected`）。
- **实测**：新连接原样重放一个截获的 HELLO（重放者没有临时私钥也没有 token），服务端回 HELLO_ACK、派发第 2 个 `SessionConnected`，随后 `SendCommand(agent)` 的 COMMAND 帧被投递到重放会话。
- **机制**：服务端把"已发出 HELLO_ACK"当作认证完成，而此时客户端尚未证明持有会话密钥。命令注册表是 last-registration-wins，重放会话接管该 agent 的路由。
- **前提与影响**：需要 TLS 明文层面的 HELLO（即威胁模型里的"不可信 TLS 终止点"，或端点泄露）。后果是会话槽被占、`SessionConnected` 污染应用侧在线表、命令被截获或抑制。
- **修复**：以首个能证明密钥持有的帧作为会话确认点（见 P1-5），确认前不触发 `SessionConnected`、不注册命令路由、保持 pre-auth 超时。

### P1-4 客户端无法设置 `Batch.correlation`，spec 的跨连接幂等方案无法落地

- **位置**：`internal/protocol/client.go:306`（构造 Batch 无 Correlation）、`:348`（`Consume` 传空串）；`core/send_option.go` 只有 `WithTraceContext`。
- **实测**：sink 端 `Meta.Correlation` 恒为空串；`CorrelationDeduper.Dedup("")` 恒放行。根包 `client.go:29` 的 `ResultHandler` 注释却写"correlation 透传发送选项携带的关联标识"。
- **影响**：spec §11.6 把跨连接 at-least-once 的收敛责任交给"sink 按 correlation 幂等"，用参考客户端做不到。另：`core/deduper.go` 的键只有 correlation、不含 agent 维度，不同 agent 的相同标识会互相吞掉。
- **修复**：增加 `core.WithCorrelation(id)`；去重键改为 (agent, correlation) 或强制 correlation 为全局唯一格式。

### P1-5 控制面只靠 TLS 保护，与威胁模型不一致

- **位置**：`core/keyschedule.go:201-215`（`S2CKey` 派生后闲置）；`core/policy.go:32-36,105-116`（`control_commands` 默认协商）；`internal/protocol/client_control.go:386-440`（命令无签名、不校验 `issued_at`）。
- **机制**：威胁模型把 TLS 终止点视为不可信转发者，但 RESULT / CREDIT / COMMAND / REDIRECT / DICT 的完整性完全依赖该 TLS 通道。伪造 RESULT(durable) 即可让客户端释放载荷；命令通道默认开启，升级 / 重启 / 卸载类命令只有 `RULESET_APPLY` 带签名信封。
- **修复**：用闲置的 `s2c_key` 认证 S→C 控制帧（带服务端序号防重放），C→S 控制帧用独立派生密钥认证。一并获得 P1-3 的密钥确认与带认证的 PING/PONG 活性检测。`control_commands` 改默认关闭，命令带签名并校验时效。

## 三、P2（应修）

| # | 位置 | 问题（「实测」为探针确认） |
|---|---|---|
| P2-1 | `core/credit.go:453-458` | **实测** stale grant 的识别依赖有界终态环：被 reaper `ForceSettle` 抢先的批次，若其环条目随后被淘汰，sink 迟到的 `done(Durable)` 会铸出 1 批额度并对同一 seq 再发一个终态 RESULT。建议 grant 记住准入时的占位指针并做身份比较。 |
| P2-2 | `internal/protocol/client.go:615-633` | **实测** 连接断开后在途批次没有任何终态/超时回调（3 个在途只收到 ACCEPTED），也没有 API 能列出未决 seq，应用无法重投。 |
| P2-3 | `internal/binding/server.go:113`、`server_generic.go:94-170` | **实测** `Start()` 在 ctx 取消后立即返回，连接 551ms 后才排空完成；`Handle` 里的排空逻辑只在进程恰好还活着时生效。连接 goroutine 未纳入等待。 |
| P2-4 | `core/keyschedule.go:133-143` | transcript 的 canonical 编码 = protobuf-go `Deterministic` marshal。上游文档原文："NOT canonical across languages. It is not guaranteed to remain stable over time"，并要求需要规范编码的使用者自行定义。另：transcript 里没有任何版本/ALPN 标签，与 spec §0.1 不符。建议对实际收发的 wire 字节做长度前缀哈希，把 proof/finished 移出被哈希区，并发布金标向量。 |
| P2-5 | `core/codec_proto.go:222-263` | **实测** 默认 codec 把 `[]string`、map、struct、`[]any` 静默转成字符串且通过校验；CBOR codec 则保真（嵌套 map 解码为 `map[interface{}]interface{}`），两种 codec 语义不等价。 |
| P2-6 | `core/signal.go:183-192`、`proto/signal.proto` | **实测** 无 `ExpHistogram` 的 histogram 被拒，而 spec 附录 B 声称支持显式桶；`status_code="banana"` 通过校验。与 OTLP 的完整差距见第六节。 |
| P2-7 | `internal/protocol/client.go:290-327` | **实测** 客户端发送前不核对协商的 `limits.max_batch_bytes`：超限批次本地发送成功、消耗 seq 与额度，绕一圈后被拒 `batch_too_large`。 |
| P2-8 | go.mod / go.work | go.mod 写 `quic-go v0.64.0`；本地 go.work 把它解析到 pollux-go 的改动版子树（`replace => ./quic-go`）。CI 与下游用的是 upstream v0.64.0（pollux-go 的 replace 对下游无效，且其发布包不含该子树）。即"本地测的"与"发布出去的"不是同一份代码。另：发布出去的 pollux-go 对下游而言 GM-QUIC 路线不可用（replace 指向不存在的目录）。 |
| P2-9 | `ntls/transport.go:285-302` | **实测** `mbta-tls/1` 客户端不从拨号地址推导 ServerName（TLCP 分支与 `crypto/tls.Dial` 都会推导），只配 CAFile 和地址时构造成功、握手期才报底层 TLS 错误。 |
| P2-10 | `internal/binding/client.go:16-24,40` | `AckTimeout` 只存在于 `protocol.CoreClientConfig`，binding 与 facade 均不可配，固定 5 分钟。 |
| P2-11 | `internal/protocol/handler_batch.go:395-397`、`core/sink.go:62`、`handler_sink.go:142` | durable 模式下 `done(Accepted)` 被提升为 DURABLE，是漏设语义之外又一条静默假 durable 的路径；`Outcome.RetryAfter` 是死字段；sink handler 的 ctx 没有 deadline（`SinkDeadline` 到点只合成 released，不取消 ctx）。 |
| P2-12 | `test/bench_test.go:39-47,215-227,422,432` | **实测** E2E 基准间歇性失败：同一基线代码 7 次运行 4 次包级 FAIL（upstream v0.64.0 与 v0.65.0 都出现）。三种症状：(a) sink 消费率哨兵跌破 99%——一次运行中 125932 批有 1392 批（1.1%）额度已全部返还但未投递到 sink，即被并发槽或 sink 队列上限拒绝，与 P1-2 同源；(b) raw harness 写帧时连接已被服务端以 code 1 关闭（`Application error 0x1 (remote): conn closed`，:404），客户端未观察到 ABORT 帧，成因未进一步定位；(c) 真实客户端的 `E2E_FacadeSendBatch_Throughput` 以 `[24 window_exceeded] credit exhausted` 失败（:432），各 6 次子运行中失败 1 次。另 `E2E_Handshake_1RTT` 在 7 次中 2 次报握手超时（`timeout: no recent network activity`，:376）。raw harness 不跟踪 credit（控制面协程只统计 RESULT 帧），注释仍按已废止的"攒批阈值 initialB/4"策略写成。CI 的 bench job 不带 integration tag，这些基准从未在 CI 执行。 |
| P2-13 | `client.go:266-276`、`server.go:444-452` | **实测** facade `Client.State()` 在 Close 后仍返回 "IDLE"（无法区分"从未连接"与"已关闭"）；`WithPolicy` 省略 Profile 即报 "policy profile must be intl or gm"，而该字段随后必被覆盖，无法只改个别字段。 |

## 四、P3 摘要（代码质量 / 性能 / API）

**性能（实测）**

| 项 | 数据 | 位置 |
|---|---|---|
| 每帧拆成 3 次写 | 31B 的 RESULT 帧产生 3 次 `conn.Write` 共 100 字节（单 TLS record 只需 56 字节）；读一帧 3 次 `conn.Read` | `core/frame.go:100-127`（头 / varint / 载荷分三次写）、`core/frame.go:199-219`（varint 逐字节读） |
| 每帧重建 AEAD | intl 205ns、gm 572ns | `core/envelope.go:75,126` |
| 密文整块二次拷贝 | 1KB seal 621→248ns，64KB 16.0→10.7µs（合并了缓存 AEAD 与跳过 `proto.Marshal` 拷贝两个变量的变体） | `core/envelope.go:81-92` |
| goroutine 开销 | 每帧读起一个 watcher goroutine；每连接 `NumCPU` 个 sink worker；每个 sink task 再起一个 goroutine | `core/frame.go:38-53`、`handler_sink.go:97-108,137-143` |

**API 与代码**

- 客户端：credit 耗尽时 `SendBatch` 直接报错，`ctx` 已在签名里却不用于等待额度；NAK 的 retryable / retry_hint 被拼进错误字符串；PONG 收到即丢弃，活性只靠 5 分钟读超时（QUIC 上叠加 QUIC 空闲超时、QUIC keepalive、应用层 PING 三层保活，没有一层校验应答）；应用拿不到协商后的 `ack_mode`，无法判断 accepted 是否可靠；结果回调的 level 是字符串；结果队列（1024）满即丢回调；会话过期后只能靠 `SendBatch` 报错得知。
- 服务端：`Server.SendCommand` 持读锁等待 ACK 最长 30s，期间阻塞 `Close()`（`server.go:590-600`）；`RedirectChecker` 只在握手后调用一次；服务端从不主动发 CLOSE；客户端 CLOSE 不带 `drain_timeout_ms`，服务端只能取下限 1s；`epoch` 只被分配、传输、打日志，没有任何协议作用。
- 可变导出状态：`core.KnownCaps` map 与 `core.ErrCode*` 变量可被外部改写（`core/policy.go:181-188`、`core/errors.go:44-68`）。
- 死代码：`TokenValidator.Validate` 无生产调用方（`core/auth.go:23`）；`RegisterCodec` 能覆盖内置 codec，而私有 codec 又无法被协商选中（`CodecFor` 只返回 PROTO/CBOR）；`ErrCode*` 迁移别名仍在。
- 日志：会话 ID 是 16 字节二进制，INFO 日志直接 `string(sessionID)`，输出 `session="\x01\xa2\xb3…"`（`internal/protocol/handler.go:454`、`client.go:232`）。
- `CreditLedger.Terminal`：迟到的非终态 ACCEPTED 会清除超时抑制标记，其后的 DURABLE 再次派发（`core/credit.go:171-181`，实测确认；因 `AckTimeout` 固定 5 分钟，实际难触发）。
- 测试面：零 fuzz 目标；v1 单元覆盖 2.0%；`docs/performance-optimization.md` 仍写"QUIC 内置 keepalive"。
- `.github/workflows/ci.yml:165` 注释写 go1.26.9，go.mod 已是 1.26.10。
- `make proto-breaking` 对着 main 分支比较，而 main 停在 r3 重构之前（c25ea99，2026-07-29）。未改动的仓库跑它就有 35 行输出，这个"知情门禁"目前无法反映单个变更的破坏面；评审时应以 dev 为基线。

## 五、spec 与实现漂移清单

spec 被声明为语义争议的权威，第三方照 spec 实现会和 Go 实现对不上。

| spec 说法 | 实现现状 |
|---|---|
| §6.1–6.4：`seq > cap` 即 ABORT(window_exceeded) | 无 cap 判定，超发只靠额度检查（`core/credit.go:323-325`，原因是 DGRAM 与 BATCH 共享 seq 计数器） |
| §9.1：QUIC 多 data stream 聚合，乱序是常态 | 单 data stream（`v1/stream_picker.go`）；乱序只来自 `SendBatch` 在锁外写帧 |
| §10.2：`Raw=true` 跳过逐事件解码 | 无条件解码并校验（`handler_batch.go:173-182`） |
| §0.1：版本由 ALPN + transcript 绑定 | transcript 只含 profile 名与 HELLO（`core/keyschedule.go:170-176`） |
| §5.9：视图外 RESULT 即 ABORT(ledger_divergence) | 原样派发给应用回调（`client_control.go:106-113`） |
| §3.5：客户端按 retryable + retry_hint 退避 | NAK 被折叠成字符串错误（`client.go:183-184`） |
| §9.3：握手前 data 帧缓冲必须有界 | 可缓冲 9 帧 × 16MiB（P1-1） |
| §3.7：drain 超时后放弃 inflight，再拆连接 | QUIC 上写完即 `CloseWithError`（P0-1） |
| §1.2：未知帧类型跳过并计数 | 只打 Debug 日志，无计数器 |
| 附录 B：histogram 支持显式桶与指数桶 | 无 ExpHistogram 的 histogram 被拒（P2-6） |
| tcp-binding §4 与 `proto/control.proto:150`：QUIC 不发 PING、对 PING 静默 | 双 binding 都发 PING 并回 PONG（`v1/client.go:228`、`handler.go:282`） |
| 根包 `client.go:32-37`：`RedirectHandler` 的 payload"由应用层定义（如 JSON）" | payload 是 proto 编码的 `corepb.Redirect` |

## 六、数据模型与 OTLP v1.11.1 的差距（OTLP 扩展的事实依据）

对照 `go.opentelemetry.io/proto/otlp@v1.11.1` 生成代码（字段状态取自其 `Status` / `Since` 标注）：

| OTLP 结构 | OTLP 状态 | MBTA `SignalRecord` 现状 |
|---|---|---|
| `AnyValue`：array、kvlist、bytes、空值（null） | Stable；OTEP 4485 明确复杂值在 OTLP 中本就可表达 | 仅 string / int / double / bool / bytes，复杂值被字符串化（P2-5） |
| `LogRecord.event_name` | Stable（OTLP v1.6.0 起；OTEP 265 / 4430 计划把 Span Event 迁到带 `event_name` 的日志） | 无 |
| `Resource.entity_refs` | Development（v1.6.0 起；OTEP 256 / 264） | 无；且 Resource 是批次级单例，无法表达一批内多资源 |
| `HistogramDataPoint`（explicit_bounds / bucket_counts / min / max） | Stable | 无；下游 forwarder 自行展平为 `MetricFields["le_<bound>"]` 约定 |
| `SummaryDataPoint.quantile_values` | Stable | 无；下游展平为 `MetricFields["q<q>"]` |
| Span 的 events / links / dropped_*_count；各数据点的 exemplars、flags | Stable | 无 |
| `ExponentialHistogramDataPoint` 的 zero_count / zero_threshold | Stable | 缺；且下游无任何使用 |
| `Metric.description` / `metadata` | Stable（metadata 自 v1.2.0） | 无 |
| trace_id / span_id / flags | Stable，bytes 类型 | 32/16 字符的 hex 字符串 |
| Profiles（`v1development`） | Development，独立 Go 模块 `…/profiles/v1development`（v0.4.1）；schema 变更靠 development version 标识，中继方 MUST 保留该元数据 | 不透明的 `ProfilePayload` 字节，非 OTLP 格式 |

OTLP v1.9.0 起"取消属性值限制"，接收端必须接受空值、bytes、异构数组、kvlist——MBTA 现有的属性校验规则与之方向相反。OTLP 规范要求服务端 MUST 限制消息尺寸（含解压后），gRPC 实现通常默认 4MiB、建议 64MiB；MBTA 的 16MiB 帧 / 8MiB 批次更严。

下游现状（审读时 forwarder / wasat-dns / mebsuta 的 dev 工作区）：`mebsuta` 与 `wasat-dns` 只发日志；`mebsuta-forwarder` 在 agent 端、服务端、sink 端共三处做 `SignalRecord` 转换，并靠三套约定硬撑模型表达不了的内容——Resource 与 Source 以 `resource.*` / `source.*` 前缀隧道进 attributes、直方图与 summary 展平进 `MetricFields`、OTLP 属性值统一渲染成字符串。

## 七、被证伪的假设与未覆盖范围

- **证伪**：原先怀疑 DGRAM 占用 seq 造成的永久空洞会让 `accepted` 集合持续膨胀、每次结算退化为 O(n)。基准显示已结算 1000 / 5000 / 20000 条时每次结算都约 174ns，不成立。
- **未实证、仅读码**：P1-5（控制面伪造）、会话密钥的数据量上限（AES-GCM 单密钥常见工程上限约 64GiB，24h 会话在持续大流量下会超过）、TCP 关闭时接收缓冲有未读数据触发 RST 的风险。
- **未覆盖**：除 conformance 脚手架与相关用例外，其余测试文件、`examples/`、README 未逐行审读；TLCP（国密）路径只读了代码，探针用的是 TLS 1.3 分支。
- **QUIC 基准**：E2E 基准间歇性失败且每次运行的 b.N 不同（P2-12），两个吞吐基准不可用。quic-go v0.64.0 与 v0.65.0 的对比只覆盖其余三项，各取 6 个样本做精确秩和检验，均无统计显著差异：握手中位数 1.359ms 对 1.360ms（p=0.82），100×1KB 大批次 899µs 对 862µs（p=0.59），RESULT 时延 53.1µs 对 53.1µs（p=0.82）。"升级后吞吐不变"没有数据支撑。

## 八、复现方法

探针源码在审查会话的临时目录 `/tmp/mbta-review-probes/`（非持久，重启即失）。每个探针是普通的 `_test.go`，经 overlay 挂进对应包，因此可以访问包内符号，且不改动仓库：

```json
{"Replace": {"<仓库>/internal/conformance/zz_review_probe_test.go": "<探针路径>/conf_probe_test.go"}}
```

```bash
go test -overlay=overlay.json -run TestProbe -v -count=1 ./internal/conformance/
```

各探针的构造要点（改造成回归测试时把断言反向即可）：

| 探针 | 包 | 构造 |
|---|---|---|
| P0-1 关闭语义 | `v1`、`ntls` | 真实服务端 + durable 策略 + sleep 60ms 后 `done(Durable)` 的 sink；客户端发 4 批后 `Close()`（或等 4 个 ACCEPTED 后 `Close()`）；统计 sink 调用数、回调 level、Close 耗时；用自定义 `slog.Handler` 统计 Close 期间 "session torn down" 次数 |
| P1-1 TCP | `ntls` | `net.Pipe()` + `newTCPTransport`；`tcpPreAuthReadTimeout` 缩到 200ms；对端写 9 个 16MiB 的 BATCH 帧后静默；`runtime.ReadMemStats` 前后对比；`RecvControlFrame` 带超时调用 |
| P1-1 QUIC | `v1` | `quic.Listen` + `newQuicTransport` + 真实 `CoreHandler`；对端首个流发一个 3 字节未知 control 帧使 control 流被看见，再开 data 流灌 9 × 16MiB，之后每 200ms 一个未知帧；`quicPreAuthReadTimeout` 缩到 2s |
| P1-2 credit | `internal/conformance` | `startClientEnvCfg` 复用既有 harness；窗口 1 测 credit 返还时延；窗口 64/256/1024 各跑 1.5s 统计发送数与回调 level；`GOMAXPROCS(1)` 下突发 64 批 |
| P1-3 重放 | `internal/conformance` | `startEnv` 完成一次合法握手并保存 HELLO 字节；`startHandlerOnly` 新连接重放；`CommandRegistry.SendCommand` 观察命令落到哪条连接 |
| P1-4 / P2-7 / P2-2 | `internal/conformance` | `startClientEnv`；sink 读 `Meta.Correlation`；`maxBatchBytes=2048` 下发 3KB 批次；durable 模式下 sink 扣住 done，自定义 pipe 让客户端读到 EOF |
| P2-1 / 迟到 ACCEPTED | `core` | `NewCreditManager(100, 1<<20, 4)`：Admit→Consume→ForceSettle→再结算 4 个 seq 挤出环→原 grant `Settle(DURABLE)`，看 `TakeRecovered` 与发出的 RESULT；`CreditLedger`：`ReapExpired` 后先 `Terminal(seq,false)` 再 `Terminal(seq,true)` |
| P2-3 / P2-9 / P3 State | `ntls`、根包 | 临时目录自签证书起真实服务端；sink 写完 800ms 才回报；取消 ctx 后比较 `Start()` 返回时刻与 `SessionDisconnected` 时刻 |
| P2-5 / P2-6 | `core` | 含 `[]string` / map / struct 属性的 `SignalBatch` 经 proto 与 CBOR 各 round-trip；显式桶 histogram 与 `status_code="banana"` 调 `Validate()` |
| P3 基准 | `core` | `NewAEAD` 单独计时；`SealEnvelope` 与"缓存 AEAD 且跳过 Envelope marshal"的变体对比 |

仓库外副本上试跑 quic-go v0.65.0 升级的方法：`git archive HEAD | tar -x` 到临时目录，拷入被 gitignore 的测试证书，`GOWORK=off go get github.com/quic-go/quic-go@v0.65.0 && GOWORK=off go mod tidy`，再跑 `go test ./...` 与 `go test -race -tags=integration ./test/ ./v1/ ./ntls/`。结果：go.mod 改一行、go.sum 两行，build / vet / `go mod verify` / 单元 / `-race` 集成全部通过，探针结论不变。
