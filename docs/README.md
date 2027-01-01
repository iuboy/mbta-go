# MBTA 文档索引

文档分两层：协议规范（与实现语言无关）、设计/实现记录（Go 参考实现）。

## 第一层：核心协议规范与 Binding

| 文档 | 说明 |
|------|------|
| [mbta-core-spec.md](./mbta-core-spec.md) | **核心协议规范 r3**。所有 binding 的共同核心：帧格式（2B 头 + varint、type 通道域）、密钥日程（ECDH/transcript/HKDF，密钥派生不上线）、1-RTT 握手与 4+3 状态机、Envelope（compress-then-encrypt + AD）、credit 流控（模型 B）、集合制去重、RESULT 四级与错误码注册表、协商、传输绑定要求、Sink 契约、安全考虑、演进机制。binding 文档与本规范冲突时以本规范为准。 |
| [mbta-tcp-binding.md](./mbta-tcp-binding.md) | TCP binding 规范（`mbta-tls/1` = TCP+TLS1.3、`mbta-ntls/1` = TCP+TLCP）：type 高位单连接 demux、PING/PONG 保活、pre-auth 策略、证书生成与运维。 |
| mbta-quic-binding.md（待编写） | `mbta/2`（QUIC+RFC8998）——已裁决为 QUIC 唯一 ALPN（`mbta/1` 除名，见 plan-quic-upgrade.md §7；实施前现状 `v1/` 仍跑 `mbta/1`）。 |

> r3 为原地破坏性重构：线上格式全部重写，ALPN 标识不变（core §0.1）。旧的帧格式图、调用图等 diagrams 已随旧协议一并移除（反映的是 r3 之前的历史版本）；现行规范的字节图 / 时序图 / 状态机均内嵌于 core spec 各节。

## 第二层：设计与实现记录

| 文档 | 说明 |
|------|------|
| [v2-design.md](./v2-design.md) | **r3 设计与审查记录**（先例研究、逐节设计 rationale、两轮审查裁决 §18、conformance 断言清单）。协议语义争议时与 core spec 互补：spec 为准，本文提供决策依据。 |
| [performance-optimization.md](./performance-optimization.md) | Go 参考实现的性能与架构笔记。对象池/内存布局等属 Go 优化，不构成协议一致性要求。 |
| [prompt-engineering.md](./prompt-engineering.md) | 提示词工程约定：AGENTS.md/CLAUDE.md 等 AI 协作面的编写规则、修改 checklist 与检索结论（2026-10）。 |
| [code-review-2026-11-23.md](./code-review-2026-11-23.md) | **全面协议审查报告（2026-11-23）**：架构 / 设计 / 代码。P0 ×1（优雅关闭路径丢数据）、P1 ×5、P2 ×13，spec 漂移清单，数据模型与 OTLP v1.11.1 的差距，探针复现方法。 |
| [code-review-2026-12-10.md](./code-review-2026-12-10.md) | **全面协议审查报告（2026-12-10）**：代码 / 配置 / 发布链路 / 依赖。P0 ×2——mbta/2 连接在 QUIC 密钥更新处永久卡死（根因在 pollux-go 的头部保护密钥轮换）、mbta/2 做证书校验的客户端连不上（fork 的国密握手不重组分片的握手消息）；两个缺陷的补丁与两仓库的回归测试都已落到工作区，未提交、未发版；P1 ×3（QUIC 仅帧头即分配且密钥确认前可达、OTLP 批次解码放大、依赖三态分叉且 15 个提交未过 CI）、P2 ×8，TLCP 分支与 TCP 关闭实测，既往条目状态对照，探针复现方法。 |
| [plan-quic-upgrade.md](./plan-quic-upgrade.md) | 实施方案：quic-go 升级到上游最新 v0.65.0。升级与测试结果已在仓库外副本验证；含 go.work 形态与 `mbta/2` 的 fork 决策记录。 |
| [plan-otlp-passthrough.md](./plan-otlp-passthrough.md) | 实施方案：数据模型对齐 OTLP 并跟进 OTEP（OTLP 直通）。含已用 buf 验证的 wire 草图、校验策略、OTEP 跟踪矩阵与分阶段清单。 |
| [otlp-tracking.md](./otlp-tracking.md) | OTLP 上游跟踪矩阵：当前基线、OTEP→wire 影响登记、`make otlp-check` 巡检、升级规则与金标夹具索引。 |
| [design-control-plane-auth.md](./design-control-plane-auth.md) | 控制平面认证设计记录（审查 P1-5 完整解，已实施）：威胁缺口、方案空间比较（控制帧 MAC 尾接采纳）、影响面与裁决记录。 |

## 阅读顺序

1. [mbta-core-spec.md](./mbta-core-spec.md) —— 帧格式、密钥日程、握手、流控/去重语义。
2. 按传输场景读对应 binding：
   - TCP（TLS1.3 / TLCP）→ [mbta-tcp-binding.md](./mbta-tcp-binding.md)
   - QUIC → 暂无独立文档；参考 core spec §9 + `v1/` 包（`mbta/1` 已实现）
3. 需要设计决策依据/审查裁决时读 [v2-design.md](./v2-design.md)；Go 实现细节读第二层其余文档。

## ALPN 速查

| ALPN | 传输 | 密码 | 文档 | 状态 |
|------|------|------|------|------|
| `mbta/1` | QUIC | TLS 1.3 | （quic-binding 待编写） | ⚠️ 已裁决除名（plan-quic-upgrade.md §7）——实施前 `v1/` 现状仍为 mbta/1 |
| `mbta/2` | QUIC | RFC 8998 | （quic-binding 待编写） | 🔲 已裁决为 QUIC 唯一 ALPN（§7，阻塞项 = fork 独立模块化） |
| `mbta-tls/1` | TCP | TLS 1.3 | [mbta-tcp-binding.md](./mbta-tcp-binding.md) | ✅ 实现（`ntls/`，`Mode: ModeTLS13`；保留分支） |
| `mbta-ntls/1` | TCP | TLCP | [mbta-tcp-binding.md](./mbta-tcp-binding.md) | ✅ 实现（`ntls/`，主力分支） |
| `mbta-wt/1` | WebTransport | TLS 1.3 | — | 🔲 预留（r3 未定义） |

## r3 实现状态（2026-08）

协议 r3 重构完成，core spec 与代码一致。

| 包 | 职责 |
|----|------|
| `core` | 帧编解码、密钥日程、Envelope、错误码注册表、策略/协商、credit 账本与准入窗口、状态机、token 认证面 |
| `corepb` | proto 生成（control 消息 schema 权威：`proto/control.proto`）；OTLP Data 消息来自上游 `go.opentelemetry.io/proto` |
| `internal/protocol` | CoreHandler/CoreClient（握手、RESULT/CREDIT、sink 队列、reaper、去重准入） |
| `internal/conformance` | 传输无关 conformance（帧/密钥日程/握手/credit/去重/envelope/sink/close） |
| `internal/binding` | v1 + ntls 共享外壳（accept 循环、handler 配置、客户端握手编排） |
| `quic` | QUIC binding（`mbta/1` TLS 1.3 + `mbta/2` RFC 8998 两加密学分支，凭证二选一） |
| `ntls` | TCP binding（`mbta-ntls/1` TLCP、`mbta-tls/1` TLS1.3） |

### 已知实现差距（相对设计记录，见 core spec 对照）

- DGRAM 字节速率限桶默认未启用（`Policy.DatagramRateBytes` 默认 0=不限；并发槽 64 已生效）。

其余差距已在 r3 收尾中关闭：CREDIT 攒批有 100ms 懒定时 flush（`maybeScheduleFlush`）、
客户端发送路径按尺寸启发选择 ZSTD/ZSTD_DICT（`pickCompression`）、服务端 CLOSE 显式进入
Draining 态（`handleClose` → `ServerStateDraining`）。
