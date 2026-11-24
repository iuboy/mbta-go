# MBTA QUIC Binding 规范（`mbta/1` + `mbta/2`）

本文件是 QUIC binding 的 binding 级规范，覆盖 core spec §9.4 要求的八项。与
core spec 冲突时以 core spec 为准。参考实现：仓库根 `quic/` 包；协议逻辑零拷贝
地复用 `internal/protocol`（CoreClient/CoreHandler，传输无关 conformance 全覆盖）。

**ALPN 治理**：QUIC binding 承载两个加密学版本分支（维护者 2026-11-24 裁决，
docs/plan-quic-upgrade.md §7.4）：`mbta/1`（TLS 1.3，保留分支）与 `mbta/2`
（RFC 8998 国密，主力分支）。分支由配置凭证二选一表达，每监听恒单分支。

## 1. ALPN 与密码轴

- **ALPN**：随分支确定——`ALPNMbta1 = "mbta/1"`（TLS 分支）、`ALPNMbta2 =
  "mbta/2"`（GM 分支）。RFC 9001 §8.1 强制 QUIC 协商 ALPN，双侧构造期校验非空。
- **分支选择**：`TransportServerConfig`/`TransportClientConfig` 的
  `TLSCredentials`（→ mbta/1）与 `GMCredentials`（→ mbta/2）二选一；双填/缺填
  在 `Listen`/`Dial` 构造期 fail-fast（`branchSelect`）。
- **mbta/2（RFC 8998 国密，主力）**：SM2 证书 + SM4-GCM 批量加密 + SM3 HKDF，
  握手引擎 = pollux-go `tls13gm`，包保护 = quic-go fork 的 `GMCryptoSetup`
  （`github.com/quic-go/quic-go`，经 go.mod 目录 replace 解析，见 CONTRIBUTING
  开发环境）。QUIC Initial 密钥按 RFC 9001 §5.2 以 v1 salt 派生（非 v1 版本
  QUIC 拒连，fork 构造期断言）。证书 MUST 为 SM2（非 SM2 公钥构造期拒绝，
  `quic.loadServerCert`）。**不支持 mTLS**——客户端认证由 MBTA 应用层
  token_proof 承担（core spec §3.2）。
- **mbta/1（TLS 1.3，保留分支）**：标准密码（X25519/AES-GCM/SHA256），
  `MinVersion = TLS 1.3`；支持 mTLS（`CAFile`/`ClientAuth`）。
- **正交性**（core spec §9.5）：传输层密码与应用层 `HELLO.profile`（intl/gm）
  独立——两分支上两种 profile 都合法，profile MUST 显式配置，binding 不设默认
  （零值构造期报错）。
- **TLS 层会话票据（仅 mbta/2）**：服务端签发 NewSessionTicket（fork 握手流程
  强制），TEK = 16 字节 SM4 密钥、1 小时轮换（`quic.ticketTEKs`）。票据对 MBTA
  语义**惰性**：本库客户端不缓存 PSK、0-RTT 恒关（`Allow0RTT=false` +
  `AllowEarlyData=false`，spec §12.4）。外部 GM 客户端若消费票据做 PSK 恢复，
  恢复的只是 TLS 握手——MBTA HELLO 认证与密钥日程仍全量执行。

## 2. 传输建立与握手映射

- 监听：`quic.Listen`（UDP socket 由 `Listener` 持有，`Close` 一并释放）；
  拨号：`quic.Dial`（客户端自建本地 UDP socket，绑定 wildcard 双栈——固定
  IPv4zero 会在 IPv6 对端上 EINVAL；socket 由 `Conn` 持有并在 `Close` 回收，
  quic-go single-use Transport 不代关调用方 PacketConn）。
- 传输参数：`MaxIdleTimeout` 默认 60s、`KeepAlivePeriod = idle/3`；流控接收窗口
  按 `maxBatchBytes` 调优（stream 8MiB / connection 64MiB，max 16/128MiB）；
  `MaxIncomingStreams` 默认 256；`EnableDatagrams=true`（DATAGRAM 前置）。
- 握手映射：QUIC TLS 1.3 握手完成（RFC 8998）→ 客户端开首条 stream 发 HELLO
  （1-RTT token_proof + eph，core spec §3）→ 服务端 accept。MBTA 握手完成
  （HELLO_ACK finished 校验）之前的一切帧按 pre-auth 策略处置（§8）。
- 构造期 fail-fast：凭证缺失、非 SM2 公钥、ALPN 空、GM 配置不完整
  （`GMSM4GCM=true` 但握手配置缺视角）全部在 `Listen`/`Dial` 返回错误——
  不延迟到首包。

## 3. 流模型与帧映射

- **control stream**：每连接恰一条，先到者得（服务端按到达顺序赋予角色，
  客户端 `OpenControlStream` 单次认领 + TOCTOU 回退）。HELLO/HELLO_ACK/NAK/
  RESULT/CREDIT/DICT/COMMAND/COMMAND_ACK/PING/PONG/CLOSE/ABORT/REDIRECT 全走
  control stream。
- **data streams**：后续每条 stream 都是 data stream（客户端单 data stream
  模型，`streamPicker` 供给）。BATCH 帧走 data stream；服务端后台聚合全部
  data stream 的帧到统一 `RecvDataFrame` 通道（容量 8——消费阻塞时 QUIC 流控
  背压生效，防 64×16MiB 囤积，review P2-6）。
- 角色判定 = 到达顺序（首个 stream = control），core spec §1.2 的 type 通道域
  约束由协议层断言（control stream 上出现 data 域帧 = 违规）。

## 4. 不可靠通道（DATAGRAM）与降级

- QUIC DATAGRAM（RFC 9221）承载 DGRAM 帧：`EnableDatagrams=true` 双侧开启后
  `SupportsDatagram` 才为真（`ConnectionState.SupportsDatagrams.{Local,Remote}`
  双侧判定）；载荷 = 完整 Envelope，帧类型语义 TypeDgram 由通道隐含。
- 语义：at-most-once、豁免 credit、无 RESULT（core spec §4.6）；服务端令牌桶
  限速默认 8MB/s + 并发槽 64。
- **降级**：传输不支持（未开启 DATAGRAM 扩展）或能力未协商时，客户端
  `SendDatagramOTLP` 自动降级为可靠 BATCH（RESULT accepted，credit 正常消耗）。

## 5. 拆包/粘包/短读/半开防护

- 帧自定界：`[type(1)][flags(1)][varint len][payload]`（core spec §1）。流上
  粘包由 `core.ReadFrameCtxLimit`/`ReadCtxLimit` 逐帧解出；长度上限先于分配
  （`MaxFrameBytes` 16MiB 先验拒，spec §1.5-1）。
- **认证前帧上限**：认证前读取受握手帧上限 64KiB（`MaxHandshakeFrameBytes`）
  约束，帧上限在读完 length 后按到达时刻的认证状态解析（`limitsFor` 延迟解析）。
- **短读 drain**：payload 短读时按实际已读 n drain 剩余声明字节，维持帧边界
  （TCP 系语义；QUIC stream 上短读 = 流终途，由连接层处置）。
- **短写拆连**：control/data 写失败（含部分写）立即 `CloseWithError(1)` 拆连
  ——流上半帧残留使后续帧全部错位（流去同步不可恢复），故障表现远离根因。
- **半开**：data stream 读循环对 EOF/错误统一走 accept 循环清理路径；accept
  侧结束不置 `closed`（control 流可能仍在服务——优雅关闭不因此跳过）。

## 6. 写侧串行化与超时

- control stream 写经 `controlMu` 串行化；每次写绑 deadline（调用方 ctx 有
  deadline 用之，否则 `core.DefaultWriteTimeout`）——QUIC 流控背压下写不永久
  阻塞。写完恢复无限 deadline。
- data stream 写经 `streamPicker` 选流 + per-stream `mu` 串行化，同样
  ctx 感知 deadline；非 deadline-aware 的自定义 DataStream 拒绝（P3-13）。
- `Transport.SendFrame` 契约（spec §3.7）：ctx 无 deadline 时 MUST 兜底有限写
  超时——本 binding 以 `DefaultWriteTimeout` 满足。

## 7. 优雅关闭语义

- **客户端**：Close = 先 Draining → data stream FIN（`DataCloser.CloseDataSend`）
  → CLOSE 帧（携带排空预算）→ 等 drain → `CloseWithError(1)`。
- **服务端**：CLOSE 处理前先等 data 面静默（`DataQuiescer.DataQuiescent`：
  首 data stream 已 accept 且全部 FIN 且通道见底——「未见到流」与「全部已 FIN」
  必须可区分）→ 排空在途批次 → 最终 RESULT/CREDIT。
- **连接拆除**：先 control stream FIN（排队帧随 FIN 可靠送达）→ 等对端关闭
  连接，宽限 `quicCloseGrace = 3s`（覆盖 ≥2 PTO）→ `CloseWithError(1,
  "conn closed")`。quic-go 的 `CloseWithError` 不冲刷排队 stream 数据（零丢包
  下也丢），此序是丢尾修复的核心（审查 P0-1）。
- 停机编排：`Listener.StopAccepting`（只停接受）→ 在途连接收尾（上限
  `binding.DefaultShutdownDrainTimeout = 40s`）→ `Listener.Close`（关共享
  UDP socket，必须最后）。

## 8. pre-auth 策略

- **首个 stream 等待**：`firstStreamTimeout = 30s`——握手完成但静默不开流的
  对端在 30s 内释放连接与并发槽位。
- **pre-auth 帧读超时**：`quicPreAuthReadTimeout = 30s`（control 与 data 读
  双侧）——认证前 ctx 无 deadline 的读落到 30s（认证后切
  `core.DefaultReadTimeout`/`MarkAuthed`）。
- **pre-auth data 帧不排队**：认证前到达的 data 帧读出即弃（计数 + 首帧
  Debug 日志）——合法客户端握不出合法 BATCH，入队即以
  MaxIncomingStreams × 帧上限驻留内存（审查 P1-1）。
- **pre-auth 握手总时限**：`HandlerConfig.PreAuthHandshakeTimeout`（默认 30s）
  约束认证完成前的控制帧读取总量（审查 P1-1）。

## 9. 保活

- 双层保活 MUST 同时启用（core spec §9.2）：QUIC 传输层 keepalive
  （`KeepAlivePeriod = idle/3`）+ 应用层 PING/PONG（30s 周期，注入于
  `NewClient`/handler 构造）——传输层 PING 不刷新应用层读活性，control stream
  长空闲会被 `DefaultReadTimeout` 断连（生产实测回归）。

## 10. 与 core 的差异边界

- **无协议偏离**。帧格式、握手、Envelope、credit、RESULT、去重、命令通道
  全部由 `internal/protocol` 实现，传输无关 conformance 套件覆盖；本包只提供
  传输适配（流/DATAGRAM/时钟/deadline 映射）。
- binding 专属行为（非协议语义）：QUIC Initial keys 恒 v1 salt；TLS 层票据
  签发但惰性（§1）；客户端单 data stream；服务端 data 聚合通道容量 8。
