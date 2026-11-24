# 控制平面认证设计说明（审查 P1-5 完整解）

> 状态：**已实施**（2026-11-24）。四项裁决全按建议项：方案 A 控制帧 MAC 尾接 /
> MAC 失败拆连 / control_commands 默认关闭 / 一次全控制帧。落地规范见 core spec
> §1.2a/§2.3a/§7.2/§8.2，实现见 `core/controlframe.go` 与
> `internal/protocol/controlauth.go`，一致性断言见
> `internal/conformance/control_auth_test.go`。本文保留设计过程记录。

## 1. 问题陈述

威胁模型（core spec §0/§11）把 TLS 终止点（L7 网关 / LB）视为**不可信转发者**
——它能读改 TLS 内的 MBTA 帧明文。当前控制面帧（S→C：RESULT/CREDIT/DICT/
COMMAND/REDIRECT/PONG/CLOSE/ABORT；C→S：HELLO/PONG/COMMAND_ACK）的完整性完全
依赖该通道：

- 伪造 `RESULT(durable)` → 客户端误信已持久化，提前释放载荷（at-least-once
  收敛被破坏，静默丢数据）；
- 伪造 `CREDIT` → 账本守恒被破坏（超发 → 服务端侧 `ledger_divergence` 路径）；
- 注入 `COMMAND`（升级/重启/卸载类）→ 仅 `RULESET_APPLY` 有应用层签名信封，
  其余命令在 agent 侧无来源认证；
- 伪造 `REDIRECT` → 把 agent 引到攻击者控制的服务端（地址校验只防格式不防
  归属）。

已落地的降级防线（不在本设计范围内重复展开）：传输层 AEAD/TLCP、命令通道
密钥确认注册（P1-3：`confirmSessionKeys` 后才 `registerCommandChannel`）、
`command_id` 幂等窗口、COMMAND `issued_at` 时效窗（过去 10min/未来 2min）、
`control_commands` 能力协商。

**残余缺口**：以上都防「重放/无密钥的会话」，防不了「能改 TLS 内字节的终止点」
——它对合法会话的帧做篡改/注入即可。

## 2. 设计目标

1. S→C 与 C→S 控制帧获得**与数据面同源的完整性认证**（不依赖传输层）；
2. 控制帧**防重放**（跨会话与同会话）；
3. 不改 §2.3 密钥日程 split 布局（Envelope 冻结面不动——密钥从既有链追加
   Expand 派生，与 `dual_integrity` 的 DualMACKey 同模式）；
4. 认证失败语义 fail-closed：单帧丢弃计数（RESULT/COMMAND 类）或拆连
   （账本类），MUST NOT 静默吞；
5. 破坏性变更无兼容包袱：wire 格式直接改，无协商开关（r3 无生产部署）。

## 3. 方案空间

| 方案 | 机制 | 评价 |
|---|---|---|
| **A 控制帧 MAC 尾接（推荐）** | 每个控制帧 payload 后附 trailer：`{seq u64, mac 12B}`；MAC = HMAC(profileHash, ctrl_key, frame_type ‖ payload ‖ seq) | 开销 12B/控制帧（控制帧低频）；覆盖全部控制帧；seq 双向独立单调，接收侧有界窗口防重放（复用 credit 窗口机制） |
| B 控制帧信封化 | 控制帧也过 Envelope（AEAD） | 开销与实现面大（nonce 管理与数据面耦合）；控制帧不需要机密性，否 |
| C 只认证命令帧 | COMMAND 加 MAC 字段 | 覆盖不足——RESULT 伪造（丢数据的主害）不受防，否 |
| D 传输层 mTLS 钉死对端 | 部署面固定证书指纹 | 治标：仍把完整性外包给传输层，威胁模型的终止点模型不满足；可作部署建议但非协议解 |
| E 会话级命令令牌 | 服务端下发一次性 command token，agent 回执绑定 | 只护命令不护 RESULT/CREDIT；交互轮次多；否 |

**推荐 A**。要点：

- **密钥派生**（§2.3 追加，不改 split）：`c2s_ctrl_mac_key = HKDF-Expand(
  psk_ck, info="mbta/ctrl-c2s", len=profileHashSize)`；`s2c_ctrl_mac_key`
  同理 `info="mbta/ctrl-s2c"`——双向独立密钥，方向混淆 = MAC 必然不匹配。
  此前闲置的 `S2CKey` 路径（审查点名的 keyschedule.go S2C 派生后闲置）即由
  此启用。
- **trailer 编码**：MAC 用 profileHash 的 HMAC 截断 12 字节（96-bit 安全余量
  对控制帧足够；数据面 AEAD 仍是 128-bit tag）。`seq` 为控制平面独立序号
  （与 Envelope.seq 数据面计数器分离），C→S/S→C 各自从 1 单调递增。
- **防重放**：接收侧维护对端控制序号的有界滑动窗（复用 (epoch,seq) 集合制
  窗口的实现资产）；窗外 = 拆连（`protocol_error`，账本类帧与命令类帧同语义
  ——控制面重放即攻击面，不区分宽严）。
- **错误面**：新错误码 `control_auth_bad`（注册表追加，append-only）；
  单帧 MAC 不匹配 = **拆连**（控制面完整性破坏即会话不可信，不做帧级丢弃
  ——与数据面 `envelope_open_failed` 的拆连语义对齐，比帧级丢弃更简单且
  攻击者无可利用的不对称）。

## 4. 影响面（裁决通过后的实施清单）

1. `core/keyschedule.go`：两个 ctrl MAC key 的 Expand 派生 + `Wipe` 同步清零；
2. `core/frame.go`：控制帧读写的 trailer 剥离/附加（仅控制域 type 生效；
   data 域帧不动——Envelope 已有 AEAD）；帧长度上限覆盖 trailer；
3. `internal/protocol/`：双侧发送点挂 MAC、接收点校验 + seq 窗口
   （handler 控制循环 / client_control / client 心跳路径）；
4. `core/errors.go`：注册 `control_auth_bad`（spec §7.2 同步）；
5. spec：§2.3 追加两 key 的 Expand 记录（字节级布局冻结面重申不动 split）、
   §1 帧格式控制域 trailer 定义、§7.2 错误码、§8.2（建议同时裁决
   `control_commands` 是否改默认关闭——审查建议项，独立小裁决）；
6. `internal/conformance`：MAC 正负路径 + 重放窗口 + 双向密钥混淆拒绝；
7. CHANGELOG 破坏性条目（wire 格式变更：控制帧附 trailer）。

## 5. 决策点（维护者拍板）

1. 方案 A 是否采纳（唯一推荐项；B/C/D/E 已在 §3 评否）；
2. MAC 不匹配 = 拆连（建议）还是帧级丢弃（更宽松，给实现留观测噪声面）；
3. `control_commands` 是否随之改默认关闭（审查建议；命令通道默认开是
   P1-5 的放大面之一）；
4. 实施批次：一次全控制帧（推荐——半套认证的价值有限）还是先 S→C。
