# mbta-go 全面协议审查报告（架构 / 设计 / 代码）

- 审查日期：2026-12-10（首轮 + 同日续审 + 同日修复落地）
- 审查基线：dev @ d00331a（距上次审查基线 8cca33c 15 个提交，+8061 / −4877 行）
- 范围：全部非测试源码（`core/`、`internal/protocol/`、`internal/binding/`、`quic/`、`ntls/`、根包，约 1.1 万行）逐文件审读，加 `proto/`、spec / 设计记录、CI / Makefile / go.mod / lint 配置；测试侧审读 conformance 脚手架与 `test/` 三个集成 / 基准文件
- 方法：人工逐文件审读 + 四路独立并行审查（传输层 / facade / proto·文档·CI / OTLP·测试），子代理结论逐条复核后才采信；可疑点写探针实测。续审对首轮的未覆盖项（基准、TLCP 分支、256 流满量、TCP 关闭、`test/`）逐项补测，并顺带定位到一个首轮漏掉的 P0。探针经 `go test -overlay` 虚拟挂载并在仓库外副本运行，仓库零改动（复现方法见第十节）。依赖库行为经源码查证：klauspost/compress v1.20.3、protobuf-go v1.36.12、pollux-go（本地 dev @ ea0cb782 实测，origin/main @ 891b5180 读码比对）
- 环境：Apple M5 / darwin 27.2 arm64 / 32 GiB / go1.27.5 / 回环网络。所有数字来自单机回环，绝对值不代表生产，相对结论可复现

## 〇、工具交叉验证与总体评价

| 工具 | 结果 |
|---|---|
| `go build ./...` / `go vet ./...` / `make lint` | 全绿，lint 0 issues |
| proto 生成物 | 零漂移（protoc-gen-go v1.36.12 重生成逐字节一致），`buf lint` 通过 |
| `make test`（本机工作区） | **红**：`ntls` 4 例失败（成因见 P1-3） |
| 单元 + `-race` 集成（仓库外副本，密钥权限修正后） | 全绿（`./test/ ./quic/ ./ntls/` 及 conformance） |
| `make test-int` | **必失败**：仍引用已改名的 `./v1/` |
| `make proto-lint` | **必失败**：5c063e0 丢了行首 `## `（见 P2-4） |
| CI 模拟（依赖按 pollux-go `main` 解析） | **构建失败**（见 P1-3） |
| 远端 CI 状态 | `dev` 最近一次运行停在 8cca33c（2026-11-08），此后 15 个提交从未过 CI |
| `make bench-int`（默认 1s） | 5 轮全过 |
| 同一批基准把 `-benchtime` 提到 4s 以上 | **mbta/2 上 9 次里 8 次失败**（见 P0-1；mbta/1 分支不受影响） |
| P0-1 回归测试，对修复前 / 后的 pollux-go 各跑 10–20 次 | 修复前全部失败且停在同一位置；修复后全部通过（见 P0-1） |
| fork 完整套件 `-race`，修复前 / 后对比 | 23 个包通过；失败的都只有同样的 2 个既有用例（上游标准栈的 HelloRetryRequest），无新增失败 |
| `make test`（本机工作区，fork 已打补丁） | 仍是 `ntls` 4 例失败（P1-3 的证书权限问题，与本次改动无关） |
| P0-2 回归测试，对修复前 / 后 | 修复前全部失败在预期位置；修复后全部通过，`-race` 下各重复 5–20 轮（见 P0-2） |
| fork 完整套件 `-race`，P0-2 修复之后 | 与只含 P0-1 时逐包一致：23 个包通过，失败的仍只有同样的 2 个既有用例 |
| pollux-go 根模块全量 `-race`，P0-2 修复之后 | 29 个包通过；`https` 包 1 例偶发失败，是与本改动无关的既有用例（见「依赖库观察项」） |

**总体评价**：协议核心路径（发送收口、控制面认证的豁免面与幂等、拆连 fail-closed、优雅关闭四成因）实现到位，P0-1 / P1-1 / P1-4 / P1-5 的既往修复声称经复核成立。首轮的三个 P1 是同一个毛病的三种形态——**上限没有按「实际到达 / 实际解码 / 实际解析」计量**：帧按声明长度分配内存、批次按压缩后字节记账、依赖声明的版本没人真正在用。

续审补测基准时定位到 **P0 ×1**：mbta/2（QUIC + RFC 8998）连接在 QUIC 密钥更新处会永久卡死，根因在 pollux-go 的国密实现（头部保护密钥随 key phase 轮换，违反 RFC 9001 §5.4）。它之所以一直没被发现，是因为全套测试没有任何一条在国密连接上跨过 10 万个包。

同日把 P0-1 的补丁落到了 pollux-go 工作区（未提交），两个仓库各补了跨多次密钥更新的回归测试，并对修复前 / 后逐条各跑 10–20 次。给 pollux-go 补第一条真实 socket 上的国密端到端用例时，又定位到 **P0-2**：fork 的国密握手不重组分片到达的握手消息，做证书校验的客户端根本连不上。两者是相互独立的缺陷。随后把 P0-2 也修了：重组逻辑落在 pollux-go，回归测试落在两个仓库，同样未提交。

发现合计：**P0 ×2、P1 ×3、P2 ×8、P3 若干**。标注「实测」的条目均有探针数据；未标注的来自读码。

## 一、P0

### P0-1 mbta/2：连接在 QUIC 密钥更新处永久互不解密，60 秒空闲超时后在途批次全部 `unknown`

**位置**（依赖库）：pollux-go `tls13gm/quic_keys.go:33-53`（`DeriveQUICPacketKeys` 从当前 traffic secret 派生 `hp`）、`quic-go/internal/handshake/gm_sealer.go:48-66`（`gmKeyMaterial{aead, hp}`）、`gm_updatable.go:238,261`（`EncryptHeader` / `DecryptHeader` 取 `sendKM.hp` / `rcvKM.hp`，随每次 `rollKeys` 换代）。对照上游 `updatable_aead.go`：`rollKeys` 从不触碰头部保护器。mbta-go 侧 `quic/transport.go:315-339` 用 fork 的默认阈值（首个更新在 100 包，之后每收发 10 万包一次）。

**实测**（真实 mbta/2 服务端 + 客户端，回环）：

| 发送方 | 结果 |
|---|---|
| raw harness（`test/bench_test.go` 同构） | 4 次长跑 4 次卡死，停在第 254,896 / 257,511 / 257,688 / 514,511 个批次 |
| facade 客户端，`-benchtime=10s` | 3 次全败：停在第 48.6 万 / 119.9 万 / 165.9 万个批次，各挂 60 秒后报 `write batch: [42 protocol_error] write frame: timeout: no recent network activity`，在途批次上报 `unknown` 477 / 194 / 251 个 |
| facade 客户端，`-benchtime=4s` | 1 次通过（68.9 万批） |
| 同一循环跑在 mbta/1（TLS 1.3） | 12 秒 176 万 / 173 万批，无停滞 |

合计约 19 次「10 万包」门槛里 7 次卡死。现有基准默认 1 秒只跑 15–20 万批，刚好够不到第一道门槛。

**线级证据**（双侧 qlog）：客户端在第 200,212 号包发起更新（发送 key phase 翻转）之后，客户端丢弃服务端包 24 个、服务端丢弃客户端包 78 个（另有 1 个 `keys_unavailable`），原因全是 `payload_decrypt_error`；服务端的发送 key phase 始终停在旧相位，直到连接超时。

**机制**：

1. 发起方到达 10 万包阈值后 `rollKeys`，新相位的数据包连头部都是用新一代 `hp` 加密的。
2. 跟随方仍用旧 `hp` 解头部，包号与 key phase 位全是乱码，`payload_decrypt_error`，永远看不到「对端已更新」的信号，也就永远不会跟着 `rollKeys`。
3. 跟随方的两个计数此时都动不了：收到的包解不开不计入，自己没有可发的包凑不满发送计数。解密失败的上限是 2^36，不会报错。
4. 双方只剩 QUIC 空闲超时（mbta-go 默认 60 秒）这一条出路。

第一次更新（100 包）之所以总是成功，是因为跟随方的阈值由首批旧相位的包就能凑满。之后每道 10 万包门槛是否同步 roll 取决于两侧计数器的微小错位，所以表现为概率性：raw harness 几乎必中，facade 客户端每道门槛约两到三成。

**修复验证**（仓库外副本，未改真实仓库）：给 pollux-go 的 `gmUpdatableAEAD` 加两个字段 `sendHP` / `rcvHP`，构造时取初代 `hp`，`EncryptHeader` / `DecryptHeader` 改用它们（6 行，符合 RFC 9001 §5.4「The same header protection key is used for the duration of the connection」）。只打这一个补丁：

| 场景 | 补丁前 | 补丁后 |
|---|---|---|
| raw 长跑 12 秒 | 25–51 万批处卡死 | 127 万 / 133 万批，无停滞 |
| facade `-benchtime=10s` | 3 次全败 | 2 次全过（167 万 / 170 万次） |

同一份代码在 pollux-go `origin/main`（891b5180）、`origin/dev`、`v0.1.2-2` 上读码一致，均受影响（行为只在本地 dev 上实测）。

**影响**：任何 mbta/2 agent 单连接发过约 25.5 万个小批次（约 80 MiB）后，每再发约 10 万个包就有两到八成概率卡死 60 秒然后报错；库内没有重连，调用方自行重连后从第一道门槛重新开始。流量大头在单侧时（大批次上报）是确定性的：实测 10/10 卡在约 10 万个包处。mbta/2 是主力维护分支，这是上线阻断项。

**修复落地**（2026-12-10，两个仓库的工作区，均未提交、未推送）：

pollux-go `quic-go/internal/handshake/gm_updatable.go`：新增 `sendHP` / `rcvHP` 两个字段，构造时取初代头部保护密钥，`EncryptHeader` / `DecryptHeader` 改用它们，`Zero` 一并释放；文件头注释同步改正（原注释描述的正是错误行为）。另补 `quic-go/PATCHES.md` 一行与 CHANGELOG `[0.1.2-5]` 的 Fixed 条目。`Open()` 里「迟到旧相位包」判定的运算优先级没有动（上游是 `(phase > 0 && firstRcvd 无效) || pn < firstRcvd`，fork 写成了 `phase != Zero && (… || …)`）：读码结论是两种写法只在 phase 0 且尚未收到本相位包时有差别，此时包在两边都解不开，只是错误值不同（上游 `ErrKeysDropped`，fork 计入完整性失败的 `ErrDecryptionFailed`）。

回归测试（同一条用例对修复前后各跑多次）：

| 用例 | 构造 | 修复前 | 修复后 |
|---|---|---|---|
| pollux-go `TestGMUpdatable_HeaderProtectionKeySurvivesKeyUpdate` | 在固定的 (sample, 首字节, 包号) 上施加头部保护掩码，连续 3 次轮换前后比较 | 20/20 失败：轮换后掩码全变 | 通过 |
| pollux-go `TestGMUpdatable_PeerUpdateSeenThroughHeaderProtection` | 一方先轮换、另一方未轮换，跟随方经完整的头部保护路径（同 `packet_packer` / `packet_unpacker` 的做法）读包并跟进；双向轮流发起共 4 次 | 20/20 失败：phase 0 往返正常，轮换后第一个包就读不出 | 通过 |
| pollux-go `TestGMKeyUpdates` | 真实 UDP 上的国密连接，双向各传 500KB，`SetKeyUpdateInterval(1)`，用 qlog 统计密钥阶段 | 数据传输停摆，30 秒后超时 | `-race` 3/3 通过；收发两侧各 33–50 个密钥阶段 |
| mbta-go `TestIntegration_V1_GMKeyUpdates` | facade mbta/2，3000 个约 104KB 的不可压缩批次（约 22 万个包，回环实测 6 个密钥阶段），断言全部 RESULT 为 accepted | 10/10 失败：停在第 1371–1374 批（约 10 万个包，第一次按间隔更新处），15 秒写超时 | 10/10 通过（2.5–3.0 秒）；`-race` 3/3（约 25 秒） |

既有的 6 条 `gmUpdatableAEAD` 用例都是直接把 key phase 传给 `Open`、从不保护头部，所以对这个缺陷没有感知。`TestGMKeyUpdates` 是 pollux-go 里第一条在 socket 上跑国密连接的用例。

套件核对：fork 完整套件 `-race` 修复前后对比无新增失败；pollux-go 根模块的 `quic` / `quicgm` / `test` 通过；mbta-go 带 `integration` tag 的全量套件 9 个包通过。GitNexus：改动前 `impact(gmUpdatableAEAD)` 判 CRITICAL（它经 `headerProtector` 等接口被整个收发包路径引用，调用方无法穷举），改动后 `detect_changes` 同为 critical、列出 537 条受影响流程，由上述套件对比兜住。

待办：提交并发布 pollux-go，mbta-go 钉住该版本（见 P1-3）。

### P0-2 mbta/2：国密握手不重组分片到达的握手消息——做证书校验的客户端连不上，服务端证书稍大也连不上

**位置**（依赖库；行号为修复前）：

- pollux-go `quic-go/internal/handshake/gm_crypto_setup.go:350-364`：`GMCryptoSetup.HandleMessage` 对送来的每段数据直接调 `tls13gm.ReadHandshakeMessage`，消息不完整就返回致命错误。
- `quic-go/connection.go:2099-2111`：`handleCryptoFrame` 每个 CRYPTO 帧一到就调一次 `HandleMessage`（这个版本的 `frameSorter` 按帧逐条存取，`GetCryptoData` 一次弹出一帧，所以握手消息有多碎，调用就有多碎）。上游 `internal/handshake/crypto_setup.go:226-227` 把数据交给 `crypto/tls`，由它自己缓冲到消息完整（RFC 9001 §4.1：「The content of CRYPTO frames might either be processed incrementally by TLS or buffered until complete messages or flights are available」）。
- `quic-go/crypto_stream.go:16,140-170`：上游 v0.65 的 ClientHello scrambling。ClientHello 只要带 SNI 或 ECH，就在 SNI 中间切一刀、拆成 3 个 CRYPTO 帧发出（抗指纹识别），默认开启，环境变量 `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING` 可关。
- `tls13gm/handshake.go:392`：带 `Roots` 做证书校验时强制 `ServerName` 非空；`:513-517`：`ServerName` 即发出 SNI 扩展。mbta-go 的入口是 `quic/transport.go:79-84` 的 `GMClientCredentials`（只有 `CAFile` / `ServerName` / `InsecureSkipVerify` 三个字段，没有钉住证书的选项）。

**实测**（一）ClientHello 分片。pollux-go fork 内的端到端用例，每格 3 次：

| ClientHello 带 SNI | scrambling | 握手 |
|---|---|---|
| 否 | 开（默认） | 成功 |
| 否 | 关 | 成功 |
| 是 | 开（默认） | **失败**：服务端报 `GM parse message at Initial: tls13gm: truncated handshake type 1 body`，以 INTERNAL_ERROR 关连接 |
| 是 | 关 | 成功 |

**实测**（二）同一问题在 mbta-go 公开 API 上的表现。facade `NewClient` + `Connect`，每格 3 次：

| `GMClientCredentials` | 默认 | 关闭 scrambling |
|---|---|---|
| `InsecureSkipVerify`（现有 mbta/2 测试与基准全用这个，且不带 ServerName） | 成功 | 成功 |
| `InsecureSkipVerify` + `ServerName` | **失败** | 成功 |
| `CAFile` + `ServerName`（证书校验） | **失败** | 成功 |

**实测**（三）服务端 flight 跨包。服务端证书带 60 个 SAN（DER 5,212 字节），客户端不带 ServerName：服务端 flight 跨 3 个 Handshake 包（CRYPTO 帧 1081 / 1244 / 1244 字节），客户端读到 `Certificate` 消息的前 937 字节即报 `truncated handshake type 11 body`，以 INTERNAL_ERROR 主动关连接。首个 Handshake 包实测只装 1,081 字节 CRYPTO 数据，所以证书链总长超过约 1 KB 就会走到这里（推算，临界值未测）。

**机制**：QUIC 的 CRYPTO 帧本来就可以在任意位置切开握手消息，连接层也只负责按偏移排序。上游把「缓冲到消息完整」交给 `crypto/tls`；fork 的国密实现换掉了这一层，却只处理了「消息完整到达」这一种情形。两个触发面——ClientHello 被 scrambling 切开、服务端 flight 大于一个包——都只依赖对端或自身的正常行为，不需要攻击者。

**影响**：

- mbta/2 的证书校验模式不可用。修复前能连上的配置只有 `InsecureSkipVerify: true`，而它是 AGENTS.md 安全不变量与 spec §11.1 明令禁止的生产配置。mbta/2 是 spec 标注的主力分支，这是上线阻断项，严重度高于 P0-1：P0-1 是长时间运行的连接会断，P0-2 是安全配置根本连不上。
- 服务端证书链稍长（推算超过约 1 KB，例如带中间 CA 或较多 SAN）时，任何客户端都连不上。现有测试证书很小，所以没撞到。
- 临时规避（只对第一个触发面有效）：agent 进程设置 `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING=1`。这是 quic-go 的进程级开关，不建议长期依赖。

**为什么没被发现**：修复前 mbta-go 没有任何一条测试用 mbta/2 的 `CAFile`；pollux-go 也没有在 socket 上跑国密连接的用例，握手测试都是把消息整条喂进去。

**修复方向**：

1. pollux-go：`GMCryptoSetup.HandleMessage` 按加密级别缓存尚未消费的尾部数据，只把完整的握手消息交给 `tls13gm`；缓冲上限取握手消息长度上限，Close 时清零。补两条真实 socket 用例：带 ServerName 的客户端、跨包的服务端 flight。
2. mbta-go：`test/` 补 mbta/2 证书校验的正反例（`CAFile` 配正确 / 错误的 `ServerName`、错误的 CA）。在此之前 CI 对 mbta/2 的安全配置零覆盖。
3. 修复之后，把 `TestGMKeyUpdates` 里的 `ServerName` 加回去——它当时刻意不带，否则会在握手阶段就失败，测不到密钥更新。

**修复落地**（2026-12-10，两个仓库的工作区，均未提交、未推送）：

pollux-go 分两处。`tls13gm/message.go`：`ReadHandshakeMessage` 的两个截断错误改为包装新导出的哨兵错误 `ErrIncompleteHandshakeMessage`（原文保留在后半段，前面多了 `tls13gm: incomplete handshake message: `）；超限错误不变，且仍先于截断判断，调用方因此在只握有 4 字节头部时就能分清「等剩余部分」与「这条消息永远不可能合法」。`quic-go/internal/handshake/gm_crypto_setup.go`：新增 `partialHandshake`，按加密级别存放未到齐的消息；`HandleMessage` 先接上该级别的残留再解析，完整的消息照常消费，残留的尾部拷贝一份存回；`DiscardInitialKeys` / `SetHandshakeConfirmed` / `Close` 各自释放对应级别的缓冲。另补 `quic-go/PATCHES.md` 一行与 CHANGELOG `[0.1.2-5]` 的 Fixed、Added 两条。

重组不扩大内存上限，有双重约束。QUIC 层每个加密级别的 CRYPTO 流本来就限制在 16 KiB（`protocol.MaxCryptoStreamOffset`，上游常量），`HandleMessage` 拿到的都是已被它接纳的数据；在此之内，声明长度超过 tls13gm 每类型上限的消息在头部到达时即被拒绝，正文不会被暂存。存下来的总是拷贝：`HandleMessage` 的接口不承诺入参切片在调用之后仍然有效（上游交给 `crypto/tls`，由它拷进自己的缓冲）。当前实现里 CRYPTO 帧的数据其实是解析器拷贝出来的独立切片（`wire.parseCryptoFrame`），引用它在今天碰巧无害，但不依赖这一点。

回归测试（同一条用例对修复前后各跑多次；修复前的证据取自只含 P0-1 的副本，把最终版的用例文件 overlay 进去）：

| 用例 | 构造 | 修复前 | 修复后 |
|---|---|---|---|
| pollux-go `TestGMCryptoSetup_FragmentedHandshake` | 握手消息按 1–7 字节切片投递，每片投递后覆写成 0xFF（重组方若引用而非拷贝，就会读到垃圾）；3 个随机种子，双向、三个加密级别都覆盖，另含切片的 NewSessionTicket | 失败：`server HandleMessage(ClientHello): … truncated handshake type 1 body (declared 201, have 3)` | 通过，`-race` 20 轮 |
| pollux-go `TestGMCryptoSetup_ReassemblyIsBounded` | 超限的 ClientHello / Certificate 只投头部：必须被拒且零暂存；半截消息在丢弃 Initial 密钥、Close 之后必须被释放 | 依赖新字段，修复前无法编译 | 通过 |
| pollux-go `TestGMHandshakeServerName` | 真实 UDP，带证书校验的客户端；并断言 ClientHello 确实被拆成多个 CRYPTO 帧（关掉 scrambling 时这条断言失败，用例拒绝空跑） | 握手失败：`INTERNAL_ERROR (remote): … truncated handshake type 1 body (declared 257, have 160)` | 通过，`-race` 20 轮 |
| pollux-go `TestGMHandshakeLargeServerFlight` | 真实 UDP，服务端证书 10,052 字节，flight 跨 9 个 Handshake 包 | 分片开：同上，先倒在 ClientHello。分片关：`INTERNAL_ERROR (local): … truncated handshake type 11 body (declared 10062, have 945)` | 通过，`-race` 20 轮 |
| pollux-go `TestGMKeyUpdates` | 加回 `ServerName: "localhost"` 与信任池，改为真做证书校验 | 握手失败（同第三行） | `-race` 通过；收发两侧各 33–50 个密钥阶段 |
| mbta-go `TestIntegration_V1_GMCertificateVerification`（4 个子例） | `CAFile` + `ServerName` 连上并传一批；三个反例（名字不匹配、CA 不对、既无 CA 又未显式跳过），要求拒绝理由出自证书校验而不是消息解析 | 正例失败：`dial QUIC: INTERNAL_ERROR (remote): … truncated handshake type 1 body`。两个反例是被「解析握手消息」拒掉的，证书校验根本没执行到。「既无 CA 又未跳过」本来就通过 | 4/4 通过，`-race` 5 轮。反例的拒绝理由依次是 `certificate is valid for localhost, not elsewhere.example`、`certificate signed by unknown authority`、`ClientConfig.Roots is required` |

服务端 flight 这一半要用 `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING=1` 才能单独看到，否则用例先倒在 ClientHello 上。更大的证书也验过，见第八节「服务端 flight 的大小上限」。

套件核对：fork 完整套件 `-race` 与只含 P0-1 时逐包一致（23 个包通过，失败的只有同样的 2 个既有用例，零数据竞争）；pollux-go 根模块全量 `-race` 29 个包通过，唯一的失败是 `https` 包一条与本改动无关的偶发用例（机制见「依赖库观察项」）；两个模块 `go vet`、`go mod tidy -diff`、gofmt 干净，`tls13gm` 的 golangci-lint 0 issues（fork 里报的 4 条在干净 HEAD 上一字不差，且 CI 的 lint 不覆盖 fork 目录）；mbta-go `make lint` 0 issues，带 `integration` tag 的全量套件 9 个包通过，默认模式的失败集与之前相同（工作区仍是 `ntls` 4 例）。GitNexus `detect_changes`：pollux-go 为 critical、487 条受影响流程（`GMCryptoSetup` 是所有国密连接握手的枢纽，经接口分发，调用方无法穷举；新增的测试文件未入库，不在统计内），mbta-go 为 low。与 P0-1 时一样，靠上面的套件对比兜住。

**状态**：已修复，补丁与回归测试在两个仓库的工作区，未提交、未发版（待办同 P0-1）。

## 二、P1（重要，优先修）

### P1-1 QUIC：只发帧头即按声明长度分配，且在密钥确认之前可达

**位置**：`core/frame.go:177`（分配点）、`quic/quic_transport.go:103-136`（每流一 goroutine）、`:161-201`（帧在 `dataCh` 上阻塞时滞留）、`internal/protocol/handler.go:536-543`（放宽点）、`quic/transport.go:40`（`defaultMaxIncomingStreams = 256`）

**实测**（真实 mbta/2 服务端，满量）：

| 攻击者 | 发送 | 服务端堆增长 |
|---|---|---|
| 未认证对端 | 255 条 data stream 各 5 字节帧头，共 1,275 字节 | +17.6 MiB（30ms 内） |
| 仅持一条可重放 HELLO 的对端（无 token、无临时私钥） | HELLO 109 字节 + 255 条流各 6 字节帧头，共 1,530 字节 | **+4,081 MiB**（理论值 4,080 MiB） |

第二行全程服务端 `SessionConnected = 0`，即会话密钥从未被确认。流上限实测为 255 条 data stream（256 含 control stream）。同一攻击在 TCP 上是每连接 16 MiB（单读循环只滞留一帧，32 连证实测 +512.0 MiB；认证前 128 连证 +8.0 MiB）。

**机制**：

1. `core/frame.go:177` 读完 length 就 `make([]byte, length)`，一个载荷字节都没到就分配。spec §1.5-1 的「长度上限校验先于分配」只约束了单帧上界，没有约束「已分配但未到达」的总量。
2. QUIC 每条 data stream 一个读 goroutine，读完的帧在 `dataCh`（容量 8）上阻塞时各自滞留一帧，在途字节总量只受 `MaxIncomingStreams` 约束。TCP 同一模型只滞留读循环手中 1 帧 + 通道 8 帧。
3. 认证后读超时是 `core.DefaultReadTimeout`（5 分钟），期间重发帧头即可续期。

**规范不符**：帧上限、握手总时限、读超时的放宽点在 `MarkAuthed()`（HELLO_ACK 发出时，`handler.go:539-543`），而此时对端尚未证明持有会话密钥。spec §3.4a 明文要求「确认前的重放会话……pre-auth 策略照常约束它」；§9.3 又写「握手完成后 binding 把读超时切换到认证后空闲超时」——两节本身有张力，实现跟随了后者。P1-3（2026-11-23）的修复只把会话事件与命令路由移到了密钥确认，资源放宽没有一起移。

**修复方向**：

1. 放宽点移到密钥确认（`confirmSessionKeys`），并给「已发 HELLO_ACK、待确认」窗口单独设短时限（例如 10 秒）。
2. 载荷按实际到达增量分配（先读头，再分块读入可增长缓冲），让内存承诺跟随真实到达的字节。
3. transport 增加每连接在途 data 帧总字节预算，超限暂停读流。
4. spec §9.3 与 §3.4a 二选一对齐。

### P1-2 OTLP 批次：约 1 KB 线上字节 → 约 209 MiB 服务端驻留

**位置**：`core/otlp.go:201-252`（`DecodePayload`）、`:348-356`（`checkRecordCount`）、`internal/protocol/handler_batch.go:253`（`frameBytes`）、`internal/protocol/handler_sink.go:63-79`（队列字节记账）

**实测**：

| 层次 | 构造 | 结果 |
|---|---|---|
| `DecodePayload` 单点 | 400 万个空 `LogRecord`：解压后 8,000,010 字节，zstd 后 890 字节 | 解码期间分配 941 MB（118×），之后才因条数超限被拒 |
| `DecodePayload` 单点 | 400 万个空 `ScopeLogs`：zstd 后 885 字节 | **被接受**（条数只数 `LogRecord`，计为 0） |
| 端到端（公开 API `SendOTLP`，真实 QUIC， sink 阻塞） | 上述 `ScopeLogs` 批次 × 2 | QUIC 线上共约 2,026 字节；`debug.FreeOSMemory` 后活堆 **+417 MiB**（约 209 MiB/批） |

**机制**：

1. 结构限流（≤ 10000 条）在完整 `proto.Unmarshal` 之后才检查，且不计容器条目（`ResourceLogs` / `ScopeLogs` 等）。
2. credit 字节维与 sink 队列字节上限都按压缩后的 wire 字节记账（spec §4.5 的计量口径），1 KB 的帧按 1 KB 记账。
3. 默认 256 批额度 × 209 MiB ≈ 52 GiB，而额度与队列上限都认为只用了约 256 KB；QUIC 上 64 路并发解码的瞬时分配更大。

**前提与影响**：需要有效 token（载荷在 Envelope 内），属认证后内存 DoS。AGENTS.md 把「解压 8MB 硬顶」列为认证后内存 DoS 的防线，spec §11.4 写「上限先于放大分配」——8MB 约束的是解压后的 protobuf 字节，不是解码后的对象图。

**修复方向**：解码前用 `protowire` 单遍预扫，把容器与记录条目一并计入上限；字节记账改按解压后大小（或解码产物规模）。

### P1-3 依赖三态分叉；最近 15 个提交从未过 CI，按现配置推送即红

**位置**：`.github/workflows/ci.yml:26-31`（及其余 6 个 Go job 的同款步骤）、`go.mod:38-39`

**事实**（GitHub API 与本地仓库核实）：

| 维度 | 状态 |
|---|---|
| 远端 `dev` | 8cca33c（2026-11-08）；本地领先 15 个提交——控制面认证、OTLP 直通、QUIC 双分支、优雅关闭修复全部没过过 CI |
| CI 解析到的 pollux-go | `ref: main` = 891b5180（2026-10-19），比 go.mod 声明的 v0.1.2-2 还**旧 12 个提交**；其 quic-go fork 基线是上游 v0.64.0，没有 v0.65.0 的 subtree 合并（e4e156d4） |
| 本地开发解析到的 pollux-go | 同级目录 dev @ ea0cb782，比声明版本**新 7 个提交**（其中 2 个未推送） |
| 仓库外副本按 CI 形态构建 | `GOWORK=off go build ./...` 报 `updates to go.mod needed`，构建失败 |

本机 `make test` 红是同一问题的表象：本地 pollux-go 新增了私钥文件权限检查（`internal/keyfile`），而 gitignore 的测试证书是旧脚本生成的 0644；`make gen-certs` 可解。它说明测试结果取决于同级目录的状态，而不是 go.mod。

**影响**：发布 tag 触发的构建依赖 pollux-go `main` 的当下位置，不可复现；fork PR 拿不到 `secrets.POLLUX_GO_PAT`，全部 Go job 必红。P0-1 在三个形态里都在，CI 无论解析到哪一个都测不出来。

**修复方向**：CI 钉到具体 tag 或 SHA；修掉 P0-1 后先发一版 pollux-go 再钉；在这 15 个提交按 CI 形态跑绿之前，不能把它们当作已验证。

## 三、P2（应修）

| # | 位置 | 问题（「实测」为探针确认） |
|---|---|---|
| P2-1 | `server.go:474-479` | **实测** `WithoutQUIC()` 清的是 `EnableV1`，与名字相反。`WithQUIC + WithoutQUIC` 后 mbta/2 仍监听，mbta/1 被静默关闭；注释自身也前后矛盾（标题说禁 mbta/2，正文说防 v1） |
| P2-2 | `internal/binding/server_generic.go:222-231`、`CHANGELOG.md:201-203` | **实测** ctx 取消路径的 `Start()` 只异步发起 shutdown 就返回（CAS 赢家没有 `awaitShutdown`）。CHANGELOG 声称「`Start` 返回前 MUST 等待在途连接收尾」，只有并发 `Close()` 路径成立；QUIC 的 UDP socket 也要等后台排干才释放 |
| P2-3 | `core/otlp.go:224-229` | METRICS 分支不做属性 key 校验（传 `nil`），与 spec §4.3a 第 4 条不符；数据点属性正是下游 label 的直接来源。`MaxOtlpAttrKeyLen` 的注释自称是「日志 / metrics label 注入面防线」。**实测**（子代理探针）数据点属性 key 含换行、257 字节、单记录 200 条属性全部被接受 |
| P2-4 | `Makefile:18`、`Makefile:37` | **实测** `make proto-lint` 报 `No rule to make target 'Lint'`（5c063e0 丢了行首 `## `）；`make test-int` 在加载阶段即失败（引用已改名的 `./v1/`）。CI 直接调 `buf lint` 与 `go test`，测不出 |
| P2-5 | `internal/protocol/client.go:216-220` | **实测** 客户端不校验 `selected ⊆ 宣告`：客户端只宣告 `datagram`，服务端多选 `control_commands` 后，一条合法密封的 `COMMAND(UNINSTALL)` 被派发到 handler。客户端的能力退出（opt-out）对恶意 / 被攻陷服务端无效 |
| P2-6 | 既往条目 | credit stale grant（原 P2-1，`core/credit.go:480-485`）未动。单密钥无数据量上限：`key_epoch` 恒 0、会话 24h，没有任何按字节的轮换或拆连；AES-GCM 单密钥约 2^32 个分组（≈ 64 GiB）的常见工程上限，持续约 0.8 MB/s 即会超过（读码结论，未实测） |
| P2-7 | 测试 | 控制面 MAC 负路径缺 trailer 截断、frame_type 篡改、客户端侧 `Unwrap` 失败三类用例；OTLP 的 `batch_invalid` 负路径（条数不符 / 超限 / kind 不符 / 未知 encoding / 超深嵌套）没有协议层端到端用例 |
| P2-8 | `ntls/transport.go:225-261`、`:327-341`、`docs/mbta-tcp-binding.md:178` | **实测** 不带客户端证书的 TLCP 客户端无法连接（哪怕服务端未开 mTLS）：`Connect` 报 `validate tlcp client config: tlcp: missing sign certificate`。`buildClientTLCP` 调的 `tc.Validate()` 在 pollux-go 各分支都无条件要求签名 / 加密证书（`tlcp/tlcp.go` 的 `Validate`）。spec 与 `validateDualSM2Creds` 的注释都写「全空合法（非 mTLS）」。该校验在 16e43ea（2026-10-22）引入；三个 TLCP 集成测试全都带客户端证书（且直接复用服务端证书），所以没测出来。错误拖到 `Connect` 才报，文案来自底层。**修复方向**：二选一——让客户端证书真正可选（构造期只校验「配了就成对」），或改 spec 并在 `NewClient` fail-fast |

## 四、P3 摘要（代码质量 / 文档 / 配置）

**关闭路径与回调**

- **正常关闭被记成读错误**（实测）：服务端处理完 CLOSE 后关闭控制流 / 连接，对端的 FIN 先于客户端自己的 `teardownPhase` 到达，`ReadControlLoop` 把它当成致命读错误。TCP 上 60 次「发完即 Close」里 25–39 次走 `WARN control loop read error … EOF` + `session torn down cause=read error`（TLCP、TLS1.3 都有）；QUIC 上 facade 基准 5 轮里 3 轮。数据无损（3,000 / 3,000 个回执送达），只是日志噪声与归因失真。**修复方向**：已进入 Draining / 已发 CLOSE 时的 EOF、reset 按正常收场处理（Debug 级，cause 记「server closed after CLOSE」）。
- **结果回调队列满即丢**（既往「未动」条目，本次量化）：facade 基准 3 轮里 `result callback queue full, dropping seq=N` 共 355 次，这些 RESULT 应用层永远收不到。durable 模式下丢的是落盘确认。

**注册表与注释**

- `core/errors.go:86-97`：`init` 的列表止于 `ErrCodeProtocolError`，漏 `ErrCodeControlAuthBad`。**实测** `CodeName(43)` 返回 `unknown`。`internal/conformance/errors_test.go` 的 `TestErrors_RegistryComplete` 同样漏列，所以测不出。
- `ControlAuth.Zero` 不存在，却被 `core/keyschedule.go:239` 与 `internal/protocol/controlauth.go:43` 引用，且与同文件 `:54-59`「刻意不清零」的说明矛盾。
- `internal/protocol/handler_batch.go:186-192`：`confirmSessionKeys` 的 doc 注释重复了一遍；`decodedBatch` 与 `makeEvent` 仍保留已删除的旧模型分支。
- spec 锚点：`client.go:309` 的 `§163` 不存在（应为 §2.2 第 9 条）；`core/controlframe.go:5,10` 与 `core/errors.go:36` 应指 §1.2a / §2.3a；`quic/quic_transport.go:19` 与 `ntls/transport.go:263` 的 `§10` 应为 §9.1。
- `core/policy.go:36` 说 `control_commands` 纳入默认协商表，`:117` 与 spec §8.2 说不纳入；`:73` 仍写「v1=intl、ntls=gm，由版本映射决定」；`:109` 的 doc 说能力集含 control_commands。

**日志与不可信输入**

- `internal/protocol/client_control.go:429/437/448/458` 直接打印 `cmd.CommandId`（服务端来源），同文件其余网络字符串都过了 `SanitizeForLog`。
- `ControlCommandAck.message`（agent 来源）无长度上限，原样进 `AckError.Error()`（`command_registry.go:191`）。

**配置面**

- `SinkOpts` 是死配置：经 facade → `binding.HandlerConfig` 后无人读取，`protocol.HandlerConfig.SinkOpts` 也没有任何读取方。`WithSink` 声明的 Raw / Durable / Async 全部无效，其中 `Durable` 被文档称为 durable ack_mode 的前置条件却没有任何校验。
- facade fail-fast 缺口（**实测**）：profile 缺失、ntls 地址缺失、地址格式非法、分支凭证双空都拖到 `Start()` 才报。`WithProfile` 的文档（`server.go:483`）说 Policy 优先，`derivePolicy`（`:297-304`）却无条件覆盖。
- `server.go:193` 的失败清理关的是 `quicServer`，注释与日志写的是 v1Server。
- `PreAuthHandshakeTimeout` 没接到 binding 配置面（`internal/binding/server.go:51-65`、`:191-205`），生产恒为 30 秒（续审实测该时限本身生效，见第八节）。
- mbta-tls/1 与 mbta/2 客户端不从拨号地址推导 ServerName（`internal/tlshelper/tls.go:65`、`quic/transport.go:282-308`）。**实测** mbta-tls/1 只配 CAFile 时 `Connect` 报 `tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config`；TLCP 分支有推导，同样的配置能连上（原 P2-9 的残留）。ntls 的 `Credentials == nil`（`ntls/client.go:139`）同样拖到 Connect 才报。mbta/2 这一项由 `tls13gm` 自己兜底（带 `Roots` 时 `ServerName` 必填，读码），但补上它就落入 P0-2。
- 字典尺寸上限（1MB）与 `Policy.MaxFrameBytes` 无一致性校验：帧上限配得比字典小时，客户端会拒收 DICT 帧并在每次连接时拆连。
- 服务端 `Policy.SupportedCapabilities` 不校验是否在 `KnownCaps` 内（客户端能力有 fail-fast）。

**双 binding 对称性**

- QUIC pre-auth DATAGRAM 不丢弃（`quic/quic_transport.go:141-159`），data 流则丢弃。
- `ntls/tcp_transport.go:192` 的 `SendFrame` 在 Close 后仍无条件归还写信号量（客户端实现有 closed 守卫）。
- `quicTransport.readDataStream` 设的 pre-auth 读超时被 `core.ReadCtxLimit` 覆盖成 5 分钟（`quic_transport.go:172-178` 对 `core/frame.go:222-226`），实际由握手总时限兜底。

**基准与 `test/`（续审逐行审读 + 实跑）**

- `test/bench_test.go:157` 给控制流设的 5 秒读超时读完 HELLO_ACK 后从不清除，drain goroutine 遇任何读错误即静默退出（读码结论）。它不是 P0-1 的成因（清掉超时的对照版同样失败），但同样会让长跑失真。
- `perf_bench_test.go` 的 `SteadySendBatchPerSec` 名不副实：它是「发一条等一条回执」的串行循环，量的是 1 / 往返延迟（顺序模式约 1.7 万批/秒），而管线化吞吐约 15 万批/秒（实测），相差近 9 倍。
- 两条吞吐基准的字节口径不同：raw 用真实 batch wire（约 299 字节），facade 写死 `SetBytes(256)`。两者 ns/op 几乎相同（6.6–7.0 µs 对 6.5–6.7 µs），MB/s 却差 17%。
- `BenchmarkE2E_LargeBatch_100x1KB` 量的不是大批次：**实测** `benchLogs(100, 1024)` 的 105,008 字节经 ZSTD 后只剩 212 字节（线上约 272 字节），第八节表里的「1,430–1,465 MB/s」是按逻辑字节算的。不可压缩的 100 KB 批次端到端线上吞吐实测约 100 MB/s（6,000 批、627 MB 用时 6.2 秒）。
- 过时注释：文件头「服务端一律 … WithV1」「额度 4096 批 / 1GiB」（实际 16384 / 2GiB）；「256 深度的 sink 队列允许瞬时溢出（溢出批已回 accepted RESULT，仅不投 sink）」——实际队列已加深到 8192，且队列满走的是 `RESULT(released, server_draining)`（`handler_batch.go:293-297`，与 spec §9.3 一致），不存在「回了 accepted 再丢」。`v1ServerOpts` / `newV1Client` / `TestIntegration_V1_*` 指的都是 mbta/2，`mbta1ServerOpts` 才是 mbta/1。
- 黑盒集成测试只有 8 条：没有 mbta-tls/1 的用例，没有带在途数据的关闭用例，负路径只有 mTLS 一条。坏 token、超限批次、控制面认证失败、REDIRECT、服务端主动 CLOSE 都没有端到端覆盖。
- `TestPerfExport` 带 `integration` tag，`make test-int` / `test-all` 会把它当普通用例跑并往 `test/results/` 写文件（目录已 gitignore）。
- 带 `integration` tag 的测试文件不在 `make lint` 的范围内（默认 lint 不带 tag）。**实测**带 tag 跑 `golangci-lint run ./test/` 报 5 条，全部在既有文件里：`perf_bench_test.go:570`（G306）、`bench_test.go:185`（perfsprint）、`bench_test.go:217` 与 `integration_test.go:104`（unparam）、`bench_test.go:328`（unused）。

**文档与示例**

- `Dial` 的文档示例（`client.go:176-185`）用 `"v1"` 配 `WithQUICCredentials`，**实测**照抄必失败。
- `WithV1` 的 doc 首词是 `WithQUIC`（`server.go:491`），`WithQUIC` 没有 doc。
- mbta/1 的「主力 / 保留 / 除名」在 `version.go:25,27`、CHANGELOG 第五批、`docs/README.md:11,40-41`、`quic/doc.go:9`、`quic/transport.go:27`、`docs/mbta-quic-binding.md` 之间互相矛盾。
- `docs/README.md` 仍写 quic 文档「待编写」、`v1/` 包、「r3 实现状态（2026-08）」、DGRAM 默认不限速（代码默认 8MB/s）。
- 根 `README.md:22-26` 说依赖经 go.work 引入、「仅 go get 使用 v1 无需 pollux-go」——go.mod 的两条目录 replace 对下游不生效，下游 `go get` 实际拿不到可构建的代码；`:130` 仍写按版本取默认 profile；`:180` 的版本值集缺 `quic`。
- 其余过时表述：`client.go:36`（`SendBatch`）、`:52`（REDIRECT payload「由应用层定义如 JSON」，实为 proto 编码的 `corepb.Redirect`）、`:80`（版本枚举漏 `VersionV1`）、`:325`（状态名大小写）；`server.go:82`、`:527-529`（ProfileFor / 版本映射）、`:632`（握手完成即触发 SessionConnected）；`ntls/transport.go:118`（READY 即登记命令通道）；`quic/server.go:21`（Policy 零值取默认，实际报错）；`quic/client.go:18`（「v1 客户端配置」）；`internal/protocol/transport.go:90`（v1 的锁）。
- `proto/control.proto:168`「保活仅 TCP binding」与 spec §9.2「双 binding 统一注入应用层心跳」矛盾，并随 `make proto` 进入生成物。

**CI / lint 配置**

- `.golangci.yml:60-63` 的 G402 豁免路径仍指已删除的 `v1/transport.go`（当前无实际影响：两处 `InsecureSkipVerify` 都来自配置变量，gosec 本就不触发）。
- `ci.yml:215` 注释写 go1.26.9，`go.mod:3` 注释写 1.26.10，指令是 1.26.11；CHANGELOG 未记这次升级。
- action 全部用 tag 钉定；`buf breaking` 对落后 57 个提交的 main 产生 26 行累积噪声。

**依赖库观察项（pollux-go，补回归测试时撞到）**

- GM 服务端不配 `SessionTicketKeys` 时 `Listen` 正常、握手也能完成，随后每条连接都被 `INTERNAL_ERROR: tls13gm: session-ticket key required for NewSessionTicket` 关掉。`validateGMConfig`（`quic-go/gm_config.go:46`）不检查这一项，不符合 fail-fast。mbta-go 总是提供 TEK，不受影响。（实测）
- fork 的 `TestHelloRetryRequest` 与 `TestHandshakeRTTHelloRetryRequest` 在本机 go1.27.5 上失败。它们是上游标准栈的用例，把本轮改动撤掉后同样失败；CI 钉的是 go1.26.11，那边的结果没有验证。
- QUIC 层的 CRYPTO 流有 16 KiB 硬上限（`quic-go/protocol/params.go` 的 `MaxCryptoStreamOffset`，上游常量，mbta/1 与 mbta/2 同样适用）。**实测**服务端证书 DER 19,052 字节时，客户端报 `CRYPTO_BUFFER_EXCEEDED (local): received invalid offset 17253 on crypto stream, maximum allowed 16384`，握手失败；14,733 字节（flight 15,006 字节）正常（数据见第八节）。也就是证书链总长超过约 14.7 KB 的服务端连不上。SM2 证书单张不到 1 KB，常见链深度碰不到；带长链或大量 SAN 的部署需要知道这条线。
- `https` 包的 `TestNewTLCPTransport_DefaultHandshakeDeadline` 偶发失败（pollux-go 根模块全量 `-race` 时撞到一次，报「握手 812µs 即失败，过早」）。用例的黑洞监听器 accept 之后不保存连接，`netFD` 的终结器在下一轮 GC 时关闭 fd，客户端读到 `connection reset by peer`。**实测**在干净 HEAD 上于等待期间触发 `runtime.GC()`，3/3 立刻失败；不触发时连跑 8 次都通过。与 mbta-go 无关，是该用例自身的缺陷。

## 五、spec 与实现漂移清单

| spec 说法 | 实现现状 |
|---|---|
| §3.4a：确认前的重放会话，pre-auth 策略照常约束它 | HELLO_ACK 发出即切到认证后帧上限 / 读超时，并解除握手总时限（P1-1） |
| §4.3a 第 3 条：记录数与 signal_count 一致 | `signal_count = 0` 跳过交叉核对（`core/otlp.go:352`） |
| §4.3a 第 4 条：属性 key 长度与控制字符校验保留 | METRICS 跳过；Resource / Scope 级属性所有 kind 都不校验（P2-3） |
| §11.4：上限先于放大分配 | OTLP 解码在结构限流之前完整物化（P1-2） |
| §6.5：RESULT 丢失时客户端幂等重发原载荷、原 seq | 参考客户端没有以原 seq 重发的路径，`SendOTLP` 恒分配新 seq |
| §9.1：QUIC 多 data stream 聚合 | 参考客户端单 data stream；服务端却按多流接受（P1-1 的放大面） |
| §1.2：COMMAND_ACK 应答枚举 | spec 只列 applied / failed / rejected，proto 另有 ACCEPTED |
| tcp-binding：TLCP 客户端证书「可选……全空合法（非 mTLS）」 | 不带证书的客户端在拨号期即被底层拒绝，无法连接（P2-8） |

## 六、既往审查条目状态（对照 code-review-2026-11-23.md）

| 状态 | 条目 |
|---|---|
| 已修好（经复核） | P0-1 优雅关闭四个成因（CLOSE 先于 BATCH、FIN 先于 CLOSE、QUIC flush-then-close、CloseConn 幂等）；P1-1 pre-auth 钉住（握手总时限、认证前 data 帧丢弃、64KB 上限）；P1-4 correlation；P1-5 控制面认证；P2-2 在途批次 `unknown` 上报与 `PendingSeqs`；P2-7 `max_batch_bytes` 本地预检；P2-10 `AckTimeout`；P2-12 基准节流（5 轮无间歇失败）；P2-13 `State()` |
| 半解 | P1-3 重放：会话事件与命令注册移到密钥确认，资源放宽没移（本次 P1-1）。P1-1 的 QUIC 侧：pre-auth 仍可 255 流 × 64KB ≈ 16 MiB/连接。P2-3 `Start` 排空：只修了 `Close()` 路径（本次 P2-2）。P2-9 ServerName：TLCP 推导了，mbta-tls/1 与 mbta/2 没有 |
| 改为规范接受 | P1-2 的 100ms 攒批：spec §5.4 已改成与实现一致，代价是每连接吞吐上限 = 初始额度 × 10/s（默认 2560 批/秒）。「并发满直拒」已改为背压 |
| 未动 | credit stale grant（P2-1）；transcript canonical 编码（P2-4）；`done(Accepted)` 在 durable 模式提升为 DURABLE（P2-11，现已在 `core/sink.go:62-64` 写成预期行为）；`Outcome.RetryAfter` 死字段；sink ctx 无 deadline；facade `SendCommand` 持读锁等 ACK 阻塞 `Close()`；结果回调队列满即丢（本次量化，见 P3）；`EpochAllocator` 可被重放 HELLO 抬升 |
| 随旧模型消失 | P2-5 codec 语义不等价、P2-6 histogram 显式桶 |

## 七、被证伪的假设

- **zstd 字典路径解压炸弹**：klauspost 的 `WithDecoderMaxMemory` 即 `maxDecodedSize`，`DecodeAll` 逐块检查。实测 8,198 字节输入（小窗口 + RLE 块，目标 256 MiB）只多分配约 45 MiB 即报错，有界。
- **OTLP kind 与消息类型不符不可检**、**oneof 多发绕过条数**、**metrics label 基数受不可信输入影响**：子代理探针均排除（前两者 fail-closed，指标名全部固定）。
- **`SendCommand` 持注册表锁等 ACK**：`CommandRegistry.SendCommand` 已不持锁；只剩 facade 层持读锁（既往 P3）。
- **TCP `DataQuiescent` 在帧半读时误判静默**：单字节流保序加串行读循环，不成立。
- **`ReadFrameCtxLimit` 的 watcher goroutine 泄漏**：stop / join 配对，退出干净。
- **raw harness 长跑卡死是 5 秒读超时害的**（续审中自己的第一个推断）：清掉超时的对照版在 8s / 15s 下同样失败，真因是 P0-1。
- **TCP 关闭触发 RST 丢尾帧**（本机未复现，见第八节）。
- **mbta-go 回归测试的第一版能抓到 P0-1**（同日自己的第一版）：100 条记录共用同一个随机 body，整批高度重复，被 ZSTD 压到约 1 KB，6000 批只发了几千个包，在未修复的代码上 10/10 通过。改成每条记录各自随机、并在用例里断言「压缩后不小于原长的 95%」之后才成立。
- **fork 端到端用例一跑就失败是 P0-1 的表现**（同日）：`TestGMKeyUpdates` 第一次在握手阶段就失败，差点记成「预期失败」。实际是用例带了 `ServerName`，撞上的是另一个缺陷（P0-2）。
- **头部保护补丁弄坏了 `TestHelloRetryRequest`**（同日）：把补丁撤掉后同样失败，与本轮改动无关（见 P3 依赖库观察项）。
- **`TestGMHandshakeLargeServerFlight` 在修复前失败，就证明了大证书这一半**（同日，修 P0-2 时自己的第一个读法）：它其实先倒在 ClientHello 上，服务端 flight 根本没发出去。关掉 scrambling 之后才隔离出这一半，看到的是另一种错误（`truncated handshake type 11 body`，客户端侧）。
- **重组缓冲最坏要暂存 256 KiB**（同日）：256 KiB 是 tls13gm 对 Certificate 的上限，单独看重组器没错；但 QUIC 层的 CRYPTO 流本来就限制在 16 KiB，实测证书再大一点直接 `CRYPTO_BUFFER_EXCEEDED`，到不了 tls13gm 的上限。
- **`HandleMessage` 的入参切片在调用返回后会被连接回收**（同日，自己写进注释的说法）：读码核实 `wire.parseCryptoFrame` 对每帧 `make` + `copy`，切片是独立的，不会被回收覆写。拷贝仍然保留，理由改为接口不承诺入参的有效期。
- **pollux-go 根模块 `https` 包那例失败是重组改动引入的回归**（同日）：干净 HEAD 上在等待期间触发 GC 即 3/3 复现，是用例自身的缺陷（见 P3 依赖库观察项）。

## 八、续审实测记录

### 基准（mbta/2，仓库外副本，默认 1s × 5 轮）

| 基准 | ns/op | 吞吐 | 分配 |
|---|---|---|---|
| `RawSendBatch_Throughput` | 6,617–7,004 | 42.7–45.2 MB/s（约 299 B/次） | 7.6 KB、78 次 |
| `FacadeSendBatch_Throughput` | 6,510–6,672 | 38.4–39.3 MB/s（256 B/次） | 8.7 KB、93 次 |
| `ResultLatency`（发一条等一条） | 58,729–59,783 | 约 1.7 万批/秒 | 9.9 KB、124 次 |
| `LargeBatch_100x1KB` | 69,905–71,626 | 1,430–1,465 MB/s | 1.1 MB、669 次 |

原 P2-12 的两条修复声称成立：raw harness 在途 ≤ 512 节流、facade 对 `window_exceeded` 退避，5 轮均无间歇失败。raw 与 facade 的 ns/op 只差约 2%，瓶颈在 QUIC / UDP 发送路径而不在 client 栈。把 `-benchtime` 提到 4s 以上即落入 P0-1。表中 `LargeBatch_100x1KB` 的 MB/s 按逻辑字节计，其载荷可压缩（见 P3），不代表线上吞吐。

### TLCP（mbta-ntls/1）与 TLS 1.3（mbta-tls/1）分支

| 探针 | 结果 |
|---|---|
| 证书校验（不跳过） | TLCP：只配 CAFile 可连（ServerName 由拨号地址推导）；`ServerName=localhost` 可连；`ServerName=wrong.invalid` 被拒（`certificate is valid for localhost, not wrong.invalid`）；不配 CAFile 被拒（`no root CAs configured for verification`）。mbta-tls/1：`localhost` 可连，`wrong.invalid` 被拒，只配 CAFile 因缺 ServerName 报错（见 P3）。主机名校验确实生效 |
| 客户端证书 | TLCP 不带客户端证书无法连接（P2-8） |
| 认证前静默对端 | 读超时调到 300ms 后，服务端 300ms 关闭连接 |
| 认证前握手总时限 | 每次坏 token 的 HELLO 都收到 NAK 并可重试，第 30.4 秒服务端拆连（期间 26 次 HELLO、25 次 NAK）；失败 3 次后 NAK 逐次变慢，封顶 2 秒 |
| 仅帧头分配 | 认证前 128 连证 × 5 字节帧头 → +8.0 MiB（每连接 1 × 64KiB）；重放 HELLO 后 32 连证 × 6 字节帧头 → +512.0 MiB（每连接 1 × 16MiB） |
| 关闭无损性（durable + 阻塞 500ms 的 sink，发完即 Close） | TLCP 与 TLS1.3 均 30 / 30 个 `durable`，`Close()` 502ms 返回 |
| 正常关闭 × 60 | 两个模式均 3,000 / 3,000 个回执送达、`Close` 零报错；其中 25–39 次以 `WARN control loop read error … EOF` 收场（见 P3） |

### TCP 关闭与 RST

- OS 级（本机 darwin 27.2）：服务端只读 16 字节、留约 256 KiB 未读后写 17 字节并关闭。客户端无论立即读、延迟 100ms 还是延迟 500ms 读，都先读到全部 17 字节，随后得到 `connection reset by peer` 而不是 EOF。即本机上 RST 不丢已入接收缓冲的数据，只是把正常收场变成 reset。
- 库级：参考客户端 120 次「发完即 Close」全部以 EOF 收场，没有出现 reset。参考客户端在 CLOSE 之后不会再发数据（心跳 30 秒一次，最多一两帧，远小于通道容量 8），不满足「关闭时仍有未读入站数据」的条件。
- 结论：丢尾风险在本机未复现，降级为上面的「正常关闭被记成读错误」。Linux 未测。

### 密钥更新回归测试的标定（同日，修复后的 fork）

带 tracer 的 raw harness，不可压缩大批次（100 条 × 1KB，每批线上 104,453 字节），无 credit 背压：

| 批数 | 客户端 1-RTT 包 | 包 / 批 | 客户端发送侧密钥阶段 | 耗时 |
|---|---|---|---|---|
| 3,000 | 约 22.2 万 | 74.0 | 6 | 2.0–2.2 秒 |
| 4,500 | 约 33.3 万 | 74.0 | 8 | 3.1–3.4 秒 |
| 6,000 | 约 44.4 万 | 74.0 | 10 | 6.2 秒 |

每档跑 2 次（6,000 批另有 1 次），各次的包数相差不到 0.1%。

首次翻转在第 103–104 号包（100 包的首个更新）。服务端只发了客户端约 1/8.5 的包（RESULT 与 ACK-only）。回归用例取 3,000 批：`-race` 下 6,000 批要 46–49 秒，3,000 批约 25 秒。

### 国密握手分片（P0-2）的线级证据

带 `ServerName` 时，客户端首个 Initial 包里有 3 个 CRYPTO 帧：偏移 0 长 164、偏移 164 长 5、偏移 169 长 100，即 SNI `localhost` 被从中间切开；包内控制帧的顺序是随机打乱的。服务端读到不完整消息即关连接。

### 服务端 flight 的大小上限（同日，修复后的 fork）

带证书校验的客户端拨号，服务端证书带不同数量的 SAN，各连一次：

| 叶子证书 DER | 服务端 flight 的 CRYPTO 字节 | Handshake 包数 | 握手 |
|---|---|---|---|
| 7,532 | 7,799 | 7 | 成功 |
| 11,134 | 11,403 | 10 | 成功 |
| 14,013 | 14,288 | 12 | 成功 |
| 14,733 | 15,006 | 13 | 成功 |
| 19,052 | — | — | 失败：`CRYPTO_BUFFER_EXCEEDED (local): received invalid offset 17253 on crypto stream, maximum allowed 16384` |
| 29,133 | — | — | 失败：同上 |

回归用例取 10,052 字节的叶子证书（9 个 Handshake 包），离 16 KiB 的上限留有余量。每个 Handshake 包约 1,160–1,250 字节 CRYPTO 数据（本机回环）。

## 九、仍未覆盖

- P0-1 与 P0-2 的补丁、回归测试都在两个仓库的工作区，未提交、未发版；mbta-go 仍通过同级目录引用 pollux-go，版本钉定没有做（P1-3）。
- 重组只在 QUIC fork 这一处调用点上验证。`tls13gm.ReadHandshakeMessage` 在包外的调用点仅此一处（文本搜索确认），没有别的传输层需要同步修改；但 `tls13gm` 的握手器若被新的传输层使用，同样要自己重组。
- 所有实测都在 go1.27.5 上做。CI 的 go1.26.11 没有本地复现；fork 的 2 个 HelloRetryRequest 用例在 1.26.11 上是否通过未知。
- Linux 上的 TCP RST 行为、CI 实际运行环境都没测。
- mbta/1 分支的长跑只做了 raw harness 12 秒（约 176 万批）；大批次（100KB）跨密钥更新没有单独跑。
- durable 模式 + 慢 sink 下的长时间稳态；REDIRECT / 服务端主动 CLOSE / 命令通道的端到端路径。
- mbta-wt/1（预留）与 WebTransport。

## 十、复现方法

探针源码在审查会话的临时目录 `/tmp/mbta-review/probes/`（pollux-go 侧的在其中的 `pollux/` 子目录；非持久，重启即失）。每个探针是普通的 `_test.go`，经 overlay 挂进对应包、在仓库外副本里运行（副本证书私钥为 0600；工作区的测试私钥是 0644，会让 `ntls` 用例变红），因此可以访问包内符号，且不改动仓库：

```json
{"Replace": {"<副本>/quic/zz_review_probe_test.go": "/tmp/mbta-review/probes/xxx_test.go"}}
```

```bash
go test -overlay=<overlay.json> -run TestReviewProbe_ -count=1 -v ./quic/
```

| 探针 | 包 | 构造 |
|---|---|---|
| QUIC 仅帧头分配（满量） | `quic` | `NewServer` 起真实 mbta/2 服务端；裸客户端开 control stream 后开 255 条流，每条只写帧头；重放场景先写一条自造 HELLO（构造后丢弃临时私钥）并读到 HELLO_ACK；`ReadMemStats` 前后对比 |
| 国密密钥更新卡死（分支对照） | `test`（`integration` tag） | 与 `BenchmarkE2E_RawSendBatch_Throughput` 同构的发送循环，分别拨 mbta/2 与 mbta/1；监控 goroutine 发现 2 秒无进展即判定停滞 |
| 国密密钥更新卡死（qlog） | `quic` | 自建带 `Config.Tracer` 的 listener / dial，事件进内存环形缓冲，离线看 key phase 与丢包原因 |
| 补丁验证 | — | `git archive HEAD` 把 pollux-go 解到仓库外，只改 `gm_updatable.go` 的头部保护密钥，副本 `go.mod` 的两条 replace 指过去后重跑上面两项 |
| OTLP 解码放大（单点 / 端到端） | `core` / `quic` | `protowire` 手工拼 400 万个空条目；端到端用公开 API `SendOTLP` + 阻塞 sink，`debug.FreeOSMemory` 后比活堆 |
| 能力超集 | `internal/protocol` | 假 `ClientTransport` 扮演服务端：HELLO_ACK 多选 `control_commands` 后发合法密封的 `COMMAND(UNINSTALL)` |
| 错误码反查 | `core` | `CodeName(CodeControlAuthBad)` |
| zstd 字典路径 | `core` | 手工拼 zstd 帧：1MiB 窗口 + 2048 个 128KiB RLE 块 |
| `Start` 排空 | `internal/binding` | 真实 TCP listener + 阻塞的 `NewTransport`；cancel ctx 后观察 `Run` 返回时刻 |
| facade 配置 | 根包 | `WithoutQUIC` / profile 缺失 / `Dial` 示例 / `State()` |
| TLCP / TLS1.3 分支 | `ntls` | 包内探针：证书校验正反例、认证前静默对端、坏 token 重试到总时限、仅帧头分配、慢 sink 下关闭、正常关闭 × 60（自定义 `slog.Handler` 统计日志） |
| TCP RST | `ntls` | 裸 TCP：服务端只读 16 字节后写 17 字节并关闭，客户端延迟读 |
| 国密握手分片（2 × 2） | pollux-go `quic-go/integrationtests/self`（overlay） | 自签 SM2 证书起 GM 服务端；客户端按「是否带 ServerName」× 环境变量 `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING` 四格各拨 3 次；两端挂 qlog 事件记录器，打印 Initial 包内的 CRYPTO 帧偏移 |
| 服务端 flight 跨包 | 同上 | 服务端证书带 60 个 SAN（DER 5,212 字节），客户端不带 ServerName，连 3 次 |
| mbta-go ServerName | `test`（`integration` tag） | facade `NewClient` + `Connect`，三种 `GMClientCredentials` 各连 3 次，在默认与关闭 scrambling 两种环境下各跑一遍 |
| 服务端 flight 的大小上限 | pollux-go `quic-go/integrationtests/self`（overlay） | 服务端证书带 100–400 个 SAN，带证书校验的客户端各拨一次，统计 Handshake 包数与 CRYPTO 字节 |
| 黑洞握手与 GC | pollux-go `https`（overlay，干净 HEAD 副本） | 复用用例自己的黑洞监听器，握手等待 300ms 后连续触发 3 次 `runtime.GC()` |
| 回归测试 A/B | 两个仓库 | 把 pollux-go `HEAD` 另解一份未打补丁的副本；mbta-go 的两份仓库外副本 `go.mod` replace 分别指向打补丁的同级目录与该副本，同一条用例各跑 10–20 次。P0-2 的修复前证据取自只含 P0-1 补丁的那份副本，把最终版的用例文件 overlay 进去；服务端 flight 那一半另加环境变量 `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING=1` |
| 密钥更新标定 | `quic` | 带 tracer 的 raw harness：发不可压缩大批次，统计客户端 1-RTT 包数与发送侧 key phase 翻转次数 |
| 基准载荷压缩率 | `test`（`integration` tag） | `proto.Marshal(benchLogs(n, size))` 后过 zstd，比较前后长度 |
| CI 模拟 | — | `git archive HEAD` 与 `git archive origin/main`（pollux-go）解到仓库外目录，`GOWORK=off go build ./...` |
