# 实施方案：QUIC 升级到最新上游（quic-go v0.64.0 → v0.65.0）

- 状态：方案（未实施）
- 日期：2026-11-24（验证执行于 2026-11-23）
- 基线：dev @ 8cca33c
- 关联：[code-review-2026-11-23.md](./code-review-2026-11-23.md)——P2-8（版本偏差）、P0-1、P1-1、P2-12
- 验证方式：标「已验证」的结论来自仓库外副本的实际执行——`git archive HEAD` 解到临时目录，拷入被 gitignore 的测试证书，全程 `GOWORK=off`（即 CI 与下游的依赖解析方式）。

## 1. 目标与范围

**目标**

1. `v1` binding 使用的 quic-go 升到上游最新正式版 v0.65.0。
2. 本地、CI、下游解析到同一份 QUIC 代码。

**范围内**：go.mod / go.sum；go.work 的形态；开发环境文档；验证与发布。

**范围外**

- 审查发现的 P0-1（关闭路径丢数据）与 P1-1（pre-auth 钉住）：与 quic-go 版本无关，单独修复（见第 6 节）。
- `mbta/2`（QUIC + 国密）所需的 fork：只记录决策，不在本方案实施（见第 7 节）。

## 2. 现状（已核实）

| 项 | 结果 |
|---|---|
| 上游最新正式版 | v0.65.0，2026-11-03 发布（GitHub Releases；模块代理同日可见） |
| mbta-go go.mod | `github.com/quic-go/quic-go v0.64.0` |
| CI 与下游实际选中 | upstream v0.64.0。pollux-go v0.1.2-2 的 go.mod 仍 require v0.64.0；它的 `replace github.com/quic-go/quic-go => ./quic-go` 对下游无效，且发布包里不含该子树（模块 zip 排除嵌套模块） |
| 本地 go.work 现状 | `use (. ../pollux-go)` 把 pollux-go 纳入工作区后，上述 replace 生效，quic-go 解析到 `../pollux-go/quic-go`——v0.65.0 基线 + 国密钩子的 fork |
| 试跑升级 | go.mod 改 1 行、go.sum 改 2 行；`go mod tidy` 无其他改动 |
| 试跑结果 | build、vet、`go mod verify`、全部单元测试、CI 同款 `-race` 集成测试全部通过 |
| API 断裂 | 无。v0.65.0 唯一标注为 breaking 的变更在 http3，mbta-go 不使用 |
| Go 版本约束 | v0.65.0 要求 go 1.26.0，低于 go.mod 的 1.26.10 |
| 传递依赖 | v0.65.0 要求的 x/crypto、x/net、x/sync、x/sys、qpack 版本均不高于 mbta-go 现有版本 |
| 审查发现是否变化 | 探针在 upstream v0.65.0 上结论与 v0.64.0 一致（P0-1、P1-1 均复现） |

## 3. 实施步骤

### 步骤 1：升级依赖（独立提交）

```bash
go get github.com/quic-go/quic-go@v0.65.0
go mod tidy
git diff go.mod go.sum
```

预期 diff（已验证）：

```diff
-	github.com/quic-go/quic-go v0.64.0
+	github.com/quic-go/quic-go v0.65.0
```

go.sum 中 v0.64.0 的两行换成 v0.65.0 的两行。若出现其他改动，先查清来源再继续。

提交前按 AGENTS.md 跑图变更分析（`detect_changes`）。提交信息建议：

```
chore(deps): quic-go v0.64.0 → v0.65.0（对齐上游最新版）
```

### 步骤 2：调整本地 go.work（不提交）

把 go.work 改成只 `use` 本模块、用 `replace` 指向本地 pollux-go：

```
go 1.26.10

use .

replace github.com/iuboy/pollux-go => ../pollux-go
```

已验证的效果：quic-go 解析到 upstream，本地 pollux-go 的改动仍然生效，build、vet、`v1` 与 `ntls` 集成测试通过。

备选写法：保留现有的 `use (. ../pollux-go)`，在末尾加一行
`replace github.com/quic-go/quic-go => github.com/quic-go/quic-go v0.65.0`，同样有效（go.work 的 replace 优先于被 `use` 模块 go.mod 里的 replace）。

注意：

- `exclude` 不是 go.work 的合法指令，写上去会解析报错。
- 这种形态下 pollux-go 自己的 `quic` / `quicgm` 包无法在工作区内构建（它们依赖 fork 才有的字段）。mbta-go 不引用这两个包，不受影响；需要同时调试它们时，临时切回 `use (. ../pollux-go)`。

### 步骤 3：同步开发环境文档

现有说明与事实不符：CONTRIBUTING.md 第 9–17 行写 pollux-go「不在 `go.mod` 中声明，通过 `go.work` 引入」，AGENTS.md 第 20–21 行写「不在 go.mod：须 clone 到与本项目同级目录，否则构建/测试失败」。实际上 go.mod 已声明 `pollux-go v0.1.2-2`，没有同级目录也能构建（步骤 1 的试跑即在此条件下完成）。

CONTRIBUTING.md「开发环境」一节建议改为：

```markdown
`go.mod` 已声明国密依赖 `pollux-go`（SM2/SM3/SM4/TLCP），没有本地检出也能构建与测试。
需要联调本地修改过的 pollux-go 时，在仓库根目录自建 `go.work`（已在 `.gitignore` 中，不提交）：

    git clone git@github.com:iuboy/pollux-go.git ../pollux-go

go.work 内容：

    go 1.26.10

    use .

    replace github.com/iuboy/pollux-go => ../pollux-go

不要写成 `use (. ../pollux-go)`：pollux-go 的 go.mod 有一条
`replace github.com/quic-go/quic-go => ./quic-go`（国密 QUIC 的 fork 子树），
模块被 `use` 进工作区后这条替换会生效，本地跑的就不再是 CI 与下游使用的上游 quic-go。
```

AGENTS.md 与 CLAUDE.md 不在版本库里（`.gitignore` 第 37–38 行），需要各自在本地改。

### 步骤 4：验证

按第 8 节的验收清单执行。

### 步骤 5：发布

CHANGELOG 新增版本小节（下一个版本是 `v0.1.1-0`：当前仅有 `v0.1.0-0` 一个标签），在「依赖」下记一条：

> quic-go v0.64.0 → v0.65.0（上游最新正式版）。API 无断裂；本地 go.work 推荐改为 `use .` 加 `replace pollux-go => ../pollux-go`，避免经 pollux-go 的子树替换解析到 fork。

## 4. v0.65.0 行为变化复核

依据 quic-go GitHub Releases 的 v0.65.0 与 v0.64.1 说明。

| 上游变化 | 与 mbta-go 的关系 | 动作 |
|---|---|---|
| DATAGRAM 帧不再饿死 ACK、控制帧与重传（#5970）；单包可打包多个 DATAGRAM 帧（#5960、#5961） | DGRAM 走 QUIC DATAGRAM；服务端按帧做令牌桶限速 | 无需改代码。突发会更集中，合入后观察一次 DGRAM 压测 |
| 新增 `Config.RequireStreamCreditRelease` 与 `ReleaseStreamCredit` | 默认关闭，行为不变 | 本次不开。可作为 P1-1 的加固候选（限制单连接反复开关流的 churn），另行评估 |
| `CancelRead` 能唤醒被 RESET_STREAM_AT 阻塞的读（#6022） | `v1` 的读循环目前不用 `CancelRead` | 无 |
| QUIC v2 密钥更新标签修正（#5973） | mbta-go 只用 QUIC v1 | 无 |
| 握手期内存分配降低（#6093–#6098） | 有利于握手密集场景 | 无 |
| 0-RTT 数据竞争 quic-go#4303 | 服务端已是 `Allow0RTT: false`，客户端不走 0-RTT | 保持现状，不要打开 |

关于 #4303：pollux-go 的 `PATCHES.md` 记录上游 v0.65.0 仍有此竞争（fork 内已修）。本方案没有另行核实该 issue 的当前状态。

## 5. 性能：升级前后对比

在两份仓库外副本上各取 6 个样本（`-benchtime=1s -count=6`），做精确秩和检验：

| 基准 | 度量 | v0.64.0 中位数 | v0.65.0 中位数 | 差异 | p 值 |
|---|---|---|---|---|---|
| `E2E_Handshake_1RTT` | 每次握手（QUIC + TLS + HELLO） | 1.359 ms | 1.360 ms | +0.1% | 0.82 |
| `E2E_LargeBatch_100x1KB` | 每批 100×1KB | 899 µs | 862 µs | −4.1% | 0.59 |
| `E2E_ResultLatency` | 单批发送到 RESULT 回调 | 53.1 µs | 53.1 µs | −0.1% | 0.82 |

结论：握手、大批次传输、RESULT 时延三项没有统计显著差异。

**没有覆盖到的**：两个吞吐基准（`E2E_RawSendBatch_Throughput`、`E2E_FacadeSendBatch_Throughput`）在两个版本上都间歇性失败（审查报告 P2-12），没有样本。「升级后吞吐不变」目前没有数据支撑，CHANGELOG 里不要写性能相关结论。

复现命令：

```bash
GOWORK=off go test -run '^$' \
  -bench 'E2E_(Handshake_1RTT|ResultLatency|LargeBatch_100x1KB)$' \
  -benchtime=1s -count=6 -tags=integration ./test/
```

## 6. 与审查修复的关系

升级不修复也不恶化 P0-1 与 P1-1。建议分成三步，各自独立提交：

1. 本方案：纯依赖升级。
2. 修复 `v1` binding 的关闭语义与 pre-auth，同时把审查探针改写成回归测试。
3. 修复 E2E 基准（raw harness 按 credit 节流、去掉对拒绝敏感的 99% 哨兵），之后再补一次带 benchstat 的吞吐对比。

## 7. mbta/2 与 fork：裁决（2026-11-24 定稿）

> 裁决经三轮修订，每轮砍掉一层兼容机器，本节为唯一现行有效版。过程版本已废弃，
> 不再引用：§7.1 A′（v1 恒 upstream + v2/ 新包双栈 + 「fork 仅被 v2 引用」纯度
> 断言——为旧用户保旧形态，兼容）；§7.2 单栈化（全项目统一 fork，但 mbta/1 与
> mbta/2 双族 knob、双监听并存——新旧传输共存，仍兼容）。

**约束（已核实，不可绕过）**

- 上游没有公开的 TLS 注入点（`internal/handshake.CryptoSetup` 是 internal），
  国密 QUIC 必须用 fork。向上游提注入点保留为长期方向、不阻塞：CryptoSetup 是
  internal、quic-go 官方立场是 TLS 交给 crypto/tls、RFC 8998 进 Go stdlib 无时间表；
  fork 已有三个 upstream 版本干净重放的维护纪律（PATCHES.md），维护税可控。
- Go modules 结构约束：`replace` 只在主模块生效、不传递；同仓库嵌套子目录的模块
  无法从代理 zip 消费（嵌套模块路径被剔除）。因此 **fork 必须以独立模块路径独立
  发布**（如 `github.com/iuboy/quic-go`）——这与兼容无关，是 fork 能被 `go get`
  的唯一形态。任何编译期引用 fork 字段的依赖路径（直引或经 quicgm）都会把
  「必须 replace fork」传染给全部下游：下游构建时库侧 replace 全部失效，quic-go
  解析代理 upstream——无 GM 字段，编译失败。
- fork 相对 v0.65.0 的差异：`gm_*.go` 新增文件 + `interface.go` 三个惰性字段 +
  `config.go` 一处调用 + `connection.go` 钩子与 peerParamsMutex + `streams_map.go`
  一处原子化（后两处 = 上游仍未合入的 #4303 竞态修复）。GM 关闭时
  fork ≡ upstream + 两个竞态修复。

**现行裁决：mbta/1 除名，QUIC 原地迁移恒 mbta/2（无任何为旧形态保留的结构）**

1. **ALPN `mbta/1` 除名**：QUIC binding 恒 ALPN `mbta/2`（RFC 8998）。spec §0.1/
   §9 ALPN 面、binding 文档、alpn 测试同步修订（`mbta/2` 本就是为此预留的名）。
2. **传输密码恒 RFC 8998**：SM2 证书 + SM4-GCM/SM3 握手（fork GM config 路径）。
   v1 的 TLS 1.3 传输路径（标准证书凭据、x509 验证、crypto/tls QUIC 配置）删除。
   无 knob、无双监听、无族协商面。
3. **包名/选项**：`v1/` → `quic/`；`WithV1(cfg)` → `WithQUIC(cfg)`（单配置——双族
   并存的需求随 mbta/1 除名消失）；凭据类型换 GM 面（SM2 证书 + smx509 验证）。
4. **默认 profile 映射废止**：facade 不再按 binding 推断默认 profile（现
   v1=intl / ntls=gm），profile MUST 显式配置——传输恒国密后「按 binding 猜
   profile」失去依据，猜错即静默双轨。
5. **profile 注册表不动**：intl/gm 双 profile 保留（app 层正交，§9.5；非国密法域
   用户走 ntls 的 `mbta-tls/1` TLS 1.3 模式）。传输矩阵收敛为：QUIC=`mbta/2`
   （GM）、TCP=`mbta-tls/1`（TLS 1.3）/ `mbta-ntls/1`（TLCP）——每 binding 单族、
   零 knob。
6. **证书工具**：`make gen-certs` 增 SM2 测试证书（现有 ECDSA/RSA 供 ntls TLS1.3
   模式）；集成三件套（握手/优雅关闭/pre-auth）转 GM 传输。
7. **conformance 不动**（FakeTransport 传输无关）；`internal/protocol`/`core` 零
   改动——mbta/1→mbta/2 的差异全在传输层，协议本体共享。

**砍掉的兼容结构（相对前两版）**：v1 恒 upstream、v2/ 镜像包、双栈并存、纯度
断言、双族 knob、双监听并存、可变参多监听、两族矩阵、按 binding 推断默认 profile。

### 7.4 裁决终版（2026-11-24，维护者）：三加密学版本分支并存

> 维护者再裁决，替代 §7.3 的「mbta/1 除名」：恢复 `mbta/1` 作为第二 ALPN。
> **定性：这不是兼容结构**——三个分支是面向不同密码学部署的版本面（mbta/1
> QUIC+TLS 1.3、mbta/2 QUIC+RFC 8998、mbta-tls/1 TCP+TLS 1.3；ntls 的 TLCP
> 模式 `mbta-ntls/1` 为存量 ALPN 随 ntls binding 维护，不列分支）。

**最终形态**：

- QUIC binding（`quic/` 包）承载两分支，凭证二选一表达：
  `TransportServerConfig.TLSCredentials` → `mbta/1`、`.GMCredentials` →
  `mbta/2`（双填/缺填构造期报错）；每 UDP 监听恒单分支（GM 是 CryptoSetup
  级开关，无法按连接选族）。
- facade：`VersionV1`（"v1"）+ `VersionQUIC`（"quic"）+ `VersionNTLS` 三版本
  常量；`WithV1`/`WithV1Credentials`（mbta/1）与 `WithQUIC`/
  `WithQUICCredentials`（mbta/2）双监听并存（不同端口）。
- **主力维护 = mbta/1、mbta/2、mbta-ntls/1**；`mbta-tls/1`（TCP+TLS 1.3）为
  保留分支（随 ntls binding 维护，回归保障）。
- profile 显式配置裁决（§7-4）不变——三分支下 profile 仍与传输密码正交，
  MUST 经 WithClientProfile/WithProfile 显式设置。

**维护层级**（后续投入基线）：主力分支的缺陷修复与性能优化优先；保留分支
只做安全修复与回归保障，不新增能力。

**前提（pollux-go 侧，唯一外部阻塞）**：fork 子树迁出独立 repo（或等价 proxy 可
解析形态）+ 模块改名 + 打 tag（机械工作，半天级；代价是 subtree pull 模式终结，
升级改手动三方 merge）。顺带修正 PATCHES.md 头部过期的 "Upstream v0.64.0"（正文
已是 v0.65.0）；#4303 上游修复落地时的冲突预案已注明，写进维护章程。

**时序**：前提落地 → mbta-go 一批完成：依赖切换（upstream require 删除）+ 包改名
+ 传输面重写 + 证书工具 + 测试矩阵 + spec/README/binding 文档 + CHANGELOG 破坏性
条目（mbta/1 除名、凭据类型更换、默认 profile 映射废止、QUIC 依赖供应链变更）。

## 8. 验收清单

实施形态说明（2026-11-24）：fork 独立模块化发布（§7 前提）**暂缓**——本仓库
先行实施，fork 经 go.mod **目录 replace**（`=> ../pollux-go/quic-go`，同级
clone 即解析）消费；发布化（独立 repo + 改名 + tag）留待 pollux-go 侧执行。
验收结果：

- [x] go.mod `replace github.com/quic-go/quic-go => ../pollux-go/quic-go`；upstream require 保留（模块图一致性），解析恒为 fork 目录
- [x] `GOWORK=off go build/vet ./...`
- [x] `GOWORK=off go test -race -count=1 ./...`
- [x] `GOWORK=off go test -race -count=1 -tags=integration ./test/ ./quic/ ./ntls/`
- [x] `make lint`（0 issues）
- [x] `go list -m github.com/quic-go/quic-go` 输出 `v0.65.0 => ../pollux-go/quic-go`
- [x] ALPN 恒 `mbta/2`（quic/transport.go `ALPNProtocol` + facade 分派注册表）
- [x] spec §0.1/§9.5 + README + AGENTS/CONTRIBUTING + CHANGELOG 破坏性条目


## 9. 回滚

单提交 revert 即回到 v0.64.0。go.work 是本地文件，不影响回滚。

## 10. 未决事项

1. ~~`mbta/2` 选 A / B / C（第 7 节）~~ **已裁决定稿（2026-11-24，§7）**：
   mbta/1 除名、QUIC 原地迁移恒 mbta/2、fork 独立模块化发布为唯一外部阻塞。
2. E2E 基准的修复归属：随本升级一起做，还是归入 P1-2（credit）的修复。
3. 是否要一个开发期检查（如 `make deps-check` 列出工作区内的目录替换），防止以后再出现本地与 CI 的栈偏差。
