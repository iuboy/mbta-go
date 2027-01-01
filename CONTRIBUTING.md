# Contributing to MBTA-Go

感谢参与 MBTA-Go 开发！本文档涵盖开发流程、测试约定与代码质量要求。
AI 编码代理（Codex/Cursor/Claude Code 等）的项目约定见 [AGENTS.md](./AGENTS.md)，
提示词面的编写规则见 [docs/prompt-engineering.md](./docs/prompt-engineering.md)。

## 开发环境

**前置：同级目录须有 `pollux-go` clone**（QUIC binding 构建前提）：

```bash
git clone git@github.com:iuboy/pollux-go.git ../pollux-go
```

> CI 同此前提：全部 Go job 以 `actions/checkout` 将 pollux-go 放置到
> `../pollux-go`（GitHub 公开仓库，CI 默认 GITHUB_TOKEN 即可检出）。

`go.mod` 有两条国密相关的解析规则：

1. `require github.com/iuboy/pollux-go`（SM2/SM3/SM4/TLCP）——发布版可从 proxy
   解析，纯 core/ntls 场景没有本地检出也能构建；
2. `replace github.com/quic-go/quic-go => ../pollux-go/quic-go`——QUIC binding
   （mbta/2，RFC 8998）引用 pollux-go 仓库内的 quic-go fork 子树（上游没有公开
   的 TLS 注入点，见 docs/plan-quic-upgrade.md §7）。这是**目录 replace**，路径
   相对本 go.mod——没有同级 clone 时 `quic/` 包无法构建（CI 须先 checkout
   pollux-go）。

联调本地修改过的 pollux-go 时，在仓库根自建 `go.work`（已在 `.gitignore` 中，
不提交）：

```
go 1.27.5

use .

replace github.com/iuboy/pollux-go => ../pollux-go
```

**不要**写成 `use (. ../pollux-go)`：pollux-go 的 go.mod 有一条指向其内部子树
的 quic-go replace，`use` 进工作区会让它生效，与本项目 go.mod 的目录 replace
叠加后解析不一致。上面的 `use .` + `replace` 形态让 pollux-go 的本地改动生效、
quic-go fork 仍由本项目 go.mod 的目录 replace 解析（两形态结果一致）。

## 常用命令

```bash
make help           # 列出所有目标
make test           # 单元 + conformance（-race -cover，无需证书/端口）
go test ./internal/conformance/  # 仅 conformance（FakeTransport 协议验证）
make test-int       # 集成 / e2e（需要证书 + 端口）
make test-all       # 全量测试（含集成）
make lint           # golangci-lint（CI 经 golangci-lint-action@v9 执行）
make vet            # go vet
make gen-certs      # 生成 v1/ntls 两套测试证书（见下节）
make proto          # 从 .proto 重新生成 corepb/
make proto-lint     # lint .proto
make proto-breaking # 检测 vs main 的 wire 不兼容变更
make cover          # HTML 覆盖率报告
```

## 测试约定

### Build tags

- **默认**（无 tag）：`go test ./...` 只跑单元 + conformance，不需要证书/端口。
- **`integration` tag**：集成 / e2e 测试，需要 TLS/TLCP 证书 + 可用端口。
  ```bash
  go test -tags integration ./...
  ```
- **`stress` tag**：大规模压测（`core/perf_scale_test.go`），默认不跑以免拖慢 CI。

### 证书生成

集成测试需要 TLS / TLCP 证书。证书**不入库**（防止私钥泄露），一条命令生成两套：

```bash
make gen-certs   # = bash test/data/certificates/gen_certs.sh + go run test/data/ntls/gen_certs.go
```

生成位置：v1（QUIC + TLS 1.3）证书在 `test/data/certificates/`，ntls（TLCP）SM2 双证书
在 `test/data/ntls/`——两处均已 `.gitignore` 忽略。

### 测试同步原则

- **避免固定 `time.Sleep`** 当同步原语——用 channel / `eventually` 轮询模式
  （参考 `test/integration_test.go` 的 `waitCount`/`waitAddr`）。
- **race 检测**：并发相关改动必须 `go test -race ./...` 通过。

## 代码质量

提交前确保：

```bash
gofmt -l .          # 无输出
go vet ./...        # 无报错
make lint           # golangci-lint 通过
make proto-lint     # proto lint 通过
go mod tidy         # go.mod / go.sum 干净
git diff --exit-code go.mod go.sum
```

## Protobuf 改动

`corepb/*.pb.go` 是生成文件（`DO NOT EDIT`）。改 `.proto` 后：

```bash
make proto          # 重新生成
git diff corepb/    # 确认生成内容
```

CI 会跑 `buf breaking` 报告 wire 不兼容变更——本项目**默认允许破坏性变更、
无兼容要求**（见下），该检查是知情门禁而非阻断门禁：看报告确认破坏面是
有意识的决策即可合入，破坏性内容写入 CHANGELOG「破坏性变更」小节。

## 版本与破坏性策略

自 r3 协议重写起（2026-11-07），库版本自 `v0.1.0-0` 重新起算（旧世系
v0.1.0–v0.7.0 标签已移除，CHANGELOG 保留历史条目）：

- 版本号恒为 `v0.1.<patch>-<rev>`，只有 patch 与 rev 递增。
- **默认进行破坏性变更，无兼容要求**：除非维护者明确要求保持兼容，API/
  proto/wire 破坏性调整不做兼容别名、不做迁移期、不升 minor——调用方随
  版本更新同步修正。
- 分支与发版流程（2027-01-01 起）：日常开发只在 `dev` 分支提交并推送——dev
  是唯一开发线，push 触发全量 CI/CD（build/fmt/lint/test/proto/vuln/
  integration）作为检查线。通过后：CHANGELOG 定版（patch 递增、rev 复位 0；
  同 patch 热修递增 rev）→ 在 dev 定版 commit 上打 `v0.1.x-<rev>` 标签并
  推送 → 标签触发的 CI 全绿后 release job 出 Release → `git merge
  --ff-only dev` 合并到 `main`。`main` 只快进到已通过 CI 的 commit（发布
  快照线，无独立开发）；`dev` 是完整开发分支，永不删除、永不重置。
- 定版格式：CHANGELOG 的「Unreleased」节定版时标题改为 `## [v0.1.x-<rev>] -
  日期`——CI release job 校验标签与定版节一致，未定版直接打标签会失败。
  热修走同一流程（dev 上修复、rev 递增）；仅当需从已发布点紧急修复且 dev
  已大幅前进时，才从 tag 拉 fix 分支修复后并回 dev。
- 目标版本号已被占用即视为重复：rev 向后延续至下一个未占用值
  （`v0.1.2-x` → `v0.1.2-x+1` …），已发布版本号永不重用或覆盖。

## Commit 规范

使用[约定式提交](https://www.conventionalcommits.org/)前缀：

- `feat:` 新功能
- `fix:` bug 修复
- `refactor:` 重构（无行为变化）
- `test:` 测试
- `docs:` 文档
- `chore:` 杂项 / 依赖

破坏性协议改动加 `!` 后缀（如 `feat!: ...`）。

## 安全报告

发现安全漏洞请**不要**开 public issue——私信维护者。
