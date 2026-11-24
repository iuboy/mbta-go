# 实施方案：数据模型对齐 OTLP 并跟进 OTEP（OTLP 直通）

- 状态：方案（未实施）
- 日期：2026-11-24（验证执行于 2026-11-23）
- 基线：dev @ 8cca33c
- 关联：[code-review-2026-11-23.md](./code-review-2026-11-23.md)——第六节（数据模型与 OTLP v1.11.1 的差距）、P1-4、P2-5、P2-6
- 验证方式：wire 草图用仓库同款 buf 配置（`buf.yaml`，lint STANDARD、breaking FILE）实际编译与检查；体积数据来自仓库外的探针程序；OTLP 字段清单取自 `go.opentelemetry.io/proto/otlp@v1.11.1` 的生成代码，OTEP 条目取自规范仓库原文。

## 1. 目标

1. **无损**：OTLP 能表达的内容经 MBTA 传输后能完整还原，包括接收端不认识的字段。
2. **敏捷**：OTLP / OTEP 演进时 MBTA 不改 wire。跟进动作收敛为"评估新版本，然后升级 proto 依赖"。
3. **传输职责不变**：credit、RESULT、去重、运维命令、字典压缩这些 MBTA 自己的机制全部保留。
4. **体积不劣化**。

## 2. 现状（已核实）

### 2.1 OTLP 侧

- 最新版 v1.11.1。traces、metrics、logs 为 Stable，profiles 为 Development（独立模块 `…/profiles/v1development`，v0.4.1，0.x 版本号）。
- 规范要求服务端 MUST 限制消息尺寸（含解压后）。gRPC 实现通常默认 4MiB，规范建议 64MiB。MBTA 是 16MiB 帧、8MiB 批次，更严。
- v1.9.0 起"取消属性值限制"：接收端必须接受空值、bytes、异构数组、kvlist。
- Profiles 靠 development version 标识不兼容的 schema 变更，当前为 1；中继方 MUST 保留该元数据。
- 规范仓库 `examples/` 下有 `logs.json`、`metrics.json`、`trace.json`、`events.json` 四份示例，可作金标夹具素材。

### 2.2 MBTA 侧的差距

`SignalRecord` 是一个共用大结构，靠字符串字段区分语义。相对 OTLP v1.11.1：

| OTLP 结构 | 状态 | MBTA 现状 |
|---|---|---|
| `AnyValue` 的 array、kvlist、空值 | Stable | 不支持；proto codec 把切片、map 静默转成字符串（审查 P2-5） |
| `LogRecord.event_name` | Stable（v1.6.0 起） | 无 |
| `Resource.entity_refs`；一批内多个 Resource | Development（v1.6.0 起） | 无；Resource 是批次级单例 |
| `HistogramDataPoint`（显式桶） | Stable | 无 |
| `SummaryDataPoint.quantile_values` | Stable | 无 |
| Span 的 events / links；数据点的 exemplars、flags | Stable | 无 |
| `ExponentialHistogramDataPoint` 的 zero_count 等 | Stable | 部分 |
| trace_id / span_id | Stable，bytes | 32 / 16 字符的 hex 字符串 |
| Profiles | Development | 不透明的自定义载荷 |

### 2.3 下游现状

审读时（2026-11-23）三个下游仓库的 dev 工作区：

- `mebsuta`（`mbta/handler.go`）与 `wasat-dns`（`internal/core/logx/mbta.go`）：只发日志，slog 记录转 `SignalRecord`。
- `mebsuta-forwarder`：在 agent 端（`internal/agent/sender/convert.go`）、服务端（`source/agent.go`）、sink 端（`sink/mbta.go`）共三处转换 `SignalRecord`，gauge / counter / log / span / histogram / summary 都在用。它靠三套约定硬撑模型表达不了的内容：
  - Resource 与 Source 以 `resource.*`、`source.*` 前缀隧道进 attributes；
  - 显式桶直方图展平成 `MetricFields["le_<bound>"]`；
  - summary 分位展平成 `MetricFields["q<q>"]`。
- 三个下游都没有使用 `ExpHistogram`。

## 3. 方案比较与选择

| | 做法 | 优点 | 代价 |
|---|---|---|---|
| 一 补字段 | 在 `SignalRecord` 上补齐缺的结构 | 增量改；下游 API 不变 | 仍是平行模型，每次 OTLP 变更要镜像一遍；CBOR 的 wire 仍由 Go 结构体决定；做不到无损 |
| 二 OTLP 直通 | `Batch.payload` 直接承载 OTLP 的 Data 消息 | 构造上无损；跟进 OTEP 就是升 proto 依赖；非 Go agent 直接用各自语言的 OTLP proto；删掉 signal.proto 与 codec 注册表 | 对三个下游都是破坏性变更 |
| 三 双轨 | 保留 `SignalBatch`，另加 OTLP 能力 | 可平滑迁移 | 两套模型长期并存 |

**选择方案二。** 理由：项目的默认策略就是破坏性变更、无兼容要求；下游的隧道与展平约定说明平行模型已经在持续付成本；forwarder 本来就有 OTLP 接入路径（`source/otlp_proto.go`），直通后两条路合成一条。

如果暂时不做直通，第 10 节给出最小补丁。

## 4. 设计

### 4.1 wire

对 `proto/control.proto` 的改动（删除 `import "signal.proto"`，删除文件 `proto/signal.proto`）：

```protobuf
enum SignalKind {
  SIGNAL_KIND_UNSPECIFIED = 0;
  SIGNAL_KIND_LOGS = 1;     // payload = opentelemetry.proto.logs.v1.LogsData
  SIGNAL_KIND_METRICS = 2;  // payload = opentelemetry.proto.metrics.v1.MetricsData
  SIGNAL_KIND_TRACES = 3;   // payload = opentelemetry.proto.trace.v1.TracesData
  SIGNAL_KIND_PROFILES = 4; // payload = opentelemetry.proto.profiles.v1development.ProfilesData（Development）
}

enum PayloadEncoding {
  PAYLOAD_ENCODING_UNSPECIFIED = 0;
  PAYLOAD_ENCODING_OTLP_PROTOBUF = 1;
}

message Batch {
  reserved 3, 4;  // 3 = trace，4 = events_count；字段号不复用（spec §12.2）
  reserved "trace", "events_count";
  uint64 seq = 1;
  string correlation = 2;
  bytes payload = 5;
  SignalKind kind = 6;
  PayloadEncoding encoding = 7;
  uint32 signal_count = 8;
  uint32 profiles_dev_version = 9;
}
```

这份草图已验证：

- `buf build` 通过，`buf lint` 0 issues。
- 以 dev @ 8cca33c 的 proto 为基线，`buf breaking` 按仓库的 FILE 规则报出且只报出三项：`signal.proto` 被删除、`Batch.trace`（字段 3）被删除、`Batch.events_count`（字段 4）被删除。
- `buf generate` 产出的 Go 代码可编译，`Batch` round-trip 正常。
- 新接收端解码旧编码的 `Batch` 不报错，`kind` / `encoding` 为零值，保留字段进入 unknown——正是期望的 fail-closed 行为。

字段语义：

| 字段 | 规则 |
|---|---|
| `seq` | 不变：与 `Envelope.seq` 一致，从 1 起 |
| `correlation` | 不变：可选，RESULT 原样回显 |
| `kind` | 必填。零值或未注册值 = `batch_invalid` |
| `encoding` | 必填。零值或未注册值 = `batch_invalid`。已规格化，首版只有 OTLP protobuf 一个值 |
| `signal_count` | payload 内的记录 / 数据点 / Span / Profile 条数，发送端自报。服务端解码后与实际条数比对，不一致 = `batch_invalid` |
| `profiles_dev_version` | `kind = PROFILES` 时 MUST 大于 0，其他 kind MUST 为 0。中继 MUST 原样保留 |
| `payload` | 由 `kind` 决定的 OTLP Data 消息，protobuf 编码 |

为什么不用字段号 3、4：spec §12.2 规定字段号只加不复用，即使这次是破坏性重构也遵守。

Envelope、帧格式、credit、RESULT、DGRAM 都不变。DGRAM 承载同样的 `Batch`。

### 4.2 Go 类型与依赖

| kind | Go 类型 | import |
|---|---|---|
| LOGS | `LogsData` | `go.opentelemetry.io/proto/slim/otlp/logs/v1` |
| METRICS | `MetricsData` | `go.opentelemetry.io/proto/slim/otlp/metrics/v1` |
| TRACES | `TracesData` | `go.opentelemetry.io/proto/slim/otlp/trace/v1` |
| PROFILES | `ProfilesData` | `go.opentelemetry.io/proto/slim/otlp/profiles/v1development` |

用 **slim** 模块（v1.11.1；profiles 为 v0.4.1）。slim 只要求 go 1.26.0 与 protobuf-go v1.36.12，与 go.mod 现状兼容。标准模块会把 grpc 与 grpc-gateway 带进 go.mod。forwarder 也是因此选的 slim。

四个包的包名都是 `v1`（profiles 是 `v1development`），import 时需要别名。

### 4.3 Profiles

OTLP 规范对 Profiles 的要求适用于 MBTA 这个中继：

- development version 是正整数，每个不兼容的 schema 变更加一，当前为 1。
- 中继方 MUST 保留该元数据。

MBTA 比 OTLP 传输更严格：字段总是显式携带。从 OTLP 接入时，发送端省略了版本号的（规范允许 v1 省略）由接入方填 1。

Profiles 仍是 Development，schema 还会变。首版只做"带版本号的透传"：MBTA 校验它能解码、条数不超限，不对其内容做语义校验。

### 4.4 尺寸与切分

发送端必须保证单个 `Batch` 解压后不超过协商的 `limits.max_batch_bytes`（默认 8MiB），整帧不超过 16MiB。OTLP 请求是分组与记录的并集，沿 `ResourceX` → `ScopeX` → 记录的边界切分不丢语义。

从 OTLP 接入时注意：OTLP 侧的单请求上限可能是 4MiB 或 64MiB，落到 MBTA 要按 8MiB 重切。

### 4.5 校验策略

payload 不再是"MBTA 自己定义的数据"，校验从"字符串规则"改为"结构上限"。

| 规则 | 现状 | 目标 |
|---|---|---|
| 帧、解压、批次尺寸上限 | 16MiB / 8MiB / `max_batch_bytes` | 保留 |
| 每批条数上限 | `events_count ≤ 10000`（自报值） | 按实际解码条数计；`signal_count` 与实际不一致 = `batch_invalid` |
| 每记录属性条数、键长 | ≤ 128、≤ 256 字节、键不含控制字符 | 保留条数与键长上限；不再限制属性值的类型（OTLP v1.9.0 的要求） |
| 嵌套深度 | CBOR 有 16 层上限，proto 没有 | 解码时显式设置 `RecursionLimit`（protobuf-go 默认 10000） |
| trace id | 32 / 16 字符小写 hex，非全零 | 不再校验字符串；id 非空时长度须为 16 / 8 字节 |
| payload 内字符串的控制字符 | 拒绝 | 不校验。服务端日志打印 payload 内容时须过 `SanitizeForLog` |
| 未知字段 | — | 保留（protobuf-go 默认 `DiscardUnknown = false`），Raw 交付的是原始字节 |
| agent_id、HELLO meta | 长度与控制字符校验 | 保留，不变 |

`Raw = true` 的 sink 收到的仍是未经改动的原始字节。服务端对 Raw 路径同样先解码执行限流，因为解码是执行条数与属性上限的前提。

### 4.6 API 草图

```go
// core/otlp.go（新增）
type SignalKind = corepb.SignalKind
type PayloadEncoding = corepb.PayloadEncoding

// KindOf 返回 OTLP Data 消息对应的 SignalKind；不可承载的类型返回 false。
func KindOf(m proto.Message) (SignalKind, bool)

// DecodePayload 按 kind 解码 payload 并执行结构上限校验。
func DecodePayload(kind SignalKind, encoding PayloadEncoding, devVersion uint32, payload []byte, limit PayloadLimits) (proto.Message, error)

// 客户端（facade 与 v1 / ntls 三个入口对称）
func (c *Client) Send(ctx context.Context, payload proto.Message, opts ...core.SendOption) (uint64, error)
// 便捷函数：SendLogs / SendMetrics / SendTraces / SendProfiles

// sink
type BatchEvent struct {
	Agent string
	Meta  BatchMeta // Seq / Correlation / Kind / SignalCount / ProfilesDevVersion / ReceivedAt
	Raw   []byte    // SinkOptions.Raw = true 时：原始 OTLP protobuf 字节
	// 以下与 Kind 对应者非 nil，其余为 nil
	Logs     *logspb.LogsData
	Metrics  *metricspb.MetricsData
	Traces   *tracepb.TracesData
	Profiles *profilespb.ProfilesData
}
```

同时新增 `core.WithCorrelation(id string)`，修掉审查的 P1-4。

### 4.7 能力注册表

注册表是 append-only，按生命周期处理：

- `trace_context` → deprecated。OTLP 记录自带 trace 上下文，`Batch.trace` 与 `WithTraceContext` 删除。
- `cbor` → deprecated。只剩一种 payload 编码。
- `control.proto` 里的 `Codec` 枚举 → deprecated，编号保留不复用。
- 新增 `profiles`。Development 信号的开关，默认不在 `DefaultServerPolicy` 中。

### 4.8 删除清单

- `proto/signal.proto`、`corepb/signal.pb.go`（`buf generate` 不会删除已移除文件的生成物，需手动删）。
- `core/signal.go`、`core/codec.go`、`core/codec_proto.go`、`core/codec_cbor.go` 及其测试。
- `core/validation.go` 里针对 `SignalRecord` 的部分：`ValidateBatchTraceContext`、`validateHexID` 的 signal 用法、`validateTextField` 等。保留 agent_id、地址、`SanitizeForLog`。
- `core/send_option.go` 的 `WithTraceContext`；`core/policy.go` 的 `CodecFor`。
- `core/deduper.go` 的说明改为以 (agent, correlation) 为键，或强制 correlation 全局唯一。

### 4.9 体积（实测）

探针：同样的日志记录（5 个字符串属性、约 100 字节 body、3 个 Resource 属性、逐记录不同的 trace id），两种编码各成一个批次。压缩用协议实际使用的 zstd（SpeedDefault），另附 flate 作对照。

| 记录数 | MBTA 原始 | OTLP 原始 | 差异 | MBTA zstd | OTLP zstd | 差异 |
|---|---|---|---|---|---|---|
| 1 | 428 | 403 | −5.8% | 376 | 371 | −1.3% |
| 10 | 3371 | 3067 | −9.0% | 735 | 721 | −1.9% |
| 100 | 32801 | 29709 | −9.4% | 3725 | 3488 | −6.4% |
| 1000 | 327101 | 296109 | −9.5% | 36251 | 31996 | −11.7% |

单位为字节。直通后体积更小。

**这份结果的适用范围**：只有日志，只有一种合成内容，单机。metrics 与 traces 没有测。实施时按同样的方法各补一组。

一个需要注意的假象：若所有记录共用同一个 trace id，MBTA 的 hex 字符串会压缩得极好，结果反转成 OTLP 更大。测体积必须用逐记录不同的 id。

### 4.10 spec 修订清单

| spec 位置 | 改动 |
|---|---|
| §1.2 帧表、§4.3 | BATCH / DGRAM 载荷改为新 `Batch`；字段表按第 4.1 节重写 |
| §4.5 校验次序 | `events_count`、trace 校验两步替换为第 4.5 节的规则 |
| §8.2 能力表 | `trace_context`、`cbor` 标 deprecated；新增 `profiles` |
| §8.4 codec 与压缩 | 删除 codec 协商段，保留压缩段 |
| §11.3 输入校验 | 删除 signal 字段规则，保留 agent_id 与 HELLO meta |
| §12.6 conformance 清单 | 新增按 kind 的断言（见第 9 节） |
| 附录 B | 从"映射简表"改为规范性声明：payload 就是 OTLP Data 消息，不存在映射；并写明 OTLP schema 的权威是 opentelemetry-proto 的对应版本 |

## 5. OTEP 跟踪机制

直通之后，MBTA 跟踪 OTLP 的地方只有一处：go.mod 里的 proto 版本。配三样东西：

**跟踪矩阵**（已建：[docs/otlp-tracking.md](./otlp-tracking.md)，2026-11-24 落地，含金标夹具索引）：

| OTEP | 落地形态 | 状态 | 对 MBTA 的影响 |
|---|---|---|---|
| 4485 属性支持复杂值；0178 AnyValue 映射 | 复用 `AnyValue`（数组、kvlist、空值） | Stable | 无 |
| 0113 Exemplars；0149 指数直方图 | 数据点字段 | Stable | 无 |
| 265 Event 愿景；4430 Span Event API 弃用计划 | `LogRecord.event_name` | Stable（v1.6.0 起） | 无 |
| 256 / 264 / 4665 Entities 数据模型 | `Resource.entity_refs` | Development（v1.6.0 起） | 无 |
| 212 / 239 Profiling 愿景与数据格式；4719 Process Context；4947 Thread Context | `v1development` 模块；`ProcessContext`（v1.11.0 起） | Development | 要带 development version |
| Profiles 引用式属性 | `string_value_strindex`、`key_strindex` | Alpha，仅 Profiling（v1.10.0 起） | 规范要求：出现在其他信号里按缺失处理，不报错 |
| 5233 Span type | 尚未进入 v1.11.1 | — | 落地后自动透传 |
| 4931 Context-scoped attributes | 尚未进入 v1.11.1 | — | 暂无 wire 影响 |

**检查目标**：`make otlp-check`（已落地 Makefile 目标）。

**升级规则**：新版本发布后，逐条看新增的 `[Since vX]` 字段。直通类不需要动作。只有改变 MBTA 语义的才动代码，例如新的 development version 元数据、新的尺寸建议、新增的顶层 Data 消息。

**金标夹具**：已落地（`core/otlp_golden_test.go` 七条，索引见 otlp-tracking.md）。

## 6. 分阶段实施

| 阶段 | 内容 | 规模 | 依赖 |
|---|---|---|---|
| 0 规格 | 选定方案；按第 4.10 节修订 spec；建 `docs/otlp-tracking.md` | 小 | — |
| 1 wire 与 core | proto 改造并重生成；`core/otlp.go`；删除旧模型与 codec；校验策略改写 | 中 | 0 |
| 2 协议层 | 客户端按 kind 封装；服务端按 kind 解码与限流；`BatchEvent` 类型化；`WithCorrelation` | 中 | 1 |
| 3 binding 与 facade | 对称透出新 API；更新 `examples/` 与 README | 小 | 2 |
| 4 下游迁移 | 第 7 节 | 大，主要在 forwarder | 3 |
| 5 测试 | conformance 按 kind；金标夹具；fuzz | 中 | 与 2、3 同步 |
| 6 发布 | CHANGELOG 破坏性变更清单；递增 patch | 小 | 4、5 |

阶段 1 的操作顺序：

1. 按第 4.1 节改 `proto/control.proto`，删除 `proto/signal.proto`。
2. `make proto && make proto-lint`，然后 `buf breaking --against '.git#branch=dev'`，预期恰好是第 4.1 节的三项。不要用 `make proto-breaking` 判断本次变更：它默认对着 main 比，而 main 停在 r3 重构之前（c25ea99，2026-07-29），未改动的仓库跑它就有 35 行输出，本次的三项会淹没在里面。
3. 手动删除 `corepb/signal.pb.go`。
4. `go get go.opentelemetry.io/proto/slim/otlp@v1.11.1 go.opentelemetry.io/proto/slim/otlp/profiles/v1development@v0.4.1`。
5. 新增 `core/otlp.go`；按第 4.8 节删除旧文件；更新 `core/doc.go` 的包索引。

## 7. 下游迁移

- **`mebsuta`、`wasat-dns`**：slog 记录改成构造 `LogsData`（一个 `ResourceLogs` + 一个 `ScopeLogs` + 若干 `LogRecord`）。两边都是单文件改动。
- **`mebsuta-forwarder`**：
  - agent 端（`sender/convert.go`）：`AgentEvent` 直接构造 `LogsData` / `MetricsData` / `TracesData`，每种 Resource 一组 `ResourceX`。
  - 服务端（`source/agent.go`）：解码得到的 OTLP 消息走 `source/otlp_proto.go` 已有的映射进入内部事件模型，两条接入路径合一。
  - sink 端（`sink/mbta.go`、`sink/metric_expand.go`）：构造 OTLP 消息，显式桶直方图与 summary 用原生结构。
  - 三套隧道与展平约定全部删除。

forwarder 的 `otlp_proto.go` 目前把属性值渲染成字符串入库，这是它自己的设计，直通不强制改变。

## 8. 风险与决策点（2026-11-24 三项已裁决，批次 1 已实施）

**裁决记录（按建议实施）**：

1. **EventID 去处 → 约定属性 `event_id`（保留键）**。依据：forwarder 的
   PG/Greptime/Doris 存储层以 EventID 为行级幂等键（UNIQUE (event_id,
   created_at)），丢弃即破坏重放幂等。规则：校验不要求该属性存在；下游幂等键 =
   attributes["event_id"]，缺失由最终 sink 自生成；约定已随批次 2 落入 spec
   附录 B.1。下游迁移：forwarder 三处读写改属性读写，存储 schema 不动。
2. **日志/指标 tracestate → 约定属性 `w3c.tracestate`**（span 原生字段不动）。
   依据：三个下游今日均未设置 TraceState，迁移成本为零；OTLP 只有 Span 有该
   字段。将来 OTLP 推广到日志信号时升 proto 依赖即自动获得。
3. **采用直通，分两批**：批次 1（已实施，纯加法共存，reserved 10/11 预登记）→
   批次 2（**已实施**，2026-11-24：旧模型删除，`signal.proto`/`signal.pb.go` 删除，
   Batch reserved 3/4 与 "trace"/"events_count"，空壳 `Codec` 枚举删除；
   spec §4.3/§4.3a/§8.2/§8.4/§10.2/§11.3/附录 B 同步修订）。三下游无需同步发版。

**遗留开放点（批次 2 前须收敛）**：

1. **日志注入的防线外移。** payload 里的字符串不再由 MBTA 过滤，责任落到打印
   这些字符串的下游。
2. **Profiles 仍在 Development。** 批次 1 只透传（条数 + dev version 校验），
   等 Stable 再决定是否暴露类型化语义。
3. **是否放构造 helper**（把若干日志记录包成 LogsData）。批次 1 未放——下游
   各自构造即可，需要时再加。
4. **接入网关的语义落差。** OTLP 没有流控与逐批确认；桥接组件要自己处理 credit
   等待与 released 重投。服务端容量拒绝已改背压（P1-2 修复）；客户端
   SendBatch/SendOTLP 额度耗尽仍直接报错，考虑后续提供阻塞等待选项。

## 9. 验收标准

1. `examples/` 的四份官方示例转成 protobuf 后经 MBTA 端到端传输，Raw sink 收到的字节与发送端逐字节一致。
2. 带未知字段的 payload，Raw sink 收到的字节仍包含这些字段。
3. 每个 `[Since vX]` 字段至少有一条金标夹具通过。
4. 限流：超限 payload 被拒且错误码正确（✅ `TestDecodePayload_Rejects`）；`DecodePayload` 的 fuzz 靶已落地（`FuzzDecodePayload`），24h soak 待执行：`go test -run '^$' -fuzz FuzzDecodePayload -fuzztime=24h ./core/`（30s 冒烟已过，331 万次执行零 crash）。
5. 现有 credit、RESULT、去重、CLOSE 的 conformance 断言在新模型下全部保留并通过。
6. 三个下游迁移后各自测试通过。
7. 日志、metrics、traces 三类内容各测一组体积，均不劣于现状。

conformance 新增断言（对应 spec §12.6）：

- 每个 kind 的 happy path 与 Raw 字节一致。
- `kind`、`encoding` 零值与未注册值 → `batch_invalid`。
- `signal_count` 与实际条数不一致 → `batch_invalid`。
- `kind = PROFILES` 且 `profiles_dev_version = 0` → `batch_invalid`。
- 条数、属性条数、嵌套深度超限 → `batch_invalid`；尺寸超限 → `batch_too_large`。
- 空值、bytes、异构数组、kvlist 属性 → 接受。
- 非 Profiling 信号里出现 `strindex` → 按缺失处理，接受。

## 10. 备选：最小补丁（暂不直通时）

如果决定推迟直通，先做下面四件事止住当前的类型丢失：

1. `AnyValue` 增加 array 与 kvlist；`anyToProtoValue` 对不支持的类型返回错误，不再静默转字符串。
2. 增加显式桶直方图与 summary 分位的原生消息，放宽"histogram 必须带 ExpHistogram"的校验。
3. `LogRecord` 对应的结构增加 `event_name`。
4. `signal_type`、`status_code`、`kind`、`temporality` 改成整数枚举。

这四项做完，平行模型的维护成本问题依旧存在，直通仍然是建议的终态。
