# OTLP 上游跟踪矩阵（直通模型）

MBTA 承载 OTLP 用直通模型（spec §4.3a）：`Batch.payload` 即 OTLP Data 消息的
protobuf 编码，schema 权威 = 上游 `go.opentelemetry.io/proto`。因此 OTLP/OTEP
演进时 MBTA 唯一的跟踪面是 **go.mod 里的 proto 模块版本**。本文是该跟踪面的
登记簿：记录当前基线、已知 OTEP 对 wire 的影响、升级规则与金标夹具索引。

当前基线（批次 1 选定，2026-11-24）：

- `go.opentelemetry.io/proto/slim/otlp v1.11.1`（logs/metrics/trace/resource/common）
- `go.opentelemetry.io/proto/slim/otlp/profiles/v1development v0.4.1`（Profiles
  Development 信号；`Batch.profiles_dev_version` 恒 `core.CurrentProfilesDevVersion = 1`）

## OTEP 矩阵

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

## 巡检与升级

- **检查目标**：`make otlp-check`——`go list -m -u` 查两个 OTLP 模块的新版本。
- **升级规则**：新版本发布后逐条看新增的 `[Since vX]` 字段。直通类不需要动作；
  只有改变 MBTA 语义的才动代码——例如新的 development version 元数据（更新
  `core.CurrentProfilesDevVersion` 与 `profiles` 能力面）、新的尺寸建议、新增的
  顶层 Data 消息（扩 `core/otlp.go` 的 kind 注册表，append-only）。
- **24h soak**：`go test -run '^$' -fuzz FuzzDecodePayload -fuzztime=24h ./core/`
  （验收标准 §9-4；日常冒烟用 `-fuzztime=30s`）。

## 金标夹具索引

「每个 `[Since vX]` 字段至少一条，防止校验逻辑误拒新字段」——夹具全部位于
`core/otlp_golden_test.go`，上游升级后先跑 `go test -run TestGolden ./core/`：

| 矩阵行 | 夹具 |
|---|---|
| 4485/0178 复杂属性值（异构数组、kvlist、bytes、空值） | `TestGolden_ComplexAttributeValues` |
| 0113/0149 Exemplars + 指数直方图 | `TestGolden_ExemplarsAndExpHistogram` |
| 265/4430 `LogRecord.event_name` | `TestGolden_LogRecordEventName` |
| 256/264/4665 `Resource.entity_refs` | `TestGolden_ResourceEntityRefs` |
| 212/239 Profiles development version | `TestGolden_ProfilesDevVersion` |
| 引用式属性越界出现（容忍路径） | `TestGolden_StrindexInOtherSignalsTolerated` |
| 对照基线（Traces 最小 Span） | `TestGolden_TracesRoundTrip` |
