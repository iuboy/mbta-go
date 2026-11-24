# MBTA-Go

MBTA (Mebsuta Binary Transport Agent) — 高性能二进制日志传输协议库（r3 协议）。

## 协议版本

| 传输 | ALPN | 传输层密码 | 维护层级 |
| --- | --- | --- | --- |
| quic | `mbta/2` | RFC 8998 国密（SM2/SM4-GCM/SM3） | **主力** |
| quic | `mbta/1` | TLS 1.3（X25519/AES-GCM/SHA256，可 mTLS） | **主力** |
| ntls | `mbta-ntls/1` | TLCP 国密（GB/T 38636，双 SM2 证书） | **主力** |
| ntls | `mbta-tls/1` | TLS 1.3 | 保留分支 |

> 三个加密学版本分支并存（非兼容结构，是面向不同密码学部署的分支面）。应用层
> 密码 profile（intl/gm）与传输层正交，**MUST 显式配置**
> （`WithClientProfile`/`WithProfile`）。

> 协议完整规格见 [docs/mbta-core-spec.md](./docs/mbta-core-spec.md)（r3）。
> QUIC binding 的 quic-go fork 解析依赖同级目录的 pollux-go clone（go.mod 目录
> replace），见 [CONTRIBUTING.md](./CONTRIBUTING.md) 开发环境一节。
>
> **本地开发 / 源码构建说明**：ntls（TCP + TLCP）绑定依赖私有库
> `github.com/iuboy/pollux-go`（提供 SM2/SM3/SM4/TLCP 实现），该依赖通过
> [Go workspace](https://go.dev/ref/mod#workspaces)（`go.work`）引入。
> 从源码构建或运行测试前，将 `pollux-go` clone 到与本项目同级目录。
> 仅 `go get` 外部依赖使用 v1（QUIC + TLS 1.3，intl profile）无需 pollux-go。

## 安装

```bash
go get github.com/iuboy/mbta-go
```

## 快速开始

### Dial 一行连接

```go
client, err := mbta.Dial(ctx, "localhost:7400", "my-agent", "secret-token",
    mbta.WithVersion(mbta.VersionQUIC), // mbta/2（RFC 8998 国密传输；默认）
    mbta.WithQUICCredentials(quic.ClientCredentials{
        CAFile:     "ca.pem",       // SM2 CA 证书
        ServerName: "mbta-server",
    }),
    mbta.WithClientProfile(corepb.Profile_PROFILE_GM),
)
if err != nil {
    log.Fatal(err)
}
defer client.Close()

// 注册 RESULT 回调（accepted/durable/rejected/released）
client.SetResultHandler(func(seq uint64, level string, code uint32, correlation string) {
    if level == "durable" {
        // 批次已持久化
    }
})

// client 已就绪，直接发送 OTLP 日志；返回连接级序号
seq, err := client.SendLogs(ctx, &logspb.LogsData{
    ResourceLogs: []*logspb.ResourceLogs{{
        ScopeLogs: []*logspb.ScopeLogs{{
            LogRecords: []*logspb.LogRecord{{
                TimeUnixNano:   uint64(time.Now().UnixNano()),
                SeverityText:   "INFO",
                Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "hello world"}},
            }},
        }},
    }},
})
```

### 手动创建客户端

```go
client, err := mbta.NewClient(
    mbta.WithServer("localhost:7400"),
    mbta.WithAgent("my-agent", "secret-token"),
    mbta.WithVersion(mbta.VersionQUIC),
    mbta.WithQUICCredentials(quic.ClientCredentials{
        CAFile:     "ca.pem",
        ServerName: "mbta-server",
    }),
    mbta.WithClientProfile(corepb.Profile_PROFILE_GM),
)
if err != nil {
    log.Fatal(err)
}
defer client.Close()

if err := client.Connect(ctx); err != nil {
    log.Fatal(err)
}

seq, err := client.SendLogs(ctx, batch)
```

> 批次负载为 **OTLP Data 消息直通**（`SendLogs`/`SendMetrics`/`SendTraces`/`SendProfiles`
> 或任意 OTLP 消息的 `SendOTLP`），schema 权威 =
> [`go.opentelemetry.io/proto/otlp`](https://pkg.go.dev/go.opentelemetry.io/proto/otlp)
> 对应类型；OTLP/OTEP 演进时 MBTA wire 不变。

### 服务端

```go
server, err := mbta.NewServer(
    mbta.WithQUIC(quic.TransportServerConfig{ // mbta/2 分支
        Address: "0.0.0.0:7400",
        GMCredentials: &quic.GMServerCredentials{
            CertFile: "server.pem", // SM2 证书（RFC 8998）
            KeyFile:  "server.key",
        },
    }),
    mbta.WithProfile(corepb.Profile_PROFILE_GM),
    // mbta/1 分支并行监听（另一端口）：WithV1(quic.TransportServerConfig{
    //     Address: "0.0.0.0:7401",
    //     TLSCredentials: &quic.TLSServerCredentials{CertFile: "tls.pem", KeyFile: "tls.key"},
    // })
    // 注册式 sink：供给偏好（Raw/Durable/Async）静态声明
    mbta.WithSink(core.SinkOptions{Durable: true},
        func(ctx context.Context, ev core.BatchEvent, done func(core.Outcome)) {
            // ev.Logs/ev.Metrics/ev.Traces/ev.Profiles（按 kind 解码的 OTLP Data）
            // 或 ev.Raw（原始 OTLP payload 字节，中继形态）
            if err := persist(ctx, ev.Logs); err != nil {
                done(core.Outcome{Level: core.OutcomeRejected, Code: core.CodeInternal})
                return
            }
            done(core.Outcome{Level: core.OutcomeDurable}) // 触发 RESULT(durable) + CREDIT 返还
        }),
    // Policy 可选：省略时按版本取默认（v1=intl、ntls=gm）
    mbta.WithAuth(core.NewStaticTokenValidator(map[string]string{
        "secret-token": "my-agent",
    })),
)
```

## RESULT 回调

服务端对每个批次发送 RESULT 帧（四级反馈，AMQP settlement 语义）：

```go
client.SetResultHandler(func(seq uint64, level string, code uint32, correlation string) {
    switch level {
    case "durable":   // 持久化完成（终态；额度已经 CREDIT 返还）
    case "accepted":  // 已入服务端内存队列（durable 模式下为中间态）
    case "rejected":  // 终态拒绝（code 指明原因，不可重投）
    case "released":  // 未处理可重投（服务端压力大/排空放弃；重投需用新 seq）
    }
})
```

## 错误码参考

wire 上只传数字（`Result.code`），注册表 append-only：

| 范围 | 类别 | 示例常量 |
| ---- | ---- | -------- |
| 0    | 成功 | `CodeOK` |
| 1x   | 握手 | `CodeAuthFailed` / `CodeUnsupportedProfile` |
| 2x   | 数据 | `CodeBatchTooLarge` / `CodeEnvelopeOpenFail` / `CodeWindowExceeded` |
| 3x   | 会话 | `CodeServerDraining` |
| 4x   | 服务端 | `CodeInternal` / `CodeUnavailable` |

```go
switch core.CodeNumOf(err) {
case core.CodeAuthFailed:      // 认证失败
case core.CodeWindowExceeded:  // credit 耗尽（本地检查）
default:
}
```

## 配置选项

### 客户端选项

| 选项                       | 说明                                |
| -------------------------- | ----------------------------------- |
| `WithServer(addr)`         | 设置服务端地址                      |
| `WithAgent(id, token)`     | 设置 Agent 标识与令牌               |
| `WithVersion(v)`           | 指定协议版本（`v1`/`ntls`）         |
| `WithAgentMeta(meta)`      | 设置 HELLO 元数据（hostname/os 等） |
| `WithCapabilities(caps)`   | 声明能力（datagram/control_commands 等） |
| `WithQUICCredentials(c)`   | 配置 mbta/2 分支校验配置             |
| `WithV1Credentials(c)`     | 配置 mbta/1 分支凭证                 |
| `WithNTLSCredentials(cfg)` | 配置 NTLS（TCP）凭据                |
| `WithClientProfile(p)`     | 显式设置应用层 profile（intl/gm，必填） |
| `WithClientMetrics(m)`     | 注入指标收集器                      |
| `WithDrainTimeout(d)`      | Close 排空超时                      |

### 服务端选项

| 选项                        | 说明                              |
| --------------------------- | --------------------------------- |
| `WithQUIC(cfg)`             | 启用 mbta/2 分支监听              |
| `WithNTLS(cfg)`             | 启用 NTLS（TCP+TLCP）监听         |
| `WithV1(cfg)`               | 启用 mbta/1 分支监听              |
| `WithAuth(validator)`       | 设置令牌验证器                    |
| `WithPolicy(policy)`        | 设置服务端策略（profile/ack_mode/credits/limits） |
| `WithProfile(p)`            | 显式设置应用层 profile（intl/gm，必填） |
| `WithSink(opts, handler)`   | 注册数据处理器（必需）            |
| `WithSinkQueue(size, maxB)` | sink 队列条数+字节双限界          |
| `WithSinkDeadline(d)`       | handler done 超时（合成 released） |
| `WithMetrics(metrics)`      | 注入指标收集器                    |
| `WithZstdDict(id, dict)`    | 配置 zstd_dict 静态字典（≤1MB）   |
| `WithRedirectChecker(fn)`   | HA leader 重定向检查              |
| `WithOnSession(fn)`         | 会话生命周期回调                  |
| `WithMaxConcurrentConns(n)` | 并发连接上限                      |

## 示例

完整可运行示例位于 [`examples/`](./examples/)：

- [`examples/basic_client/`](./examples/basic_client/) —— 最小客户端：Dial + SendLogs + RESULT 回调
- [`examples/basic_server/`](./examples/basic_server/) —— 最小服务端：监听 + WithSink + 认证

示例使用 `test/data/certificates/` 下的测试证书（`make gen-certs` 生成）。

## 架构

```
┌─────────────────────────────────┐
│  client.go / server.go          │  门面：Option API + 版本→profile 映射
├─────────────────────────────────┤
│  quic/  ntls/                   │  传输 binding（QUIC 双分支 / TCP 双模式）
├─────────────────────────────────┤
│  internal/protocol              │  协议核心（1-RTT 握手/credit/RESULT/状态机）
│  internal/binding               │  共享 accept/握手编排
├─────────────────────────────────┤
│  core/                          │  帧编码 · 密钥日程 · Envelope · credit 账本 · 集合窗口
└─────────────────────────────────┘
```

### 接口桥接

- `core.BatchHandler`（`OnBatch` 注册式）— 数据投递（按 kind 解码的 OTLP Data 或 Raw 字节，按 SinkOptions 供给）
- `core.TokenValidator`（`ResolveToken` 必选）— 认证令牌验证与 token_proof 校验（**token 必须 ≥128bit 随机熵**：proof 可被离线猜解，低熵 token 使认证退化为字典攻击；见 core spec §2.2 要点 9）
- `core.OnSession` — 会话生命周期回调
- `core.RedirectChecker` — HA leader 重定向
- `core.CorrelationDeduper` — 跨连接重发的应用层幂等去重（LRU + TTL；配合 `Batch.Correlation`）

## 许可证

MIT License
