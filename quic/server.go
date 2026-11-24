package quic

import (
	"context"
	"net"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/binding"
	"github.com/iuboy/mbta-go/internal/protocol"
)

// ServerConfig 是 QUIC binding（mbta/2）服务端配置。
//
// Policy MUST 显式配置且 Profile 非零——本包不按 binding 推断默认
// （plan-quic-upgrade.md §7-4），零值在 NewServer 构造期报错。
type ServerConfig struct {
	Transport TransportServerConfig
	Auth      core.TokenValidator // token 认证（必填，ResolveToken+Validate）
	Policy    core.ServerPolicy   // 服务端策略（零值 = DefaultServerPolicy(intl)）
	ServerID  string              // 服务端标识；空则 ResolveHandlerConfig 生成 ULID
	Metrics   core.Metrics        // 可选可观测性指标（nil=NoOp）

	RedirectChecker core.RedirectChecker // HA：握手完成后检查角色，非 leader 发 REDIRECT（可选）
	OnSession       core.OnSession       // 会话生命周期回调（可选，nil=禁用）
	// Commands 启用运维命令通道（COMMAND/COMMAND_ACK 帧，按 agentID 寻址）。
	// nil = 关闭（不注册会话、SendCommand 返回 ErrAgentNotConnected）。
	Commands *protocol.CommandRegistry

	// Sink 三件套：注册式投递面（替代旧 6 接口 sink 矩阵）。
	SinkOpts     core.SinkOptions // 供给偏好（Raw/Durable/Async）
	SinkHandler  core.BatchHandler
	SinkDeadline time.Duration // handler done 超时（0 = core.DefaultSinkDeadline）

	MaxConcurrentConns int   // 并发连接上限，0 = 使用 binding.DefaultMaxConcurrentConns
	SinkQueueSize      int   // sink 队列容量（0=默认 256，负=同步调用）
	SinkQueueMaxBytes  int64 // sink 队列字节上限（0=默认 32MB，负=不限）

	// Epochs 可选：连接纪元分配器（facade 双监听时共享一份，保证同 agent
	// 跨 v1/ntls 的纪元单调；nil = 本 server 独立分配）。
	Epochs *protocol.EpochAllocator
}

// Server 接受并处理 MBTA agent 连接（QUIC）。
// 持有未导出的 binding.Server（消除与 ntls 的服务端外壳重复），
// 自身仅保留 QUIC 专属的 Start/Addr/Close 入口——embedding 曾为导出提升，
// binding.Server.Run(ctx, RunSpec) 因此泄漏进公共 API（RunSpec 是 internal
// 类型，外部无法构造合法实参），破坏性收口改为未导出字段。
type Server struct {
	bs     *binding.Server[*Listener, *Conn]
	config ServerConfig
}

// Config 返回服务端配置（facade 测试与诊断用；返回副本）。
func (s *Server) Config() ServerConfig { return s.config }

// SendCommand 向指定 agent 的活动连接下发运维命令并等待其 COMMAND_ACK
// （同步语义，含超时；REJECTED/FAILED 转为 AckError/ErrCommand*）。
// agent 离线或未协商 control_commands 能力时返回错误。
func (s *Server) SendCommand(ctx context.Context, agentID string, cmd *corepb.ControlCommand) (*corepb.ControlCommandAck, error) {
	return s.config.Commands.SendCommand(ctx, agentID, cmd)
}

// NewServer 创建 v1 服务器（仅构造不启动；启动用 [Server.Start]）。
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := core.ValidateListenAddr(cfg.Transport.Address); err != nil {
		return nil, core.WrapError(core.ErrCodeConfig, "Transport.Address", err)
	}
	// profile MUST 显式（facade 经 WithProfile 传入；直连本包的调用方自填）。
	// 破坏性收口：不再回填默认——按 binding 猜 profile 在传输恒国密后失去依据。
	if cfg.Policy.IsZero() {
		return nil, core.NewError(core.ErrCodeConfig,
			"Policy is required: set Policy.Profile explicitly (no binding-based default)")
	}
	hcfg := binding.HandlerConfig{
		Auth: cfg.Auth, Policy: cfg.Policy, Metrics: cfg.Metrics,
		ServerID: cfg.ServerID, RedirectChecker: cfg.RedirectChecker,
		OnSession: cfg.OnSession, Commands: cfg.Commands,
		SinkOpts: cfg.SinkOpts, SinkHandler: cfg.SinkHandler, SinkDeadline: cfg.SinkDeadline,
		SinkQueueSize: cfg.SinkQueueSize, SinkQueueMaxBytes: cfg.SinkQueueMaxBytes,
		// epoch 必须服务端级共享分配（r2 审查裁决）：票据丢失的 agent 也要拿到
		// 单调递增的 epoch，否则被围栏死锁。每个 Server 一份，跨连接复用。
		Epochs: binding.EpochAlloc(cfg.Epochs),
	}
	if err := binding.ResolveHandlerConfig(&hcfg); err != nil {
		return nil, err
	}
	return &Server{
		bs:     binding.NewServer[*Listener, *Conn](cfg.MaxConcurrentConns, hcfg),
		config: cfg,
	}, nil
}

// Start 监听 QUIC 连接并运行 accept 循环，阻塞直至 ctx 取消。
// 每个被接受的连接经 CoreHandler.Handle 在独立 goroutine 中处理。
func (s *Server) Start(ctx context.Context) error {
	return s.bs.Run(ctx, binding.RunSpec[*Listener, *Conn]{
		Listen: func() (*Listener, error) {
			l, err := Listen(s.config.Transport)
			if err != nil {
				return nil, core.WrapError(core.ErrCodeTransport, "listen", err)
			}
			return l, nil
		},
		Accept: func(ctx context.Context, l *Listener) (*Conn, error) { return l.Accept(ctx) },
		NewTransport: func(ctx context.Context, c *Conn) (protocol.Transport, error) {
			return newQuicTransport(ctx, c, s.config.Policy.MaxFrameBytes)
		},
		// CloseConn 用非零 error code 关闭连接（code 0 表示 "no error"，会误导对端）。
		CloseConn:     func(c *Conn) { _ = c.CloseWithError(1, "transport setup failure") },
		AddrOf:        func(l *Listener) net.Addr { return l.Addr() },
		CloseListener: func(l *Listener) error { return l.Close() },
		StopAccepting: func(l *Listener) error { return l.StopAccepting() },
	})
}

// Addr 返回服务器监听地址（Start 完成监听后有效；启动前返回空串）。
func (s *Server) Addr() string {
	return s.bs.Addr(func(l *Listener) net.Addr { return l.Addr() })
}

// Close 关闭服务器并释放监听资源。
func (s *Server) Close() error {
	return s.bs.Close(func(l *Listener) error { return l.Close() })
}
