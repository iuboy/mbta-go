package protocol

// handler.go：服务端协议核心（r3）。1-RTT 握手、RESULT/CREDIT、服务端 reaper、
// 集合制去重准入、credit 守恒（模型 B）、sink 契约。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
)

// 常量（继承 v1 防御值 + r3 裁决默认值，docs/v2-design.md §18-H5）。
const (
	maxConcurrentQuicDataFrames = 64
	maxConcurrentTCPBatches     = 8
	dgramConcurrencySlots       = 64

	maxDrainTimeout = 30 * time.Second
	minDrainTimeout = 1 * time.Second

	creditFlushInterval = 100 * time.Millisecond

	maxBatchEvents   = 10000
	stuckInflightAge = 60 * time.Second // 服务端 reaper 的 inflight 超时

	defaultSinkQueueSize     = 256
	defaultSinkQueueMaxBytes = int64(32 << 20)

	// defaultDataDrainTimeout 是 CLOSE 未声明排空预算时的 data / sink 排空上限。
	defaultDataDrainTimeout = 5 * time.Second

	// dataQuietWindow 是 data 面静默判定在「未达到传输层静默条件」时的兜底窗口：
	// 这段时间内 data 面无任何进展即视为静默。它只为不发 FIN 的旧客户端 / 非本库
	// 客户端准备（QUIC 上 [DataQuiescer] 因缺少 FIN 恒报未静默）；本库客户端先结束
	// data stream 再发 CLOSE，正常路径在毫秒内达到静默，不落入该窗口。
	dataQuietWindow = 200 * time.Millisecond
)

// preAuthHandshakeTimeout 是握手总时限的缺省值：从连接进入到 HELLO 处理完成的
// 上限（HandlerConfig.PreAuthHandshakeTimeout ≤ 0 时采用）。
const preAuthHandshakeTimeout = 30 * time.Second

// sessionLog 把二进制 session_id 转成日志安全文本（hex 截断 16 字节 → 32 字符；
// 此前 %s 直打 16B 二进制在日志聚合里显示为乱码转义序列，P3 裁决）。
func sessionLog(id []byte) string {
	if len(id) == 0 {
		return ""
	}
	return hex.EncodeToString(id)
}

// EpochAllocator 按 agent 单调分配连接纪元（服务端级共享；r2 审查裁决：
// epoch 必须服务端分配，否则票据丢失后 agent 被围栏死锁）。
type EpochAllocator struct {
	mu     sync.Mutex
	epochs map[string]uint64
}

// Next 返回 agent 的下一个 epoch（从 1 起）。
func (e *EpochAllocator) Next(agentID string) uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.epochs == nil {
		e.epochs = make(map[string]uint64)
	}
	e.epochs[agentID]++
	return e.epochs[agentID]
}

// HandlerConfig 是 CoreHandler 配置。
type HandlerConfig struct {
	Auth              core.TokenValidator
	Policy            core.ServerPolicy
	Metrics           core.Metrics
	ServerID          string
	RedirectChecker   core.RedirectChecker
	OnSession         core.OnSession
	Epochs            *EpochAllocator // nil = 每连接自增（测试）；生产共享一份
	SinkOpts          core.SinkOptions
	SinkHandler       core.BatchHandler // nil = 丢弃（仅握手测试）
	SinkDeadline      time.Duration     // 0 = core.DefaultSinkDeadline
	SinkQueueSize     int               // 0 = 256；负 = 同步调用（测试）
	SinkQueueMaxBytes int64             // 0 = 32MB；负 = 不限
	// Zdict 是 zstd_dict 字典 codec（构造期从 Policy 注册；nil=未配置）。
	Zdict    *core.ZstdDictCodec
	Commands *CommandRegistry

	// PreAuthHandshakeTimeout 是握手总时限：从连接进入到 HELLO 处理完成的上限，
	// 到点即以错误结束连接。transport 的 pre-auth 逐帧读超时只约束「静默」——持续
	// 发送无害帧或反复重试 HELLO 的未认证对端若无总时限，可无限占用并发槽位
	// （spec §9.3）。≤0 取缺省 30s；认证完成后连接不再受本时限约束。
	PreAuthHandshakeTimeout time.Duration
}

// CoreHandler 是服务端协议状态机核心。
type CoreHandler struct {
	tr     Transport
	config HandlerConfig

	sm          *core.ServerMachine
	metrics     core.Metrics
	agentID     string
	sessionID   []byte
	handshakeMu sync.RWMutex
	authed      atomic.Bool
	// keyConfirmed 是会话密钥确认标记：首个成功解密的 data 帧置位（审查 P1-3
	// 半解）。HELLO 可被原样重放（重放者无临时私钥，无法封装任何合法 Envelope），
	// HELLO_ACK 发出即视为已认证会让重放会话接管 SessionConnected/命令路由——
	// 两者的派发点全部移到密钥确认处。
	keyConfirmed  atomic.Bool
	expiresAt     atomic.Int64
	helloFailures atomic.Int32

	keys     atomic.Pointer[core.SessionKeys]
	ctrlAuth atomic.Pointer[ControlAuth] // 控制面认证（handleHello 派生密钥后置位）
	negCaps  atomic.Value                // []string selected capabilities

	// credit 模型 B（服务端权威）。
	credit        *core.CreditManager // 准入/去重/守恒单一真相（根治版：grant 令牌化）
	flushArmed    atomic.Bool         // 懒 flush：首个 Settle 后 arm 一次 100ms 定时器（无常驻 tick）
	dgramTokens   chan struct{}       // datagram 并发槽
	dgramBucketMu sync.Mutex
	dgramRate     int64 // bytes/s；0 = 不限
	dgramAvail    int64
	dgramLast     time.Time

	epoch uint64

	dataOnce       sync.Once
	dataWG         sync.WaitGroup
	batchSem       chan struct{}
	cancelDataLoop context.CancelFunc
	// dataInflight 统计已被 dataLoop 取走、尚未完成准入处置的帧数；dataProgress 在
	// 处置完成时发出进度信号。二者供 waitDataQuiescent 判定 data 面静默。
	dataInflight atomic.Int64
	dataProgress chan struct{}

	// sink 队列（继承 v1 加固：双限界/排空超时/panic 契约）。
	sinkStart       sync.Once // 懒启动 sink worker（首个成功入队触发）
	sinkQueue       chan sinkTask
	sinkDone        chan struct{}
	sinkWG          sync.WaitGroup
	sinkQueuedBytes atomic.Int64
	sinkMaxBytes    int64
	sinkDeadline    time.Duration

	closeTimeout time.Duration

	sinkCtx context.Context
	// connCtx 是 Handle 的连接 ctx（readContext 的认证后分支用；Handle 入口赋值，
	// 此后只读——controlLoop 的生命周期严格处于 Handle 之内）。
	connCtx context.Context
}

// NewCoreHandler 创建 handler。
func NewCoreHandler(tr Transport, cfg HandlerConfig) *CoreHandler {
	sem := maxConcurrentQuicDataFrames
	if tr.Multiplexing() == MultiplexTCPSingleConn {
		sem = maxConcurrentTCPBatches
	}
	if isNilMetrics(cfg.Metrics) {
		cfg.Metrics = core.NoOpMetrics{}
	}
	if cfg.Epochs == nil {
		cfg.Epochs = &EpochAllocator{}
	}
	var zdict *core.ZstdDictCodec
	if len(cfg.Policy.ZstdDict) > 0 && cfg.Policy.ZstdDictID != 0 {
		zc, zerr := core.RegisterZstdDict(cfg.Policy.ZstdDictID, cfg.Policy.ZstdDict)
		if zerr != nil {
			slog.Error("zstd dict register failed; zstd_dict disabled", "error", zerr)
		} else {
			zdict = zc
		}
	}
	cfg.Zdict = zdict
	if cfg.PreAuthHandshakeTimeout <= 0 {
		cfg.PreAuthHandshakeTimeout = preAuthHandshakeTimeout
	}
	h := &CoreHandler{
		tr:           tr,
		config:       cfg,
		sm:           core.NewServerMachine(),
		metrics:      cfg.Metrics,
		batchSem:     make(chan struct{}, sem),
		credit:       core.NewCreditManager(int64(cfg.Policy.InitialCreditBatches), int64(cfg.Policy.InitialCreditBytes), 256),
		dgramTokens:  make(chan struct{}, dgramConcurrencySlots),
		dgramRate:    cfg.Policy.DatagramRateBytes,
		dataProgress: make(chan struct{}, 1),
	}
	h.sinkDeadline = cfg.SinkDeadline
	if h.sinkDeadline == 0 {
		h.sinkDeadline = core.DefaultSinkDeadline
	}
	h.initSinkQueue()
	return h
}

// Handle 运行连接生命周期。
func (h *CoreHandler) Handle(ctx context.Context) error {
	h.connCtx = ctx
	sinkCtx, sinkCancel := context.WithCancel(ctx)
	h.sinkCtx = sinkCtx
	defer sinkCancel()

	defer func() {
		// 命令注册表注销独立于 OnSession：必须无条件发生于已认证连接
		// （防止幽灵路由）。重连竞态由 unregister 的指向检查保护。
		// 守卫用 keyConfirmed（非 authed）：重放会话（authed 但无密钥）不曾注册，
		// 也不得触发 DISCONNECTED——CONNECTED/DISCONNECTED 严格成对（两者都以
		// 密钥确认为前提，审查 P1-3）。
		if h.config.Commands != nil && h.keyConfirmed.Load() {
			h.config.Commands.unregister(h.getAgentID(), h)
		}
		// DISCONNECTED 仅对已密钥确认的连接派发（SessionEvent 契约：表示「已认证
		// agent」的连接结束）——pre-auth/重放会话的事件会污染消费方的连接表/告警
		// 统计，与上方 unregister 的守卫对称。
		if h.config.OnSession != nil && h.keyConfirmed.Load() {
			h.config.OnSession(core.SessionEvent{
				Type:       core.SessionDisconnected,
				AgentID:    h.getAgentID(),
				SessionID:  string(h.getSessionID()), // 与 CONNECTED 同形（原始字节；hex 仅日志面）
				RemoteAddr: h.tr.RemoteAddr(),
			})
		}
	}()

	err := h.controlLoop(ctx)

	// data drain（有界）。
	drainTimeout := h.closeTimeout
	if drainTimeout == 0 {
		drainTimeout = defaultDataDrainTimeout
	}
	if h.cancelDataLoop != nil {
		h.cancelDataLoop()
	}
	done := make(chan struct{})
	go func() { h.dataWG.Wait(); close(done) }()
	dataClean := false
	select {
	case <-done:
		dataClean = true
	case <-time.After(drainTimeout):
		slog.Warn("data goroutines did not exit in drain timeout; abandoning", "session", sessionLog(h.getSessionID()))
	}

	// sink 排空（有界，先于 inflight 释放）：durable 批次在 CLOSE 声明的排空预算内
	// 仍可经 sink done 走正常 DURABLE 终态——先释放会把预算内可完成的 durable 无谓
	// 降级为 released（spec §3.7「drain 超时**后**放弃 inflight」）。超时取消 sinkCtx
	// 放弃等待（防卡死 sink 钉死 connSem 槽位）。
	if h.sinkQueue != nil {
		close(h.sinkDone)
		drained := make(chan struct{})
		go func() { h.sinkWG.Wait(); close(drained) }()
		select {
		case <-drained:
		case <-time.After(drainTimeout):
			sinkCancel()
			slog.Warn("sink workers did not drain; abandoning", "session", sessionLog(h.getSessionID()))
		}
	}

	// 服务端排空：对（sink 预算后）仍卡住的 inflight 项发 released（禁止沉默——
	// 否则客户端白等满超时）。使用 WithoutCancel：Handle 收尾时 ctx 通常已取消
	// （停机/读错误路径），直接透传会让 binding SendFrame 的 ctx.Err() 预检把全部
	// released RESULT 静默丢弃，同时 WARN 仍谎报已释放——观测与实际相反。
	h.releaseStuck(context.WithoutCancel(ctx), core.CodeServerDraining, 0)

	// 会话密钥 best-effort 擦除（纵深防御）：仅 data goroutine 全部退出（dataClean）
	// 时执行——此时密钥的唯二使用者（握手/数据解密路径）都已终止，直接写字节无
	// 数据竞争；abandon 路径（仍有 goroutine 持引用运行）跳过。sink worker 不接触
	// 密钥（处理的是已解码 batch），无需等待。客户端侧不擦除：send 路径无完成同步，
	// 用户 goroutine 可能正持有 keys 做 Seal（见 core.SessionKeys.Wipe 注释）。
	if dataClean {
		if k := h.keys.Load(); k != nil {
			k.Wipe()
		}
		// 控制认证密钥不在此终结：flush 定时器可在 Handle 返回后才触发
		// CREDIT 发送（副本生存期 = handler 生命周期，见 ControlAuth doc）。
	}
	return err
}

// controlLoop 处理控制帧。
func (h *CoreHandler) controlLoop(ctx context.Context) error {
	// 服务端 reaper：inflight 超时 → released + credit 回收。
	reapStop := make(chan struct{})
	defer close(reapStop)
	go h.reaper(ctx, reapStop)

	// 握手总时限：认证通过前的控制帧读取受 PreAuthHandshakeTimeout 约束。transport
	// 的 pre-auth 逐帧读超时只约束「静默」——持续发送无害帧或反复重试 HELLO 的
	// 未认证对端若无总时限，可无限占用并发槽位（spec §9.3）。认证后切回连接 ctx，
	// 长连接不受本时限约束。
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, h.config.PreAuthHandshakeTimeout)
	defer cancelHandshake()

	for {
		f, err := h.tr.RecvControlFrame(h.readContext(handshakeCtx))
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) && !h.authed.Load() {
				slog.Debug("pre-auth handshake deadline exceeded; closing connection")
			}
			return core.WrapError(core.ErrCodeProtocolError, "read control frame", err)
		}
		// 控制面认证（P1-5）：密钥派生后，C→S 控制帧（除 HELLO——其本身是
		// 密钥前提）一律验 trailer；失败 = control_auth_bad 拆连（维护者
		// 裁决：控制面完整性破坏即会话不可信）。
		if a := h.ctrlAuth.Load(); a != nil && a.enabled() &&
			f.Header.Type != core.TypeHello && core.IsRegisteredControlType(f.Header.Type) {
			payload, uerr := a.Unwrap(f.Header.Type, f.Payload)
			if uerr != nil {
				slog.Warn("control frame auth failed; tearing down",
					"session", sessionLog(h.getSessionID()), "error", uerr)
				h.abort(ctx, core.CodeControlAuthBad, "control auth failed")
				return core.NewError(core.ErrCodeControlAuthBad, "control frame auth failed")
			}
			f.Payload = payload
		}
		// CLOSE/ABORT 的返回值直接决定连接收尾；其余帧继续循环。
		done, err := h.handleControlFrame(ctx, f)
		if done || err != nil {
			return err
		}
	}
}

// handleControlFrame 分发单个控制帧。done=true 表示连接就此收尾（err 为收尾原因，
// nil = 正常关闭）。
func (h *CoreHandler) handleControlFrame(ctx context.Context, f core.Frame) (bool, error) {
	switch f.Header.Type {
	case core.TypeHello:
		if h.sm.State() != core.ServerStateHandshaking {
			h.sendNak(ctx, core.CodeBadHandshakeMessage, false, 0)
			return true, core.NewError(core.ErrCodeBadHandshake, "HELLO after handshake")
		}
		if err := h.handleHello(ctx, f.Payload); err != nil {
			return true, err
		}
		if h.sm.State() == core.ServerStateReady {
			h.dataOnce.Do(func() {
				dataCtx, cancel := context.WithCancel(ctx)
				h.cancelDataLoop = cancel
				h.dataWG.Add(1)
				go func() {
					defer h.dataWG.Done()
					defer func() {
						if r := recover(); r != nil {
							slog.Warn("dataLoop panicked", "panic", r)
						}
					}()
					h.dataLoop(dataCtx)
				}()
			})
		}
	case core.TypePing:
		h.handlePing(ctx, f.Payload)
	case core.TypeCommandAck:
		var ack corepb.ControlCommandAck
		if err := core.Decode(f.Payload, &ack); err != nil {
			slog.Warn("decode command ack failed", "error", err)
		} else {
			// agentID 取自本连接：ACK 按下发维度 (agentID, commandId) 精确
			// resolve，跨 agent 同 ID 命令不串线。
			h.resolveAck(h.getAgentID(), &ack)
		}
	case core.TypeClose:
		h.handleClose(ctx, f.Payload)
		return true, nil
	case core.TypeAbort:
		slog.Info("client aborted", "session", sessionLog(h.getSessionID()))
		return true, nil
	default:
		// 类型错域：data 域帧（0x80+，QUIC 恶意客户端可在 control 流上发送）
		// 属协议违规，按 spec §7.2 以 protocol_error 拆连——此前静默跳过会
		// 让已认证对端以垃圾帧+心跳无限期占用连接槽。未知 control 类型
		// （0x00-0x7F 未注册）仍按 spec §12.1 前向兼容跳过。
		if core.IsDataType(f.Header.Type) {
			h.abort(ctx, core.CodeProtocolError,
				fmt.Sprintf("data-domain frame 0x%02x on control channel", f.Header.Type))
			return true, core.NewError(core.ErrCodeProtocolError, "data-domain frame on control channel")
		}
		slog.Debug("unknown control frame type; skipping", "type", f.Header.Type)
	}
	return false, nil
}

// readContext 返回当前控制帧读取应使用的 ctx：认证通过前受握手总时限约束
// （handshakeCtx），认证后切回连接 ctx——长连接不受握手时限约束。
func (h *CoreHandler) readContext(handshakeCtx context.Context) context.Context {
	if h.authed.Load() {
		return h.connCtx
	}
	return handshakeCtx
}

// helloNakCode 将 HELLO 结构校验失败映射为 NAK 错误码：可精确归因的码
// （不支持 profile / 客户端 eph 非法）原样透传以便客户端定位，其余归一为
// 通用 BadHandshakeMessage。
func helloNakCode(err error) uint32 {
	code := core.CodeBadHandshakeMessage
	if core.CodeNumOf(err) == core.CodeUnsupportedProfile || core.CodeNumOf(err) == core.CodeHelloEphInvalid {
		code = core.CodeNumOf(err)
	}
	return code
}

// tokenFingerprint 返回 token 的 SHA-256 十六进制指纹前 8 字符，用于日志中的
// 候选标识诊断。绝不返回 token 原文的任何片段（含前缀）——日志会进入聚合系统，
// 部分秘密的累积同样是泄露面。指纹确定性（同 token 同值），满足「跨日志行关联
// 同一候选」的诊断需求。
func tokenFingerprint(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])[:8]
}

// handleHello 执行 1-RTT 握手（r3 §5.1）：
// 解码校验 → token_proof 验证 → eph/ECDH → 派生 → HELLO_ACK。
func (h *CoreHandler) handleHello(ctx context.Context, payload []byte) error {
	// 尺寸先验拒先于 Decode：握手消息有天然小上界（core.MaxHandshakeFrameBytes），
	// 超额 HELLO 在 proto.Unmarshal 全量分配 map/repeated 前拒绝（认证前内存放大
	// 防线，transport 层的 16MB 帧上限对握手帧过于宽松）。
	if len(payload) > core.MaxHandshakeFrameBytes {
		h.sendNak(ctx, core.CodeBadHandshakeMessage, false, 0)
		return core.NewError(core.ErrCodeBadHandshake,
			fmt.Sprintf("hello frame exceeds handshake limit %d bytes", core.MaxHandshakeFrameBytes))
	}
	var hello core.Hello
	if err := core.Decode(payload, &hello); err != nil {
		h.sendNak(ctx, core.CodeBadHandshakeMessage, false, 0)
		return core.WrapError(core.ErrCodeBadHandshake, "decode hello", err)
	}
	if err := core.ValidateHello(&hello); err != nil {
		slog.Debug("HELLO validation failed", "error", err)
		h.sendNak(ctx, helloNakCode(err), false, 0)
		return err
	}

	// profile 与服务端策略一致性校验：profile 绑定整套密码组合（ECDH/KDF/AEAD），
	// 服务端只按自己策略声明的 profile 派生密钥——客户端声明其他已注册 profile 时
	// NAK（防算法不匹配导致密钥日程两侧发散）。
	if hello.GetProfile() != h.config.Policy.Profile {
		slog.Debug("profile mismatch", "client", core.ProfileName(hello.GetProfile()),
			"policy", core.ProfileName(h.config.Policy.Profile))
		h.sendNak(ctx, core.CodeUnsupportedProfile, false, 0)
		return core.NewError(core.ErrCodeUnsupportedProfile,
			"profile mismatch: client="+core.ProfileName(hello.GetProfile())+
				" policy="+core.ProfileName(h.config.Policy.Profile))
	}

	// 能力协商。zstd_dict 守卫：未配置字典时从交集剔除（否则客户端会以为字典
	// 可用而选 ZSTD_DICT 压缩，服务端却无字典可解——fail-closed 而非事后拒绝）。
	selected := h.config.Policy.Negotiate(hello.GetCapabilities())
	if len(h.config.Policy.ZstdDict) == 0 {
		selected = slices.DeleteFunc(selected, func(c string) bool { return c == core.CapZstdDict })
	}
	h.negCaps.Store(selected)

	// token_proof 验证（先于任何密钥派生——防仅持票据者注入）。
	thHello, err := core.TranscriptHello(hello.GetProfile(), &hello)
	if err != nil {
		h.sendNak(ctx, core.CodeInternal, false, 0)
		return err
	}
	if verr := core.VerifyTokenProof(h.config.Auth, hello.GetProfile(), hello.GetAgentId(), thHello, hello.GetTokenProof()); verr != nil {
		h.handleAuthFailure(ctx, &hello)
		return nil //nolint:nilerr // 握手失败不拆传输层（NAK 已回）
	}

	// ECDH + 密钥派生（失败即 NAK，见 deriveServerKeys）。
	keys, serverEph, kerr := h.deriveServerKeys(ctx, hello.GetProfile(), hello.GetClientEph(), thHello, hello.GetTokenProof(), selected)
	if kerr != nil {
		return kerr
	}
	h.keys.Store(keys)
	h.ctrlAuth.Store(NewControlAuth(hello.GetProfile(), keys.S2CCtrlMACKey, keys.C2SCtrlMACKey))

	// 会话状态。
	h.handshakeMu.Lock()
	h.agentID = hello.GetAgentId()
	h.sessionID = core.NewChunkID().Bytes()
	h.handshakeMu.Unlock()
	h.epoch = h.config.Epochs.Next(hello.GetAgentId())
	h.expiresAt.Store(time.Now().Add(core.DefaultSessionTTL).Unix())

	// 构造 HELLO_ACK（finished 覆盖全部服务端声明）。
	ack := &core.HelloAck{
		SessionId:            h.getSessionID(),
		Epoch:                h.epoch,
		AckMode:              h.config.Policy.AckMode,
		SelectedCapabilities: selected,
		Limits: &corepb.Limits{
			MaxFrameBytes: h.config.Policy.MaxFrameBytes,
			MaxBatchBytes: h.config.Policy.MaxBatchBytes,
		},
		Credits: &corepb.Credits{
			Batches: h.config.Policy.InitialCreditBatches,
			Bytes:   h.config.Policy.InitialCreditBytes,
		},
		ServerEph:  serverEph,
		ExpiryUnix: h.expiresAt.Load(),
	}
	thFull, terr := core.TranscriptFull(hello.GetProfile(), &hello, ack)
	if terr != nil {
		h.sendNak(ctx, core.CodeInternal, false, 0)
		return terr
	}
	ack.Finished = core.FinishedMAC(keys, thFull)

	ackPayload, aerr := core.Encode(ack)
	if aerr != nil {
		return core.WrapError(core.ErrCodeInternal, "marshal hello_ack", aerr)
	}
	if serr := SendControlFrame(ctx, h.tr, core.TypeHelloAck, ackPayload); serr != nil {
		return core.WrapError(core.ErrCodeProtocolError, "write hello_ack", serr)
	}

	// zstd_dict：字典配置且协商选中 → HELLO_ACK 之后立即下发 DICT 帧（边界
	// 声明见 maybeSendDict）。
	if err := h.maybeSendDict(ctx, selected); err != nil {
		return err
	}

	if terr := h.sm.Transition(core.ServerStateReady); terr != nil {
		return core.WrapError(core.ErrCodeProtocolError, "transition READY", terr)
	}
	h.authed.Store(true)
	h.helloFailures.Store(0)
	if am, ok := h.tr.(AuthMarker); ok {
		am.MarkAuthed()
	}
	// 会话确认（SessionConnected 事件 / 命令通道注册）不在 HELLO_ACK 发出时触发：
	// HELLO 可被原样重放（重放者无临时私钥），此时确认会让重放会话接管该 agent
	// 的命令路由与在线表（审查 P1-3 实测：COMMAND 投递到重放会话）。确认点移到
	// 首个成功解密的 data 帧（[CoreHandler.confirmSessionKeys]）——能封装通过
	// AEAD 校验的 Envelope 即证明持有会话密钥。代价：纯命令型 agent（不发数据）
	// 在首条数据前不可命令寻址——参考实现的所有 agent 持续发送遥测，实际影响
	// 仅限重放窗口的消除。
	slog.Info("handshake completed", "agent", core.SanitizeForLog(hello.GetAgentId()),
		"session", sessionLog(h.getSessionID()), "epoch", h.epoch, "profile", core.ProfileName(hello.GetProfile()))

	// HA 重定向：握手完成后任意时刻可发；发出后关闭连接。
	if h.config.RedirectChecker != nil {
		if info, redirect := h.config.RedirectChecker(ctx); redirect {
			if core.ValidateHostPort(info.LeaderAddr) == nil {
				rp, _ := core.Encode(&core.Redirect{LeaderAddr: info.LeaderAddr, LeaderId: info.LeaderID})
				if serr := h.sendControl(ctx, core.TypeRedirect, rp); serr != nil {
					slog.Warn("send redirect failed", "error", serr)
				}
				return core.NewError(core.ErrCodeProtocolError, "client redirected")
			}
			slog.Warn("redirect address invalid; ignoring", "addr", core.SanitizeForLog(info.LeaderAddr))
		}
	}
	h.metrics.AuthSuccess().Inc()
	return nil
}

// handleAuthFailure 处理 token proof 验证失败：诊断日志（候选指纹，零原文暴露；
// caps 只打 sanitize 样本防日志放大）→ 残留清理（negCaps/codec 验证前已 Store，
// 防半初始化状态泄漏到重试，review F28）→ 渐进退避（无成本暴力尝试逐次变慢，
// 阻塞的只是本连接 goroutine）→ retryable NAK。
func (h *CoreHandler) handleAuthFailure(ctx context.Context, hello *core.Hello) {
	// 候选诊断字段：candidates 数量/首候选指纹直接区分「候选缺失（服务端未纳管
	// 该 token 类别）」与「候选在但证明不匹配」两类故障。first_fingerprint 是
	// 候选 token 的 SHA-256 指纹前缀（tokenFingerprint），不是 token 原文的任何
	// 片段——日志聚合系统不得累积部分秘密。
	cands, _ := h.config.Auth.ResolveToken(hello.GetAgentId())
	// capabilities 已在 ValidateHello 做条数/长度/控制字符校验（认证前面），
	// 此处仅取前几条做样本，超长截断——防日志放大（未认证输入不整段入日志）。
	capSample := hello.GetCapabilities()
	if len(capSample) > 3 {
		capSample = capSample[:3]
	}
	slog.Warn("token proof verification failed", "agent", core.SanitizeForLog(hello.GetAgentId()),
		"candidates", len(cands), "first_fingerprint", func() string {
			if len(cands) > 0 {
				return tokenFingerprint(cands[0])
			}
			return ""
		}(), "caps_count", len(hello.GetCapabilities()), "caps_sample", core.SanitizeForLog(fmt.Sprint(capSample)))
	// 残留清理：negCaps/codec 在验证前已 Store——认证失败后清空，防半初始化
	// 状态泄漏到后续 HELLO 重试（review F28）。
	h.negCaps.Store([]string(nil))
	// 渐进退避：认证失败可无限重试（retryable NAK），但无成本暴力尝试应逐次
	// 变慢——阻塞的是本连接 goroutine，不影响其他连接。
	if n := h.helloFailures.Add(1); n > 3 {
		d := time.Duration(n) * 100 * time.Millisecond
		if d > 2*time.Second {
			d = 2 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	h.sendNak(ctx, core.CodeAuthFailed, true, 1000) // 单一代码 + retryable + 退避提示
}

// deriveServerKeys 执行服务端侧 ECDH 与会话密钥派生（r3 §5.1）：
// 生成服务端临时密钥 → 双侧 ECDH 共享密钥 → 按 profile 单点派生（含能力绑定的
// split 布局与 dual_integrity MAC 密钥）。返回服务端临时公钥 wire 字节（HELLO_ACK
// ServerEph 所需）。任一步失败即 NAK 对应错误码并返回错误，派生失败属握手致命——
// 调用方直接中断握手流程。
func (h *CoreHandler) deriveServerKeys(ctx context.Context, profile corepb.Profile, clientEph []byte, thHello []byte, tokenProof []byte, caps []string) (*core.SessionKeys, []byte, error) {
	priv, _, err := core.GenerateEphemeral(profile)
	if err != nil {
		h.sendNak(ctx, core.CodeInternal, false, 0)
		return nil, nil, err
	}
	zz, err := core.DeriveZZ(profile, priv, clientEph)
	if err != nil {
		h.sendNak(ctx, core.CodeHelloEphInvalid, false, 0)
		return nil, nil, err
	}
	keys, err := core.DeriveSessionKeysWithCaps(profile, zz, thHello, tokenProof, caps)
	if err != nil {
		h.sendNak(ctx, core.CodeInternal, false, 0)
		return nil, nil, err
	}
	// ECDH 共享密钥用后即清零（派生中间量的擦除见 keyschedule）——zz 在本
	// 函数之后无任何使用方，清零与 SessionKeys.Wipe 同一缓解性质。
	for i := range zz {
		zz[i] = 0
	}
	return keys, ephPub(priv), nil
}

// ephPub 返回临时公钥 wire 字节（持有者自身）。
func ephPub(k *core.EphemeralKey) []byte {
	pub, err := k.PubBytes()
	if err != nil {
		return nil
	}
	return pub
}

// maybeSendDict 在 zstd_dict 协商选中时下发 DICT 帧并注册服务端解压字典；
// 未选中时为 no-op。边界声明，即 r3 裁决与 v2-design §15.2 的差异：字典内容
// 不入 transcript——HELLO_ACK 的 finished 已签发后无法追加入链。字典经传输层
// AEAD（TLS/TLCP）通道保护；字典被篡改最坏导致解压失败，属 fail-closed，
// 无安全降级。
func (h *CoreHandler) maybeSendDict(ctx context.Context, selected []string) error {
	if !slices.Contains(selected, core.CapZstdDict) {
		return nil
	}
	dict := h.config.Policy.ZstdDict
	id := h.config.Policy.ZstdDictID
	if len(dict) == 0 || id == 0 {
		return nil // 防御：协商守卫已剔除，正常不可达
	}
	payload, err := core.Encode(&core.ZstdDict{DictId: id, Dict: dict})
	if err != nil {
		return core.WrapError(core.ErrCodeInternal, "encode dict", err)
	}
	if err := h.sendControl(ctx, core.TypeDict, payload); err != nil {
		return core.WrapError(core.ErrCodeProtocolError, "write dict", err)
	}
	return nil
}

// registerCommandChannel 在握手 READY 后登记控制命令通道（能力协商通过
// 才注册；未协商时告警，便于观察混合舰队中旧 agent 的覆盖情况）。
func (h *CoreHandler) registerCommandChannel(agentID string) {
	if h.config.Commands == nil {
		return
	}
	if !h.hasCapability(core.CapControlCommands) {
		slog.Warn("command capability not negotiated",
			"agent", core.SanitizeForLog(agentID),
			"selected", fmt.Sprint(h.negCaps.Load()))
		return
	}
	h.config.Commands.register(agentID, h)
	slog.Info("command channel registered", "agent", core.SanitizeForLog(agentID))
}

// hasCapability 报告该连接是否协商了指定能力（control_commands 门控用）。
func (h *CoreHandler) hasCapability(capability string) bool {
	v := h.negCaps.Load()
	if v == nil {
		return false
	}
	caps, ok := v.([]string)
	if !ok {
		return false
	}
	return slices.Contains(caps, capability)
}

// sendCommand 下发一条运维命令帧（COMMAND 0x23）。仅内部使用——外部经
// CommandRegistry.SendCommand（含能力门控 + ACK 等待）。
func (h *CoreHandler) sendCommand(cmd *corepb.ControlCommand) error {
	payload, err := core.Encode(cmd)
	if err != nil {
		return core.WrapError(core.ErrCodeInternal, "encode command", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), controlWriteTimeout)
	defer cancel()
	return h.sendControl(ctx, core.TypeCommand, payload)
}

// resolveAck 将命令应答分发给等待中的发送方（controlLoop COMMAND_ACK case
// 调用）。等待管道的单一真相在 CommandRegistry.pending——handler 侧不持有
// 第二套（此前双管道导致 ACK 永远无人等待，测试暴露后修正）。
func (h *CoreHandler) resolveAck(agentID string, ack *corepb.ControlCommandAck) {
	if h.config.Commands != nil {
		h.config.Commands.resolve(agentID, ack)
	}
}

// isNilMetrics 拦截 typed-nil（nil 的 *core.MBTAMetrics 赋入接口）。
func isNilMetrics(m core.Metrics) bool {
	if m == nil {
		return true
	}
	rv := reflect.ValueOf(m)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func (h *CoreHandler) getAgentID() string {
	h.handshakeMu.RLock()
	defer h.handshakeMu.RUnlock()
	return h.agentID
}

func (h *CoreHandler) getSessionID() []byte {
	h.handshakeMu.RLock()
	defer h.handshakeMu.RUnlock()
	return h.sessionID
}

// handlePing 回 PONG（双 binding 客户端均注入心跳，见 v1/ntls NewClient）。
func (h *CoreHandler) handlePing(ctx context.Context, payload []byte) {
	var ping core.PingMsg
	if err := core.Decode(payload, &ping); err != nil {
		// 畸形心跳留痕（与客户端 handlePing 对称）：静默吞错会把根因藏进
		// 「读超时断连」的表象里。
		slog.Debug("invalid ping payload; not ponging", "error", err)
		return
	}
	pong := &core.PongMsg{TimeUnixNs: ping.GetTimeUnixNs(), Nonce: ping.GetNonce(), Status: "ok"}
	p, err := core.Encode(pong)
	if err != nil {
		slog.Debug("encode pong failed", "error", err)
		return
	}
	if err := h.sendControl(ctx, core.TypePong, p); err != nil {
		slog.Debug("write pong failed", "error", err)
	}
}

// handleClose 处理 CLOSE：clamp drain 超时 [1s, 30s] → 等 data 面静默 → 进入 Draining。
//
// 进入 Draining 之前 MUST 先等 data 面静默（[CoreHandler.waitDataQuiescent]）：
// CLOSE 先于 BATCH 被处理是常态交错（QUIC 上两者走不同 stream，TCP 上控制路径快于
// 数据路径）。一旦先进入 Draining，先于 CLOSE 到达的 BATCH 会被当作「排空期新 seq」
// 释放，或随 data loop 退出被直接遗弃——「发完即 Close」的批次就这样丢失。
func (h *CoreHandler) handleClose(ctx context.Context, payload []byte) {
	var c core.CloseMsg
	if derr := core.Decode(payload, &c); derr != nil {
		slog.Warn("failed to decode close", "error", derr)
	}
	if t := c.GetDrainTimeoutMs(); t > 0 {
		d := time.Duration(t) * time.Millisecond
		if d > maxDrainTimeout {
			d = maxDrainTimeout
		}
		if d < minDrainTimeout {
			d = minDrainTimeout
		}
		h.closeTimeout = d
	}
	// 握手完成前到达的 CLOSE 没有数据面可排（data loop 尚未启动）。
	if h.sm.State() == core.ServerStateReady {
		h.waitDataQuiescent(ctx)
	}
	// Ready→Draining：显式进入排空态（此后到达的新 seq → released(server_draining)）。
	if err := h.sm.Transition(core.ServerStateDraining); err != nil {
		slog.Debug("draining transition skipped", "error", err)
	}
}

// waitDataQuiescent 等待 data 面静默：先于 CLOSE 到达的 BATCH 全部完成准入处置。
//
// 静默判定 = 没有「已取走、未处置完」的帧，且传输层的 data 逻辑通道见底
// （[DataQuiescer]；transport 未实现时视为见底）。有界：预算取 CLOSE 声明的排空
// 预算（缺省 [defaultDataDrainTimeout]），任一到点即放行。语义分级：实现了
// DataQuiescer 的传输（QUIC=FIN 判定 / TCP=到达序精确判定）等到完整预算——静默
// 是正确性机制，QUIC 跨流无序下数据帧可能晚于 CLOSE 任意时长才达（200ms 级静默
// 窗口会提前放弃并丢尾，实测复现）；未实现的传输以 [dataQuietWindow] 静默窗口
// 兜底（旧客户端 / 非本库客户端）。
func (h *CoreHandler) waitDataQuiescent(ctx context.Context) {
	if h.dataQuiescent() {
		return
	}
	budget := h.closeTimeout
	if budget <= 0 {
		budget = defaultDataDrainTimeout
	}
	slog.Debug("CLOSE arrived before the data plane quiesced; draining data backlog",
		"inflight", h.dataInflight.Load())
	deadline := time.NewTimer(budget)
	defer deadline.Stop()
	quiet := time.NewTimer(dataQuietWindow)
	defer quiet.Stop()
	for {
		if h.dataQuiescent() {
			return
		}
		select {
		case <-h.dataProgress:
			// data 面有进展：重新计时静默窗口。
			if !quiet.Stop() {
				select {
				case <-quiet.C:
				default:
				}
			}
			quiet.Reset(dataQuietWindow)
		case <-quiet.C:
			if h.hasDataQuiescer() {
				// 静默是正确性机制：窗口到点不放弃，继续等静默或预算。
				quiet.Reset(dataQuietWindow)
				continue
			}
			slog.Debug("data plane quiet window elapsed; proceeding to drain",
				"inflight", h.dataInflight.Load())
			return
		case <-deadline.C:
			slog.Warn("data plane did not quiesce within the close budget; proceeding to drain",
				"inflight", h.dataInflight.Load())
			return
		case <-ctx.Done():
			return
		}
	}
}

// dataQuiescent 报告 data 面是否静默（见 [CoreHandler.waitDataQuiescent]）。
func (h *CoreHandler) dataQuiescent() bool {
	if h.dataInflight.Load() != 0 {
		return false
	}
	q, ok := h.tr.(DataQuiescer)
	return !ok || q.DataQuiescent()
}

// hasDataQuiescer 报告 transport 是否实现 DataQuiescer（waitDataQuiescent 的
// 语义分级依据：有 quiescer = 静默是正确性机制，等完整预算）。
func (h *CoreHandler) hasDataQuiescer() bool {
	_, ok := h.tr.(DataQuiescer)
	return ok
}

// noteDataProgress 在一帧完成准入处置后递减在途计数并发出进度信号。
func (h *CoreHandler) noteDataProgress() {
	h.dataInflight.Add(-1)
	select {
	case h.dataProgress <- struct{}{}:
	default:
	}
}

// sendNak 发送握手拒绝（未认证维度单一代码；detail 不透传）。
// SessionKeys 返回当前会话密钥的活引用（诊断与一致性测试专用——密钥日程
// 跨实现一致性的最强断言面；调用方不得写回）。未握手时返回 nil。
func (h *CoreHandler) SessionKeys() *core.SessionKeys {
	return h.keys.Load()
}

// sendControl 密封并发送一个控制帧（控制面认证收口，P1-5）。密钥未就绪时
// 退化为裸发（pre-auth 豁免面：调用方约定 HELLO/HELLO_NAK/HELLO_ACK 不走本
// 方法，其余控制帧仅在密钥派生后产生）。
func (h *CoreHandler) sendControl(ctx context.Context, typ uint8, payload []byte) error {
	if a := h.ctrlAuth.Load(); a != nil && a.enabled() {
		return a.Send(ctx, func(ctx context.Context, typ uint8, payload []byte) error {
			return SendControlFrame(ctx, h.tr, typ, payload)
		}, typ, payload)
	}
	return SendControlFrame(ctx, h.tr, typ, payload)
}

func (h *CoreHandler) sendNak(ctx context.Context, code uint32, retryable bool, retryMs uint32) {
	na := &core.HelloNak{Code: code, Retryable: retryable, RetryHintMs: retryMs}
	p, err := core.Encode(na)
	if err != nil {
		return
	}
	if err := SendControlFrame(ctx, h.tr, core.TypeHelloNak, p); err != nil {
		slog.Debug("write hello_nak failed", "error", err)
	}
}

// dataLoop 读数据帧并发处理（batchSem 限流；DGRAM 走并发槽 + 令牌桶）。
//
// 处置 ctx（sendCtx）与接收 ctx 分离：data loop 因连接收尾被取消后，已取走的帧
// 仍须把 RESULT 写出去——沿用已取消的 ctx 会让 transport 的 SendFrame 直接失败，
// 收尾期在途批次的回执被静默丢弃。sendCtx 不随 data loop 取消；卡死的写由
// transport 的写超时与 Handle 收尾的 Close 兜底，等待上界是 Handle 的 data 排空预算。
func (h *CoreHandler) dataLoop(ctx context.Context) {
	sendCtx := context.WithoutCancel(ctx)
	for {
		f, err := h.tr.RecvDataFrame(ctx)
		if err != nil {
			slog.Debug("data stream ended", "error", err)
			return
		}
		switch f.Header.Type {
		case core.TypeBatch:
			h.dataInflight.Add(1)
			// 可靠通道背压（审查 P1-2）：并发满时阻塞等槽位而非拒绝——拒绝会把
			// 攒批突发（窗口 > 并发）变成大规模 released 重投（实测约一半批次
			// 首投被拒），错误码还误用 server_draining。阻塞把背压传回发送端：
			// credit 流控（模型 B）本来就该由额度约束发送速率，并发槽只约束
			// 处理并行度。等待受连接 ctx 约束：收尾时未准入的帧按拆除语义放弃
			// （客户端重投兜底，拆除期以 unknown 上报）。
			select {
			case h.batchSem <- struct{}{}:
				h.dataWG.Add(1)
				go func(pf core.Frame) {
					defer func() { <-h.batchSem; h.dataWG.Done(); h.noteDataProgress() }()
					defer func() {
						if r := recover(); r != nil {
							slog.Warn("processBatch panicked", "panic", r)
						}
					}()
					h.processBatch(sendCtx, pf.Payload)
				}(f)
			case <-ctx.Done():
				h.noteDataProgress()
				return
			}
		case core.TypeDgram:
			select {
			case h.dgramTokens <- struct{}{}:
				h.dataWG.Add(1)
				go func(pf core.Frame) {
					defer func() { <-h.dgramTokens; h.dataWG.Done() }()
					defer func() {
						if r := recover(); r != nil {
							slog.Warn("processDatagram panicked", "panic", r)
						}
					}()
					h.processDatagram(pf.Payload)
				}(f)
			default:
				slog.Debug("datagram dropped: concurrency slots full")
			}
		default:
			// 类型错域（与 controlLoop default 对称）：control 域帧出现在数据通道
			// 按 protocol_error 拆连；未知 data 类型（0x80+ 未注册）按 §12.1 跳过。
			if core.IsControlType(f.Header.Type) {
				h.abort(sendCtx, core.CodeProtocolError,
					fmt.Sprintf("control-domain frame 0x%02x on data channel", f.Header.Type))
				return
			}
			slog.Debug("unexpected data type; skipping", "type", f.Header.Type)
		}
	}
}

// reaper：服务端闭环。两职责：
//   - inflight 超时回收（stuckInflightAge）→ released + 额度回收；
//   - CREDIT 定时攒批发放：回收量先入攒批缓冲（core.CreditManager），由
//     maybeScheduleFlush 的 100ms 懒定时统一下发（creditFlushInterval）——
//     任何 >0 的回收量都能按时送达客户端，不会滞留缓冲（spec §5.4 已
//     同步废止阈值发放，与本实现收敛）。
func (h *CoreHandler) reaper(ctx context.Context, stop <-chan struct{}) {
	reap := time.NewTicker(core.DefaultReapInterval)
	defer reap.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ctx.Done():
			return
		case <-reap.C:
			h.releaseStuck(ctx, core.CodeInternal, stuckInflightAge)
		}
	}
}
