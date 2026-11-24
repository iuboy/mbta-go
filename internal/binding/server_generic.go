package binding

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mbta-go/internal/protocol"
)

// Server 是 binding 无关的服务端外壳。
//
// 类型参数：
//   - L：binding 特有的 listener 类型（v1.*Listener / ntls.*Listener）
//   - C：binding 特有的连接类型（v1.*Conn / net.Conn）
//
// 各 binding 仅需：
//   - 定义 type Server = binding.Server[*xxxListener, *xxConn]
//   - 在 NewServer 做 binding 专属校验后调用 binding.NewServer 填默认值
//   - 在 Start 调用 Run，传入 6 个闭包（RunSpec）
//   - Addr/Close 委托本包方法，传入 binding 特有的 addr/close 函数
//
// 消除 v1/server.go 与 ntls/transport.go 中 Server 结构体、NewServer 默认值、
// Start 前言（log + ctx-cancel goroutine）、Addr/Close 的 ~40 行重复。
type Server[L, C any] struct {
	mu       sync.RWMutex
	listener L
	// runState 是原子状态机（而非 listenerSet bool），消除 Run 的 TOCTOU：
	//   stopped(0) → starting(1) → running(2) → stopped(0)
	// CAS stopped→starting 保证只有一个 goroutine 进入 Listen；若 CAS 失败说明
	// 另一个 Run 正在进行（「检查 bool → 解锁 → Listen → 加锁置 bool」
	// 允许两个并发 Run 都通过检查，各自 Listen 导致 fd/ctx-cancel goroutine 泄漏）。
	runState atomic.Uint32
	// runGen 是 Run 的代次号（Run 进入 starting 后递增）：退出路径的兜底状态
	// 复位仅对本代生效——新一代 Run 已接管状态机时，旧代的 defer 不得越权把
	// starting 踩回 stopped（审查 F4 裁决）。
	runGen atomic.Uint64
	// startingChanged 在 Run 离开 starting（→running 或 →stopped）时广播：
	// Close 据此等待 starting 收敛后再关闭——starting 态的 Close 此前返回 nil
	// 但服务器随后照常监听（审查 F3 裁决：Close 返回 nil 是最强的「已关闭」信号）。
	startingChanged *sync.Cond
	connSem         chan struct{}
	hcfg            HandlerConfig
	// handlers 追踪在途连接的处理 goroutine（AcceptLoop 注入），供停机排空等待。
	handlers sync.WaitGroup
	// handlersActive 是在途连接处理 goroutine 数（超时日志的 pending 观测用）。
	handlersActive atomic.Int64
	// spec 是当前 Run 的闭包集（Run 进入 running 时登记；shutdown 需要）。仅由持
	// s.mu 的路径读写。
	spec *RunSpec[L, C]
	// shutdownOnce / shutdownDone 编排停机序列的单次执行与完成信号（并发 Close
	// 与 Run 退出路径共用，见 runShutdown/awaitShutdown）。shutdownDone 在 s.mu
	// 下关闭——读方持 RLock 取快照后在锁外等待。
	shutdownOnce sync.Once
	shutdownDone chan struct{}
}

// runState 取值。
const (
	runStateStopped  uint32 = 0
	runStateStarting uint32 = 1
	runStateRunning  uint32 = 2
)

// NewServer 构造 Server[L,C]：填充 maxConns 默认值与 connSem。
func NewServer[L, C any](maxConns int, hcfg HandlerConfig) *Server[L, C] {
	if maxConns <= 0 {
		maxConns = DefaultMaxConcurrentConns
	}
	s := &Server[L, C]{
		connSem: make(chan struct{}, maxConns),
		hcfg:    hcfg,
	}
	s.startingChanged = sync.NewCond(&s.mu)
	return s
}

// RunSpec 是 Run 的配置：6 个 binding 特有的闭包，描述如何 listen/accept/包装/关闭。
type RunSpec[L, C any] struct {
	// Listen 构造 listener 并返回（Start 成功后注入 Server.listener）。
	// 无 ctx：listener 创建非阻塞，取消语义由 Accept 承担——与 v1/ntls
	// 的 Listen(cfg) 导出面同构（ctx 死参数破坏性收口）。
	Listen func() (L, error)
	// Accept 从 listener 取下一连接（ctx 取消时返回 error）。
	Accept func(ctx context.Context, l L) (C, error)
	// NewTransport 把连接包装成 protocol.Transport。
	NewTransport func(ctx context.Context, c C) (protocol.Transport, error)
	// CloseConn 在 transport 构造失败时关闭连接（v1 用 CloseWithError，ntls 用 Close）。
	CloseConn func(c C)
	// AddrOf 返回 listener 的监听地址（Addr() 用）。
	AddrOf func(l L) net.Addr
	// CloseListener 关闭 listener（Close() 与 ctx-cancel 都用）。
	CloseListener func(l L) error
	// StopAccepting 可选：只停止接受新连接、不影响已建立连接（v1 的 QUIC
	// listener 在 [v1.Listener.Close] 之前必须先走它——其 Close 会一并关闭全部
	// 连接共用的 UDP socket，先关会把在途批次的最终回执连同 socket 一起丢掉）。
	// nil = 该 binding 的 CloseListener 本身已满足（TCP 系：关 listener 不影响
	// 已 accept 的连接）。
	StopAccepting func(l L) error
}

// shutdown 是「停止接受 → 等待在途连接排空 → 关闭 listener」的唯一编排（Run 的
// 退出路径与 Close 共用，spec 提供两个闭包；由 runState 的 CAS 保证只执行一次）。
//
// 顺序不可换：v1 的 CloseListener 会关闭全部连接共用的 UDP socket——必须等在途
// 连接把最终回执发完才能释放它。等待有界（DefaultShutdownDrainTimeout，须覆盖单
// 连接收尾的最坏路径）；超时的连接按各自传输语义放弃（QUIC idle timeout / TCP
// read deadline 兜底收敛）。
//
// 返回 listener 与关闭错误（nil listener = Run 从未成功 Listen，无可关闭）。
func (s *Server[L, C]) shutdown(spec *RunSpec[L, C]) error {
	l := s.listener
	if spec.StopAccepting != nil {
		if err := spec.StopAccepting(l); err != nil {
			slog.Debug("stop accepting", "error", err)
		}
	}
	handlersDone := make(chan struct{})
	go func() { s.handlers.Wait(); close(handlersDone) }()
	select {
	case <-handlersDone:
	case <-time.After(DefaultShutdownDrainTimeout):
		slog.Warn("in-flight connections did not finish within the shutdown drain timeout",
			"pending", s.handlersActive.Load(), "timeout", DefaultShutdownDrainTimeout)
	}
	return spec.CloseListener(l)
}

// Run 启动 listener 并驱动 AcceptLoop，直到 ctx 取消。阻塞返回。
//
// 各 binding 的 Start 只需：校验配置 → 调 NewServer → 调 Run。
//
// 并发安全：用 CAS 状态机（stopped→starting→running）保证同一时刻只有一个
// Run 进入 Listen，消除「检查 listenerSet → 解锁 → Listen → 加锁置位」
// 的 TOCTOU 窗口（两个并发 Run 都能通过检查，各自 Listen 导致 fd/goroutine 泄漏）。
func (s *Server[L, C]) Run(ctx context.Context, spec RunSpec[L, C]) error {
	// fail-fast：RunSpec 任一闭包未设置会在后续 Listen/Accept 调用时 nil panic，
	// 在此集中校验，给出明确错误而非运行时 panic。
	if spec.Listen == nil || spec.Accept == nil || spec.NewTransport == nil ||
		spec.CloseConn == nil || spec.AddrOf == nil || spec.CloseListener == nil {
		return errors.New("binding.Server.Run: RunSpec fields must all be non-nil")
	}
	// CAS stopped→starting：只有一个 goroutine 能进入 Listen（锁内完成代次登记，
	// 与退出路径的兜底判定互斥，消除「Run2 已 CAS、尚未登记代次」的踩踏窗口）。
	s.mu.Lock()
	if !s.runState.CompareAndSwap(runStateStopped, runStateStarting) {
		s.mu.Unlock()
		return errors.New("binding.Server.Run: already running")
	}
	s.spec = &spec // shutdown（含并发 Close）需要闭包集
	myGen := s.runGen.Add(1)
	s.startingChanged.Broadcast()
	s.mu.Unlock()
	// 确保异常退出（Listen 失败或 AcceptLoop 返回）时重置状态，允许后续 Run/重启。
	defer func() {
		// AcceptLoop 返回（含 ctx 取消的「正常」退出）后回到 stopped。
		// 优先 CAS running→stopped（正常退出路径）；若仍处于 starting（Listen panic
		// 导致状态滞留）则兜底 Store stopped——仅限本代：新一代 Run 已接管时跳过。
		if !s.runState.CompareAndSwap(runStateRunning, runStateStopped) &&
			s.runGen.Load() == myGen && s.runState.Load() == runStateStarting {
			s.runState.Store(runStateStopped)
		}
		s.mu.Lock()
		s.startingChanged.Broadcast()
		s.mu.Unlock()
	}()

	l, err := spec.Listen()
	if err != nil {
		// Listen 失败：重置 starting→stopped，允许重试（defer 也会兜底）。
		s.runState.Store(runStateStopped)
		return err
	}
	// listener 赋值与状态转换 runState=running 必须在同一锁内原子完成，
	// 否则 Addr() 可能读到 starting 态返回空串、Close() CAS 失败导致 listener 泄漏。
	s.mu.Lock()
	s.listener = l
	s.shutdownDone = make(chan struct{}) // shutdown 编排的完成信号（见 runShutdown）
	s.runState.Store(runStateRunning)
	s.startingChanged.Broadcast()
	s.mu.Unlock()
	slog.Info("MBTA server listening", "addr", spec.AddrOf(l))

	// ctx 取消 → 停止接受新连接（不影响已建立的连接）：被 Accept 阻塞的循环因此
	// 解除并退出。listener 本身的关闭由 shutdown 编排（先排空再释放）——done
	// channel 让此 goroutine 在 Run 返回后也退出，即便调用方忘记取消 ctx。
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
			return // Run 已返回：shutdown 由退出路径或 Close 执行
		}
		if spec.StopAccepting != nil {
			if err := spec.StopAccepting(l); err != nil {
				slog.Debug("stop accepting on ctx cancel", "error", err)
			}
			return
		}
		// 未提供 StopAccepting 的 binding（TCP 系）：关 listener 不影响已 accept
		// 的连接，Accept 循环由此解除。
		if err := spec.CloseListener(l); err != nil {
			slog.Debug("close listener on ctx cancel", "error", err)
		}
	}()
	defer close(done)

	AcceptLoop(ctx, s.connSem,
		func(ctx context.Context) (C, error) { return spec.Accept(ctx, l) },
		spec.NewTransport,
		spec.CloseConn,
		s.hcfg,
		&s.handlers, &s.handlersActive,
	)

	// 退出路径的排空 + listener 释放：只有 CAS 的赢家执行 shutdown；输家（并发
	// Close）经 shutdownDone 等待同一编排完成（见 Close）。
	if s.runState.CompareAndSwap(runStateRunning, runStateStopped) {
		s.runShutdown(func() {
			if err := s.shutdown(&spec); err != nil {
				slog.Debug("close listener", "error", err)
			}
		})
	} else {
		s.awaitShutdown()
	}
	return nil
}

// runShutdown 异步执行 once 并广播 shutdownDone：shutdown 可能耗满排空预算，
// 不能在持锁路径上同步执行。
func (s *Server[L, C]) runShutdown(once func()) {
	s.shutdownOnce.Do(func() {
		go func() {
			defer func() {
				s.mu.Lock()
				close(s.shutdownDone)
				s.startingChanged.Broadcast()
				s.mu.Unlock()
			}()
			once()
		}()
	})
}

// awaitShutdown 等待 shutdown 编排完成（无论由哪条路径发起）。shutdown 尚未发起
// （Run 从未成功 Listen / 已被上一代收尾）时立即返回。
func (s *Server[L, C]) awaitShutdown() {
	s.mu.RLock()
	done := s.shutdownDone
	s.mu.RUnlock()
	if done == nil {
		return
	}
	<-done
}
func (s *Server[L, C]) Addr(addrOf func(l L) net.Addr) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	// 仅在 running 态返回地址；starting/stopped 态 listener 未就绪或已关闭。
	if s.runState.Load() != runStateRunning {
		return ""
	}
	a := addrOf(s.listener)
	if a == nil {
		return ""
	}
	return a.String()
}

// Close 关闭 listener（幂等：多次调用安全）。
//
// 走与 Run 退出路径相同的 shutdown 编排（停止接受 → 等待在途连接排空 → 关闭
// listener）：并发路径由 runState CAS 仲裁，只有抢到 running→stopped 的一方发起；
// 输家等待同一编排完成——「Close 返回」因此等价于「在途连接已收尾、监听资源已
// 释放」，调用方在 Close 返回后退出进程不会丢失回执。
//
// starting 态（Run 已进入但 listener 未就绪）：等待 Run 收敛到 running 或
// stopped 后再执行关闭——此前此态直接返回 nil 且不阻止 Run 继续监听，
// 调用方坚信已关闭而服务器永远运行（审查 F3 裁决）。Listen 闭包按约定只做
// 本地 bind（快速返回），等待窗口为毫秒级；若自定义 Listen 闭包长期阻塞，
// Close 将随之等待。
func (s *Server[L, C]) Close(closeListener func(l L) error) error {
	s.mu.Lock()
	for s.runState.Load() == runStateStarting {
		s.startingChanged.Wait()
	}
	spec := s.spec
	if !s.runState.CompareAndSwap(runStateRunning, runStateStopped) {
		// stopped 态：Run 退出路径已发起（或已完成）shutdown，等待其完成——
		// 本方法的契约是「返回即在途连接已收尾」。
		s.mu.Unlock()
		s.awaitShutdown()
		return nil
	}
	s.mu.Unlock()
	if spec != nil {
		// Run 已成功进入 running：走完整编排（排空在途连接后再关）。
		s.runShutdown(func() {
			if err := s.shutdown(spec); err != nil {
				slog.Debug("close listener", "error", err)
			}
		})
		s.awaitShutdown()
		return nil
	}
	// Run 尚未登记闭包集（理论不可达——running 态必然已过 Listen）：退化为直接关闭。
	return closeListener(s.listener)
}
