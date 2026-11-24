package v1

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mbta-go/core"
	"github.com/iuboy/mbta-go/internal/protocol"
	"github.com/quic-go/quic-go"
)

// quicTransport 把 v1.Conn（QUIC）适配为 protocol.Transport（server 端）。
//
// 模型（core spec §10 / MultiplexQuicMultiStream）：
//   - 第一个 AcceptStream = control stream（构造时 accept）；
//   - 后续 AcceptStream = data streams，后台 goroutine 聚合其帧到 RecvDataFrame；
//   - server 发送均走 control stream（RESULT/CREDIT/PONG/DICT/CLOSE/ABORT 等）；
//   - DATAGRAM 通道走 QUIC DATAGRAM（需 quic.Config.EnableDatagrams=true）。
type quicTransport struct {
	conn       *Conn
	controlStr *quic.Stream
	maxFrame   uint64 // 帧上限（policy.MaxFrameBytes；0=默认 16MB）
	authed     atomic.Bool

	controlMu sync.Mutex // control stream 写串行化

	dataCh  chan core.Frame // 聚合 data stream 帧
	dataErr chan error      // data accept 循环错误
	done    chan struct{}   // 关闭信号：通知所有 readDataStream 退出，避免向 closed dataCh 发送 panic
	closeMu sync.Mutex
	closed  bool
	wg      sync.WaitGroup // 追踪活跃的 readDataStream goroutine，保证 dataCh 关闭前全部退出
	// openDataStreams 统计已接受、尚未读到 EOF 的 data stream 数：DataQuiescent 以
	// 「全部 data stream 均已收到 FIN」为 QUIC 侧的静默条件。
	openDataStreams atomic.Int64
	// dataStreamAccepted 标记本连接是否已接受过至少一条 data stream——在首条
	// data stream 被 accept 之前，openDataStreams==0 与「客户端尚未开流」不可区分，
	// 此刻必须报告非静默（否则 CLOSE 抢在 accept 前处理会把「未开始」误判为
	// 「已结束」，先于数据帧进入 Draining 丢尾——flush-then-close 实测复现）。
	dataStreamAccepted atomic.Bool
	// preAuthDropped 统计认证前被丢弃的 data 帧数（诊断用，见 [quicTransport.readDataStream]）。
	preAuthDropped atomic.Int64
	// doneClosed 记录 done channel 是否已关闭（acceptDataStreams 的退出路径与
	// Close 共用 done；done 只关一次）。由 closeMu 保护。
	doneClosed bool
}

// firstStreamTimeout 是等待客户端打开第一个（control）stream 的上限；
// quicPreAuthReadTimeout 是认证前（HELLO 未通过）每帧读取的上限。二者共同把
// 认证前的钉死窗口收敛为有界：QUIC 层握手完成后保持静默的对端（仅靠连接层
// keepalive——服务端 KeepAlivePeriod 会主动 PING 使连接永不闲置）若无 pre-auth
// 帧超时，可无限占用 connSem 并发槽位（DoS）。与 TCP binding 的
// tcpPreAuthReadTimeout 对称；认证后切换到 core.DefaultReadTimeout（心跳 30s
// 维持）。测试可缩短（包内 var）。
var (
	firstStreamTimeout     = 30 * time.Second
	quicPreAuthReadTimeout = 30 * time.Second
)

// newQuicTransport accept 第一个 stream 作为 control stream，启动 data accept 循环；失败时关闭底层 QUIC 连接。
//
// ctx 用于约束首个 stream 的等待（见 firstStreamTimeout）：此前用 context.Background()
// 完全无界，是未认证连接钉死槽位的根因。
func newQuicTransport(ctx context.Context, conn *Conn, maxFrame uint64) (*quicTransport, error) {
	firstStreamCtx, cancel := context.WithTimeout(ctx, firstStreamTimeout)
	defer cancel()
	s, role, err := conn.AcceptStream(firstStreamCtx)
	if err != nil {
		_ = conn.Close()
		return nil, core.WrapError(core.ErrCodeStream, "accept control stream", err)
	}
	if role != core.StreamRoleControl {
		_ = s.Close()
		_ = conn.Close()
		return nil, core.NewError(core.ErrCodeProtocol, "first stream must be control")
	}
	t := &quicTransport{
		conn:       conn,
		controlStr: s,
		maxFrame:   maxFrame,
		// 容量 8：消费阻塞（durable sink 慢/批队列满）时读侧停读、QUIC 流控
		// 背压生效——64×16MB 帧上限的囤积驻留是 OOM 面（review P2-6 裁决）。
		dataCh:  make(chan core.Frame, 8),
		dataErr: make(chan error, 1),
		done:    make(chan struct{}),
	}
	go t.acceptDataStreams(ctx)
	if t.SupportsDatagram() {
		t.wg.Add(1)
		go func() { defer t.wg.Done(); t.receiveDatagrams() }()
	}
	return t, nil
}

// acceptDataStreams 聚合后续 data stream 的帧。ctx 为连接生命周期 context：
// 取消时 AcceptStream 返回错误，走统一的关闭清理路径（避免 goroutine 滞留到
// QUIC 空闲超时）。
func (t *quicTransport) acceptDataStreams(ctx context.Context) {
	for {
		s, _, err := t.conn.AcceptStream(ctx)
		if err != nil {
			// data accept 侧结束（连接收尾 / ctx 取消 / 对端断开）：唤醒 data 读
			// goroutine 并等它们退出后关闭 dataCh。
			//
			// 注意不得把整个 transport 标记为 closed（t.closed）：这只代表 data
			// 侧的 accept 循环结束，control 流仍在服务——停机时 ctx 取消先于
			// Handle 收尾到达，若此处置 closed，其后的 tr.Close()（handleConn
			// defer）会看到 closed 直接返回，优雅关闭（FIN + 等待回执送达的
			// 宽限期）被完全跳过，在途的最终 RESULT 随 socket 关闭丢失（实测：
			// 4 个 durable RESULT 全部未达）。closed 只由 Close 设置。
			t.closeMu.Lock()
			if !t.doneClosed {
				t.doneClosed = true
				close(t.done)
			}
			t.closeMu.Unlock()
			// 等待所有 readDataStream goroutine 彻底退出后，再安全关闭 dataCh。
			t.wg.Wait()
			select {
			case t.dataErr <- err:
			default:
			}
			close(t.dataCh)
			return
		}
		t.dataStreamAccepted.Store(true)
		t.wg.Add(1)
		t.openDataStreams.Add(1)
		go t.readDataStream(ctx, s)
	}
}

// receiveDatagrams 把 QUIC DATAGRAM（RFC 9221）注入 data 通道：载荷是完整的
// DGRAM 帧（TypeDgram + Envelope——type 高位域使协议层 RecvDataFrame 无差别消费，
// 与 TCP binding 的单连接 demux 对称）。不可靠语义天然允许在通道关闭竞态下丢弃。
func (t *quicTransport) receiveDatagrams() {
	// 连接自身 ctx（连接关闭即取消）替代裸 Background：退出语义不再单一
	// 依赖 ReceiveDatagram 返回 error。
	connCtx := t.conn.QC.Context()
	for {
		data, err := t.conn.QC.ReceiveDatagram(connCtx)
		if err != nil {
			return // 连接关闭/ctx 取消/扩展未启用：退出（无清理义务，dataCh 由 acceptDataStreams 管）
		}
		// DATAGRAM 载荷 = Envelope（帧类型由通道语义隐含为 TypeDgram）；
		// 构造完整帧使协议层 dataLoop 的 type switch 命中 TypeDgram 分支。
		f := core.Frame{Header: core.Header{Type: core.TypeDgram, Length: uint64(len(data))}, Payload: data}
		select {
		case t.dataCh <- f:
		case <-t.done:
			return
		}
	}
}

func (t *quicTransport) readDataStream(ctx context.Context, s *quic.Stream) {
	defer func() {
		s.Close()
		t.openDataStreams.Add(-1)
		t.wg.Done()
	}()
	for {
		// 认证前每帧设短 deadline（与 control 读同值）：慢滴攻击者在认证前
		// 打开 data 流可使本 goroutine 在无界 core.Read 上永久阻塞——每连接
		// 最多 MaxIncomingStreams 条流，钉住的 goroutine/内存随连接数放大。
		// 认证后清除 deadline（空闲由连接层 idle timeout 与心跳约束）。
		if !t.authed.Load() {
			if err := s.SetReadDeadline(time.Now().Add(quicPreAuthReadTimeout)); err != nil {
				return
			}
		} else {
			_ = s.SetReadDeadline(time.Time{})
		}
		// ctx 感知读取（core.ReadCtxLimit）：连接收尾（停机 / Handle 返回）时
		// watcher 把 ctx.Done 翻译成已到期 deadline 立即唤醒阻塞读——否则 data 读
		// goroutine 要等到 QUIC 空闲超时才退出，dataWG 等待把整个 Handle 收尾拖住，
		// sink 排空与最终回执下发全部顺延（停机回执丢失的实测根因）。
		// 帧上限在读完 length 之后才解析（limFor）：以帧到达时刻的认证状态为准。
		f, err := core.ReadCtxLimit(ctx, s, t.limitsFor())
		if err != nil {
			return
		}
		if !t.authed.Load() {
			// 认证前的 data 帧不入队：合法客户端在握手完成前拿不到密钥，发不出
			// 合法 BATCH；入队会让未认证对端以 MaxIncomingStreams 条流 × 帧上限
			// 的量级驻留内存（spec §9.3「缓冲必须有界」）。
			t.notePreAuthDrop()
			continue
		}
		select {
		case t.dataCh <- f: // 背压：ch 满则阻塞，天然限流
		case <-t.done: // Close/accept 失败时退出，避免向 closed channel 发送 panic
			return
		}
	}
}

// notePreAuthDrop 记录认证前被丢弃的 data 帧（首帧留一条 Debug 日志，之后只计数，
// 避免被未认证对端当作日志放大面）。
func (t *quicTransport) notePreAuthDrop() {
	if t.preAuthDropped.Add(1) == 1 {
		slog.Debug("pre-auth data frame dropped (not queued before authentication)")
	}
}

// MarkAuthed 实现 protocol.AuthMarker：握手完成后由 handler 调用，认证前帧读
// 超时从 quicPreAuthReadTimeout 切换到 core.DefaultReadTimeout（与 TCP binding
// 的 tcpTransport.MarkAuthed 对称）。
func (t *quicTransport) MarkAuthed() { t.authed.Store(true) }

// limits 返回帧上限（0=默认）。认证前取握手帧上限 core.MaxHandshakeFrameBytes：
// 此时唯一合法的 inbound 帧是 HELLO（天然小上界，超额 HELLO 本就被拒），沿用
// 16MiB 默认上限会让未认证对端以少量帧钉住大量内存。
func (t *quicTransport) limits() core.FrameLimits {
	if !t.authed.Load() {
		return core.FrameLimits{MaxFrameBytes: core.MaxHandshakeFrameBytes}
	}
	return core.LimitsFor(t.maxFrame)
}

// limitsFor 返回「帧上限延迟解析」的闭包（认证前的帧上限见 limits）：
// core.ReadFrameCtxLimit 的 FrameLimits 参数在读完 length 后由调用方按需解析，
// 这里包装 limits 使认证状态在帧到达时刻生效。
func (t *quicTransport) limitsFor() func(uint64) core.FrameLimits {
	return func(uint64) core.FrameLimits { return t.limits() }
}

// DataQuiescent 实现 protocol.DataQuiescer：data 逻辑通道见底，且所有 data stream
// 均已读到 EOF（对端 FIN）。
//
// QUIC 上 data 帧与 CLOSE 走不同 stream，没有到达序，只能以 FIN 为界：客户端先结束
// data stream 再发 CLOSE（[v1ClientTransport.CloseDataSend]），FIN 之前的帧全部属于
// 「CLOSE 之前」。不发 FIN 的对端恒不静默，由协议层按完整预算兜底。
// 首条 data stream 尚未被 accept 时也非静默——「未见到流」与「全部流已 FIN」
// 必须可区分（见 dataStreamAccepted 字段注释）。
func (t *quicTransport) DataQuiescent() bool {
	if !t.dataStreamAccepted.Load() {
		return false
	}
	return len(t.dataCh) == 0 && t.openDataStreams.Load() == 0
}

// RecvControlFrame 读 control stream 下一帧，受调用方 ctx 约束。
// 委托 core.ReadFrameCtx：deadline 转换 + ctx.Done watcher（取消能立即唤醒阻塞读，
// 此前入口一次性转换导致取消后最长滞留 DefaultReadTimeout=5 分钟，服务端停机时
// handler goroutine 连同 connSem 槽位滞留）。
// 认证前（HELLO 未通过）叠加 per-frame 短 deadline：调用方 ctx 无 deadline 时
// 否则落到 DefaultReadTimeout=5min——配合服务端 KeepAlivePeriod 使静默对端可
// 无限钉住 connSem 槽位（与 tcpTransport 的 pre-auth 档位对称）。
func (t *quicTransport) RecvControlFrame(ctx context.Context) (core.Frame, error) {
	if err := ctx.Err(); err != nil {
		return core.Frame{}, err
	}
	if !t.authed.Load() {
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, quicPreAuthReadTimeout)
			defer cancel()
		}
	}
	return core.ReadFrameCtxLimit(ctx, t.controlStr, t.limits())
}

// RecvDataFrame 从聚合 data channel 读下一帧。
// dataCh 关闭时非阻塞读 dataErr 拿真实错误（cap=1 非阻塞发送可能丢错误，空则返回 io.EOF）。
func (t *quicTransport) RecvDataFrame(ctx context.Context) (core.Frame, error) {
	select {
	case f, ok := <-t.dataCh:
		if !ok {
			// dataCh 关闭：非阻塞读 dataErr，空则 io.EOF。
			select {
			case e := <-t.dataErr:
				if e != nil {
					return core.Frame{}, e
				}
			case <-ctx.Done():
				return core.Frame{}, ctx.Err()
			default:
			}
			return core.Frame{}, io.EOF
		}
		return f, nil
	case <-ctx.Done():
		return core.Frame{}, ctx.Err()
	}
}

// SendFrame 写帧（server 端应答帧均为 control 域，走 control stream）。
// 通过 SetWriteDeadline 实现 ctx 感知写（QUIC 流控背压下 Write 阻塞需可被 ctx 取消）。
// 写失败（含部分写/短写）时拆除连接：流上残留半帧会让后续帧全部错位（流去同步），
// 故障表现远离根因；CloseWithError 迫使读侧出错、Handle 返回、槽位释放。
func (t *quicTransport) SendFrame(ctx context.Context, f core.Frame) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(core.DefaultWriteTimeout)
	}
	t.controlMu.Lock()
	defer t.controlMu.Unlock()
	if err := t.controlStr.SetWriteDeadline(dl); err != nil {
		return core.WrapError(core.ErrCodeStream, "set control write deadline", err)
	}
	defer func() { _ = t.controlStr.SetWriteDeadline(time.Time{}) }()
	if err := core.Write(t.controlStr, f.Header.Type, 0, f.Payload); err != nil {
		_ = t.conn.Close()
		return err
	}
	return nil
}

// SupportsDatagram 报告是否支持 QUIC DATAGRAM（检查连接实际是否启用 datagram 扩展，不硬编码 true）。
func (t *quicTransport) SupportsDatagram() bool {
	// 防御：连接尚未完全建立时返回 false（QC 可能在握手完成前为 nil）。
	if t.conn == nil || t.conn.QC == nil {
		return false
	}
	// SupportsDatagrams 是 {Local, Remote} 结构体：本端 + 对端都必须启用。
	ds := t.conn.QC.ConnectionState().SupportsDatagrams
	return ds.Local && ds.Remote
}

// SendDatagram 走 QUIC DATAGRAM 不可靠通道。
func (t *quicTransport) SendDatagram(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// nil guard：连接尚未完全建立时 QC 为 nil（与 SupportsDatagram 防御一致）。
	if t.conn == nil || t.conn.QC == nil {
		return core.NewError(core.ErrCodeStream, "QUIC connection not established")
	}
	if err := t.conn.QC.SendDatagram(payload); err != nil {
		return core.WrapError(core.ErrCodeStream, "send datagram", err)
	}
	return nil
}

// Multiplexing 报告多路复用模型。
func (t *quicTransport) Multiplexing() protocol.MultiplexModel {
	return protocol.MultiplexQuicMultiStream
}

// RemoteAddr 返回 QUIC 对端地址（conn 为 nil 时返回 nil，属防御分支；
// newQuicTransport 构造后 conn 恒非 nil）。
func (t *quicTransport) RemoteAddr() net.Addr {
	if t.conn == nil {
		return nil
	}
	return t.conn.RemoteAddr
}

// quicCloseGrace 是优雅关闭时等待对端关闭连接的宽限期（见 [quicTransport.Close]）。
// 取值需覆盖至少两个 PTO：丢包路径上最终帧的重传要落在窗口内。
const quicCloseGrace = 3 * time.Second

// Close 关闭传输，并保证已写出的最终帧送达。
//
// 写完最终帧（RESULT / CREDIT / ABORT / NAK）直接 CloseWithError 会丢帧：quic-go 的
// CloseWithError 只打包发送 CONNECTION_CLOSE，不冲刷仍在排队的 stream 数据（零丢包
// 下也丢）。这里先以 FIN 结束 control stream——排队的帧与 FIN 一并被可靠投递——再等
// 对端关闭连接（对端读到 EOF 后自行关闭），宽限期 quicCloseGrace 兜底后才发
// CONNECTION_CLOSE。等待对端关闭的角色只在服务端：客户端排空完成后直接关闭，
// 双方互等会让每次关闭都耗满宽限期。
func (t *quicTransport) Close() error {
	t.closeMu.Lock()
	defer t.closeMu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if !t.doneClosed {
		t.doneClosed = true
		close(t.done) // 通知所有 readDataStream goroutine 退出，避免 goroutine 泄漏
	}
	if err := t.controlStr.Close(); err != nil {
		// 连接可能已断：FIN 发不出去时下面等待对端关闭会立即返回或耗尽宽限期。
		slog.Debug("close control stream", "error", err)
	}
	grace := time.NewTimer(quicCloseGrace)
	defer grace.Stop()
	select {
	case <-t.conn.QC.Context().Done():
	case <-grace.C:
		slog.Debug("peer did not close after control stream FIN; sending CONNECTION_CLOSE")
	}
	// error code 0 = "no error" 会误导对端；用 1（internal error）+ 明确 reason。
	return t.conn.Close()
}
