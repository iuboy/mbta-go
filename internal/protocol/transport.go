package protocol

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/iuboy/mbta-go/core"
)

// controlWriteTimeout 是协议层内部直写 transport（PONG/COMMAND_ACK/命令下发）
// 的写超时上限——无调用方 ctx 可绑定时兜底，防慢速对端永久阻塞写 goroutine。
const controlWriteTimeout = 10 * time.Second

// MultiplexModel 描述 binding 的多路复用模型。
type MultiplexModel int

const (
	MultiplexQuicMultiStream MultiplexModel = iota
	MultiplexTCPSingleConn
)

// ErrDatagramUnsupported 由不支持不可靠通道的 binding（TCP 系列）返回。
var ErrDatagramUnsupported = errors.New("protocol: unreliable datagram not supported by this transport")

// Transport 抽象 QUIC stream 与 TCP conn 的最小公约，CoreHandler 仅依赖此接口。
//
// 帧路由：type 高位为通道域（core.IsControlType/IsDataType）。QUIC binding 以
// stream 角色放置（control stream / data streams）；TCP binding 在单连接上按
// type 高位分流到两个逻辑通道。写侧串行化由 binding 负责。
//
// 连接策略（pre-auth 超时/认证后空闲超时）是 binding 内建职责，不漏进协议层。
type Transport interface {
	// RecvControlFrame 阻塞读下一控制帧。必须支持与 RecvDataFrame 并发调用。
	RecvControlFrame(ctx context.Context) (core.Frame, error)

	// RecvDataFrame 阻塞读下一数据帧（BATCH/DGRAM）。
	// QUIC：多 data stream 聚合（乱序到达是常态——服务端去重为集合制窗口）。
	RecvDataFrame(ctx context.Context) (core.Frame, error)

	// SendFrame 写一帧（按帧 type 的通道域路由）。
	//
	// 写超时契约（MUST）：ctx 带 deadline 时以其为准；ctx 无 deadline 时实现
	// MUST 兜底一个有限写超时（参照实现取 core.DefaultWriteTimeout）——
	// teardown 路径刻意传分离 ctx（见 [SendControlFrame]），若实现漏写兜底，
	// 卡死对端会让拆除期写永久阻塞调用 goroutine。ctx 已取消时 MUST 快速失败。
	SendFrame(ctx context.Context, f core.Frame) error

	// SupportsDatagram 报告是否提供不可靠通道（QUIC=true，TCP 系列=false）。
	SupportsDatagram() bool

	// SendDatagram 走不可靠通道。不支持的 binding 返回 ErrDatagramUnsupported。
	SendDatagram(ctx context.Context, payload []byte) error

	// Multiplexing 报告多路复用模型。
	Multiplexing() MultiplexModel

	// Close 关闭传输。MUST 幂等。
	Close() error

	// RemoteAddr 返回对端地址（已关闭时 nil 合法）。
	RemoteAddr() net.Addr
}

// SendControlFrame 构造一个 control 域帧并发送（server 全部应答帧共用）。
//
// ctx 语义：常规路径传连接 ctx；teardown 路径（CREDIT 攒批 flush、ABORT）
// 刻意传分离 ctx（context.Background()）——连接 ctx 取消后这些帧仍须尝试
// 发出，时限由 Transport.SendFrame 的无 deadline 兜底超时保证（见其 doc）。
func SendControlFrame(ctx context.Context, tr Transport, typ uint8, payload []byte) error {
	if uint64(len(payload)) > core.MaxFrameBytes {
		return core.NewError(core.ErrCodeProtocolError,
			fmt.Sprintf("control frame payload %d exceeds max %d", len(payload), core.MaxFrameBytes))
	}
	return tr.SendFrame(ctx, core.Frame{
		Header:  core.Header{Type: typ},
		Payload: payload,
	})
}

// --- 客户端传输（binding 提供）---

// ClientTransport 是客户端侧的最小传输接口。
//
// 并发契约（实现 MUST 满足）：WriteFrame MUST 支持多 goroutine 并发调用——
// CoreClient 至少 4 个 goroutine 并发写（SendBatch 用户 goroutine、心跳、
// PONG 应答、COMMAND_ACK），帧交错防护由实现内部串行化（v1 用 controlMu +
// per-stream mu，ntls 用 writeSem 信号量）。新增 binding 漏加锁即产生帧级
// 数据竞争（流去同步，难复现）。
type ClientTransport interface {
	ReadFrame(ctx context.Context) (core.Frame, error)
	WriteFrame(ctx context.Context, typ uint8, payload []byte) error
	CloseConn() error
}

// ClientDatagramTransport 是客户端传输的可选不可靠通道接口（QUIC binding 实现；
// TCP 系 binding 不实现，CoreClient.SendDatagram 自动降级可靠 BATCH 路径）。
// SupportsDatagram 反映连接实际能力（QUIC 需两侧均启用 datagram 扩展）。
type ClientDatagramTransport interface {
	SupportsDatagram() bool
	SendDatagram(ctx context.Context, payload []byte) error
}

// FrameLimitSetter 可选接口：客户端 transport 实现后，协议层在 HELLO_ACK 解析后
// 调用 SetFrameLimit，把协商的 limits.max_frame_bytes 接入后续帧读取路径
// （握手首帧仍用默认——控制消息有天然小上界）。
type FrameLimitSetter interface {
	SetFrameLimit(maxBytes uint64)
}

// DataQuiescer 是服务端 Transport 的可选接口：报告 data 逻辑通道是否已见底——
// 已到达的 data 帧全部被 dataLoop 取走。CoreHandler 在处理 CLOSE 之前据此等待
// data 面静默（见 [CoreHandler.waitDataQuiescent]），保证先于 CLOSE 到达的 BATCH
// 不会因过早进入 Draining 被释放、或随 data loop 退出被遗弃。
//
// binding 语义：
//   - TCP 系（单字节流，读循环按到达序分流）：controlLoop 取到 CLOSE 时，先于它
//     到达的 data 帧必然已入队，故 data 通道见底即静默；
//   - QUIC（data 帧与 CLOSE 走不同 stream，没有到达序）：静默 = data 通道见底且
//     所有 data stream 均已收到 FIN。客户端 MUST 先结束 data stream 再发 CLOSE
//     （[DataCloser]）；对端未发 FIN 时本接口恒报未静默，由调用方的静默窗口兜底。
//
// 未实现本接口的 transport 视为通道恒见底。
type DataQuiescer interface {
	DataQuiescent() bool
}

// DataCloser 是客户端 Transport 的可选接口：结束 data 发送方向（QUIC 为 data
// stream 的 FIN）。CoreClient 在发出 CLOSE 之前调用，使服务端能以 FIN 为界区分
// 「CLOSE 之前的 BATCH」与「CLOSE 之后的 BATCH」（见 [DataQuiescer]）。TCP 系
// binding 的 data 与 control 共用同一字节流、天然保序，不需要实现。
type DataCloser interface {
	CloseDataSend() error
}

// AuthMarker 可选接口：transport 实现 MarkAuthed 后，协议层在握手完成后调用。
// binding 据此把读超时从 pre-auth 短超时切换到认证后空闲超时（内建连接策略）。
type AuthMarker interface {
	MarkAuthed()
}
