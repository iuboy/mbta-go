package core

import "net"

// SessionEventType 标识会话生命周期事件的类型。
type SessionEventType int

const (
	// SessionConnected 表示一个 agent 完成认证（HELLO_ACK 发送、进入 READY）。
	SessionConnected SessionEventType = iota
	// SessionDisconnected 表示一个已认证 agent 的连接结束（正常关闭或异常断开）。
	// 仅对认证成功过的连接触发；未通过 HELLO 的连接不会产生 DISCONNECTED 事件。
	SessionDisconnected
)

// SessionEvent 在 agent 连接生命周期关键节点（认证成功、连接断开）投递给 OnSession 回调。
//
// 与 RedirectChecker（仅返回 leader 地址）不同，SessionEvent 携带连接身份：
// agentID/sessionID 来自握手状态机，RemoteAddr 来自传输层。这让上层（如
// forwarder 的 agentregistry）能在 connect 时刻登记一个 agent，而不必等到首条
// BATCH 才 lazy 注册。应用层扩展元数据（hostname/os/version 等）经 HELLO.meta
// 自由携带，不在本结构重复。
type SessionEvent struct {
	Type       SessionEventType
	AgentID    string
	SessionID  string
	RemoteAddr net.Addr
}

// OnSession 是可选的会话生命周期回调。nil 表示不观测连接生命周期。
//
// 调用时序约定：
//   - CONNECTED：在会话密钥确认（服务端首个成功解密的 data 帧）时触发——早于
//     该帧的 sink 投递、晚于 HELLO_ACK。重放 HELLO 的会话（不持有临时私钥，
//     无法产生任何合法 Envelope）永远不会触发 CONNECTED/DISCONNECTED（审查
//     P1-3：HELLO_ACK 即确认会让重放会话接管在线表与命令路由）。纯命令型
//     agent（不发数据）在首条数据前不可命令寻址。
//   - DISCONNECTED：在连接结束（正常 CLOSE、传输错误、ctx 取消）时触发，仅当
//     该连接此前已密钥确认（与 CONNECTED 严格成对）。
//
// 实现必须是线程安全的、非阻塞的：回调在连接处理 goroutine 内同步调用，阻塞会拖死该连接。
// 重型持久化/网络操作应异步派发。
type OnSession func(ev SessionEvent)
