// Package quic 实现 MBTA QUIC binding（ALPN mbta/2，RFC 8998 国密传输）。
//
// 本包是薄 transport binding：协议逻辑（1-RTT 握手/Envelope/RESULT+CREDIT/drain）
// 全部委托给 internal/protocol.CoreClient/CoreHandler，本包仅实现 QUIC 传输适配——
// QUIC 多流（control stream + 单 data stream）+ QUIC DATAGRAM 不可靠通道。
// 帧路由按 type 高位通道域（core.IsControlType/IsDataType）。
//
// 传输层恒 RFC 8998 国密套件（SM2 证书 + SM4-GCM/SM3 握手，经 pollux-go 维护的
// quic-go fork；mbta/1 = TLS 1.3 传输已除名，docs/plan-quic-upgrade.md §7）。
// 应用层密码 profile（intl/gm）与传输层正交（spec §9.5），MUST 显式配置——
// 本包不设默认（零值 Profile 在构造期报错）。
package quic
