package core

// send_option.go：per-call 发送选项（变参 SendOption 的聚合目标）。
// 仅含可选字段，零值即「不启用任何选项」。

// SendOption 是发送类 API 的 per-call 选项（参照 ClientOption 的函数式选项范式）。
// 变参形态保证不传 opts 的调用零改动。
type SendOption func(*SendConfig)

// SendConfig 承载 per-call 发送选项，是变参 SendOption 的聚合目标。
type SendConfig struct {
	// Correlation 是 batch 的对账句柄（Batch.correlation，proto field 2）：服务端
	// 原样回显到 RESULT.Correlation 与 sink 的 BatchMeta.Correlation。跨连接
	// at-least-once 收敛的约定幂等键——发送方为重投批次携带恒定值，接收方按
	// (agent, correlation) 去重（见 [CorrelationDeduper]）。空串 = 不携带。
	Correlation string
}

// WithCorrelation 携带 batch 对账句柄（Batch.correlation）。服务端不解释不存储，
// 原样回显到 RESULT.Correlation 与 sink 的 BatchMeta.Correlation。
//
// 用途：跨连接 at-least-once 收敛（spec §11.6）——RESULT 丢失、连接中断或 released
// 重投时，发送方以恒定 correlation 重发，接收方按 (agent, correlation) 幂等去重
// （参考 [NewCorrelationDeduper]）。空串（默认）= 不携带。
func WithCorrelation(id string) SendOption {
	return func(sc *SendConfig) {
		sc.Correlation = id
	}
}

// ApplySendOptions 聚合变参为 SendConfig，供各发送层统一解析。
// 显式导出以便 internal/protocol 层跨包调用。
func ApplySendOptions(opts []SendOption) SendConfig {
	var sc SendConfig
	for _, opt := range opts {
		opt(&sc)
	}
	return sc
}
