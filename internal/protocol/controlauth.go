package protocol

// controlauth.go：控制平面认证（审查 P1-5 完整解，方案 A——控制帧 MAC 尾接，
// 维护者裁决：MAC 失败拆连 / 一次全控制帧 / 命令默认关）。
//
// wire 契约见 core/controlframe.go；本文件提供双侧共用的密封/解封状态机：
//   - 发送：seq 分配与 transport 写同锁（保证 wire 顺序 = seq 顺序，接收侧
//     严格递增判定即防重放——可靠有序通道上无乱序）；
//   - 接收：MAC 校验 + seq 严格递增，失败恒 `control_auth_bad`（调用方拆连）。

import (
	"context"
	"sync"
	"sync/atomic"

	corepb "github.com/iuboy/mbta-go/corepb"

	"github.com/iuboy/mbta-go/core"
)

// ControlAuth 是单方向对的控制帧认证状态机（双侧各自构造：服务端
// send=S2C/recv=C2S，客户端相反）。
type ControlAuth struct {
	profile corepb.Profile

	sendKey []byte // 本端发送方向的 ctrl MAC 密钥
	recvKey []byte // 对端发送方向的 ctrl MAC 密钥

	// sendMu 串行化「seq 分配 + 密封 + 提交 transport」——seq 顺序 = wire 顺序
	// （transport 内部串行化保持提交顺序），接收侧严格递增判定因此成立。
	sendMu  sync.Mutex
	sendSeq atomic.Uint64

	// recvLast 是已接受的最高对端 seq。仅接收循环 goroutine 访问
	// （handler.controlLoop / CoreClient.ReadControlLoop 均单 goroutine）。
	recvLast uint64
}

// NewControlAuth 构造控制认证状态机（sendKey/recvKey 来自 SessionKeys 的
// C2SCtrlMACKey/S2CCtrlMACKey，按方向交叉取用）。**防御性拷贝**：SessionKeys
// 的 Wipe（Handle 收尾）清零原字节后，收尾路径（releaseStuck 的 released
// 回执、teardown ABORT）仍须以同值密钥密封——控制认证密钥的生存期与
// ControlAuth 绑定，由 [ControlAuth.Zero] 显式终结。
func NewControlAuth(p corepb.Profile, sendKey, recvKey []byte) *ControlAuth {
	a := &ControlAuth{
		profile: p,
		sendKey: append([]byte(nil), sendKey...),
		recvKey: append([]byte(nil), recvKey...),
	}
	a.sendSeq.Store(0)
	return a
}

// 生存期说明：控制认证密钥副本（独立拷贝）与 ControlAuth 同生共死——刻意
// **不随** SessionKeys.Wipe / 显式 Zero 清零。原因：CREDIT 攒批 flush 定时器
// 可在 Handle 返回之后才触发发送（收尾回执同样如此），这些帧必须以同值密钥
// 密封才能通过对端校验；清零点不存在「此后无控制帧发送」的保证。副本随
// handler 对象一起被 GC 回收（与客户端侧 SessionKeys 不擦除的缓解性质声明
// 相同，见 core.SessionKeys.Wipe doc）。

// enabled 报告认证是否就绪（密钥派生完成）。nil 接收器安全（pre-auth 豁免面）。
func (a *ControlAuth) enabled() bool {
	return a != nil && len(a.sendKey) > 0 && len(a.recvKey) > 0
}

// Send 密封并提交一个控制帧（typ 必须 ∈ 密封面：豁免面由调用侧不走本方法）。
// writeFn 是传输提交原语（服务端 SendControlFrame / 客户端 WriteFrame 的
// 适配闭包），在 sendMu 临界区内调用。
func (a *ControlAuth) Send(ctx context.Context, writeFn func(context.Context, uint8, []byte) error, typ uint8, payload []byte) error {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	seq := a.sendSeq.Add(1)
	return writeFn(ctx, typ, core.SealControlFrame(a.profile, a.sendKey, typ, payload, seq))
}

// Unwrap 校验并剥离对端控制帧的 trailer，返回原 payload。seq 非严格递增
// （重放/乱序）与 MAC 不匹配同罪：恒 `control_auth_bad`（调用方拆连）。
func (a *ControlAuth) Unwrap(typ uint8, wire []byte) ([]byte, error) {
	payload, seq, err := core.OpenControlFrame(a.profile, a.recvKey, typ, wire)
	if err != nil {
		return nil, err
	}
	if seq <= a.recvLast {
		return nil, core.NewError(core.ErrCodeControlAuthBad,
			"control frame seq not strictly increasing (replay or reorder)")
	}
	a.recvLast = seq
	return payload, nil
}
