package conformance

// preauth_test.go：握手总时限（审查 2026-11-23 P1-1 回归）。
//
// transport 的 pre-auth 逐帧读超时只约束「静默」：未认证对端保持连接但持续发送
// 无害帧、或反复重试 HELLO，即可无限占用并发槽位。握手总时限约束「总时长」——
// 从连接进入到 HELLO 处理完成的上限；认证完成后连接不再受它约束。

import (
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
)

// TestPreAuth_HandshakeDeadlineCutsUnauthenticatedPeer 未认证对端在总时限内没有完成
// HELLO：Handle 以错误结束（上层据此拆连接），不等到逐帧读超时或永远。
func TestPreAuth_HandshakeDeadlineCutsUnauthenticatedPeer(t *testing.T) {
	const budget = 150 * time.Millisecond
	start := time.Now()
	env := startHandlerOnly(t, envConfig{preAuthHandshakeTimeout: budget})
	// 不发 HELLO；持续发送无害的 PING，证明逐帧读超时（约束静默）拦不住它。
	stop := make(chan struct{})
	senderDone := make(chan struct{})
	t.Cleanup(func() {
		// 先于 runHandler 的收尾执行（LIFO）：必须等发送 goroutine 退出后，底层
		// FakeTransport 才能关闭 ControlIn——否则阻塞在发送上的 goroutine 会 panic。
		close(stop)
		<-senderDone
	})
	go func() {
		defer close(senderDone)
		ticker := time.NewTicker(budget / 4)
		defer ticker.Stop()
		ping, err := core.Encode(&core.PingMsg{TimeUnixNs: 1})
		if err != nil {
			return
		}
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				select {
				case env.tr.ControlIn <- env.SealControl(core.TypePing, ping):
				case <-stop:
					return
				}
			}
		}
	}()

	waitHandleReturn(t, env, true, 5*time.Second)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Handle returned after %v; want ≈ handshake budget %v", elapsed, budget)
	}
}

// TestPreAuth_HandshakeDeadlineNotAppliedAfterAuth 认证完成后连接不受握手总时限
// 约束：空闲超过总时限后仍然存活（PING → PONG）。
func TestPreAuth_HandshakeDeadlineNotAppliedAfterAuth(t *testing.T) {
	const budget = 150 * time.Millisecond
	env := startEnv(t, envConfig{preAuthHandshakeTimeout: budget})

	// 认证后持续保活，跨度超过总时限的数倍；连接一旦被握手时限误切，PING 得不到
	// PONG 且 Handle 已返回。
	ticker := time.NewTicker(budget)
	defer ticker.Stop()
	for i := range 4 {
		<-ticker.C
		ping, err := core.Encode(&core.PingMsg{TimeUnixNs: int64(i)})
		if err != nil {
			t.Fatal(err)
		}
		select {
		case env.tr.ControlIn <- env.SealControl(core.TypePing, ping):
		case <-env.done:
			t.Fatalf("connection ended %d × budget after authentication（握手总时限被用在了认证后的连接上）", i+1)
		}
		pongF := AwaitFrame(t, env, core.TypePong, 2*time.Second)
		var pong core.PongMsg
		if err := core.Decode(pongF.Payload, &pong); err != nil {
			t.Fatalf("decode pong: %v", err)
		}
		if pong.GetTimeUnixNs() != int64(i) {
			t.Errorf("pong echo = %d, want %d", pong.GetTimeUnixNs(), i)
		}
	}
}
