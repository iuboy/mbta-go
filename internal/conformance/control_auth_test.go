package conformance

// control_auth_test.go：控制平面认证（P1-5 完整解，方案 A——控制帧 MAC 尾接）
// 的负路径一致性。裁决：MAC 失败/序号重放 = control_auth_bad + 拆连（fail-closed）；
// 未认证会话（密钥未派生）与未注册类型为豁免面（skip 语义不变）。

import (
	"context"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/protocol"
)

// sealPing 构造一个（可选篡改的）密封 PING 帧。
func sealPing(t *testing.T, e *testEnv, tamper func(payload []byte) []byte) core.Frame {
	t.Helper()
	ping, err := core.Encode(&core.PingMsg{TimeUnixNs: time.Now().UnixNano(), Nonce: []byte{0x42}})
	if err != nil {
		t.Fatal(err)
	}
	if tamper != nil {
		ping = tamper(ping)
	}
	return e.SealControl(core.TypePing, ping)
}

// TestControlAuth_TamperedPayloadTeardown 负路径：payload 篡改（合法 trailer
// + 被改 payload）→ MAC 不匹配 → control_auth_bad 拆连。
func TestControlAuth_TamperedPayloadTeardown(t *testing.T) {
	env := startEnv(t, envConfig{})
	sealed := sealPing(t, env, nil)
	// 篡改 payload 首字节（保持 trailer 不动——attacker 能改字节但不能重算 MAC）。
	sealed.Payload[0] ^= 0xFF
	env.tr.ControlIn <- sealed

	select {
	case err := <-env.handleErr:
		if core.CodeNumOf(err) != core.CodeControlAuthBad {
			t.Errorf("handle err code = %d (%s), want control_auth_bad",
				core.CodeNumOf(err), core.CodeName(core.CodeNumOf(err)))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after tampered control frame")
	}
	// 服务端拆除前回 ABORT(control_auth_bad)。
	abortF := AwaitFrame(t, env, core.TypeAbort, 5*time.Second)
	var ab core.AbortMsg
	if err := core.Decode(abortF.Payload, &ab); err != nil {
		t.Fatalf("decode abort: %v", err)
	}
	if ab.GetCode() != core.CodeControlAuthBad {
		t.Errorf("abort code = %d (%s), want control_auth_bad",
			ab.GetCode(), core.CodeName(ab.GetCode()))
	}
}

// TestControlAuth_ReplayedSeqTeardown 负路径：同 seq 重放（合法帧整帧重发）→
// 严格递增判定拒绝 → control_auth_bad 拆连。
func TestControlAuth_ReplayedSeqTeardown(t *testing.T) {
	env := startEnv(t, envConfig{})
	sealed := sealPing(t, env, nil)
	env.tr.ControlIn <- sealed // 首发合法

	// 等 PONG 证明首发通过（服务端 seq 窗口已推进）。
	pongF := AwaitFrame(t, env, core.TypePong, 5*time.Second)
	_ = pongF

	env.tr.ControlIn <- sealed // 整帧重放

	select {
	case err := <-env.handleErr:
		if core.CodeNumOf(err) != core.CodeControlAuthBad {
			t.Errorf("handle err code = %d (%s), want control_auth_bad（重放必须拆连）",
				core.CodeNumOf(err), core.CodeName(core.CodeNumOf(err)))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after replayed control frame")
	}
}

// TestControlAuth_WrongDirectionKeyRejected 负路径：用发送方向密钥伪造
// 「对端发来」的帧（方向混淆）→ MAC 不匹配 → 拆连。
func TestControlAuth_WrongDirectionKeyRejected(t *testing.T) {
	env := startEnv(t, envConfig{})
	ping, err := core.Encode(&core.PingMsg{TimeUnixNs: time.Now().UnixNano(), Nonce: []byte{0x43}})
	if err != nil {
		t.Fatal(err)
	}
	// 用 S→C 密钥伪造 C→S 方向的帧（模拟攻击者持有 S2C 泄露密钥注入
	// COMMAND_ACK/RESULT 类帧——服务端以 C2S 密钥校验，必然不匹配）。
	forged := MakeFrame(core.TypeResult, core.SealControlFrame(
		env.cfg.profile, env.keys.S2CCtrlMACKey, core.TypeResult, ping, 1))
	env.tr.ControlIn <- forged

	select {
	case err := <-env.handleErr:
		if core.CodeNumOf(err) != core.CodeControlAuthBad {
			t.Errorf("handle err code = %d (%s), want control_auth_bad（方向混淆必须拒绝）",
				core.CodeNumOf(err), core.CodeName(core.CodeNumOf(err)))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after direction-confused frame")
	}
}

// TestControlAuth_PreAuthFramesExempt 豁免面：密钥派生前到达的未注册控制帧
// 按跳过语义处置（不拆连），连接可继续完成握手。
func TestControlAuth_PreAuthFramesExempt(t *testing.T) {
	cfg := envConfig{}
	cfg.normalize()
	env := startHandlerOnly(t, cfg)
	// 密钥未派生：未注册类型帧到达 → skip + count（§1.2），连接存活。
	env.tr.ControlIn <- MakeFrame(0x5A, []byte("pre-auth-unknown"))

	// 随后正常 HELLO → 握手成功 = 豁免面未误伤。
	completeHandshake(t, env, cfg)
	if env.ack == nil {
		t.Fatal("handshake failed after pre-auth unknown frame")
	}
}

// TestControlAuth_C2SFramesSealed 正路径：C→S 控制帧（COMMAND_ACK）带合法
// trailer 时被正常处理（负路径的镜像——证明豁免面没有放松成「不验所有帧」）。
func TestControlAuth_C2SFramesSealed(t *testing.T) {
	reg := protocol.NewCommandRegistry()
	env := startCmdEnv(t, reg, cmdCaps)
	confirmCmdSession(t, env)

	type res struct {
		ack *corepb.ControlCommandAck
		err error
	}
	ch := make(chan res, 1)
	go func() {
		ack, err := reg.SendCommand(context.Background(), env.cfg.agentID,
			&corepb.ControlCommand{CommandId: "cmd-auth-pos"})
		ch <- res{ack, err}
	}()

	f := AwaitFrame(t, env, core.TypeCommand, 5*time.Second)
	var sentCmd corepb.ControlCommand
	if err := core.Decode(f.Payload, &sentCmd); err != nil {
		t.Fatalf("decode command: %v", err)
	}
	// 模拟 agent：C→S COMMAND_ACK 以合法 trailer 回执。
	ackPayload, err := core.Encode(&corepb.ControlCommandAck{
		CommandId: "cmd-auth-pos", Code: corepb.CommandAckCode_COMMAND_ACK_CODE_APPLIED,
	})
	if err != nil {
		t.Fatalf("encode ack: %v", err)
	}
	env.tr.ControlIn <- env.SealControl(core.TypeCommandAck, ackPayload)

	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("SendCommand: %v", r.err)
		}
		if r.ack.GetCode() != corepb.CommandAckCode_COMMAND_ACK_CODE_APPLIED {
			t.Errorf("ack code = %v, want APPLIED", r.ack.GetCode())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for SendCommand return")
	}
}
