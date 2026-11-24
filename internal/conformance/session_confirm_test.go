package conformance

// session_confirm_test.go：会话密钥确认契约（审查 P1-3 回归）。
//
// HELLO 可被原样重放（重放者无临时私钥、无法封装任何合法 Envelope）——若
// HELLO_ACK 发出即视为已认证，重放会话会接管该 agent 的 SessionConnected 事件
// 与命令路由（实测：COMMAND 投递到重放会话）。修复后两者的派发点移到首个
// 成功解密的 data 帧（confirmSessionKeys），本文件锁定该行为：
//
//   - 重放 HELLO：收到 HELLO_ACK，但零会话事件、零命令路由；
//   - 合法会话密钥确认后：CONNECTED 恰一次，SendCommand 命中合法连接。

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/protocol"
)

// TestReplay_NoSessionNoCommands 重放 HELLO 的会话不得产生会话事件，也不得
// 接管命令路由；密钥确认后命令命中合法连接。
func TestReplay_NoSessionNoCommands(t *testing.T) {
	var mu sync.Mutex
	var connected int
	events := make(chan core.SessionEvent, 16)

	reg := protocol.NewCommandRegistry()
	shared := &protocol.EpochAllocator{}
	cfg := envConfig{
		clientCaps: []string{core.CapControlCommands, core.CapTraceContext},
		serverCaps: []string{core.CapControlCommands, core.CapTraceContext},
		commands:   reg,
		epochs:     shared,
	}
	cfg.normalize()
	// 固定身份：重放与合法连接共享同一 agent/token（重放攻击的前提）。
	cfg.agentID = "replay-probe-agent"
	cfg.token = "replay-probe-token"
	cfg.onSession = func(ev core.SessionEvent) {
		mu.Lock()
		if ev.Type == core.SessionConnected {
			connected++
		}
		mu.Unlock()
		events <- ev
	}

	// 合法客户端：持有私钥与 token。
	legit := startEnv(t, cfg)
	captured, err := core.Encode(legit.hello)
	if err != nil {
		t.Fatal(err)
	}
	// 密钥确认（发一批）→ CONNECTED + 命令注册。
	legit.sendBatch(t, 1, "key-confirmation", "")
	AwaitResult(t, legit.tr.Sent, 1, 5*time.Second)

	// 攻击者：新连接原样重放 HELLO 字节（无临时私钥）。
	replay := startHandlerOnly(t, cfg)
	replay.tr.ControlIn <- MakeFrame(core.TypeHello, captured)
	ackF := ReadFrame(t, replay.tr.Sent)
	if ackF.Header.Type != core.TypeHelloAck {
		t.Fatalf("replay not acknowledged: type 0x%02x", ackF.Header.Type)
	}

	// 宽限期内重放会话不得产生任何会话事件（CONNECTED 总数保持 1）。
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	gotConnected := connected
	mu.Unlock()
	if gotConnected != 1 {
		t.Fatalf("CONNECTED events = %d, want 1（重放 HELLO 触发了会话确认）", gotConnected)
	}

	// 命令寻址命中合法连接：SendCommand 的 COMMAND 帧只出现在合法 Sent。
	cmdCtx, cancelCmd := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelCmd()
	ackCh := make(chan error, 1)
	go func() {
		_, err := reg.SendCommand(cmdCtx, cfg.agentID,
			&corepb.ControlCommand{CommandId: "cmd-replay-1", Payload: []byte(`{"probe":true}`)})
		ackCh <- err
	}()
	f := AwaitFrame(t, legit.tr.Sent, core.TypeCommand, 5*time.Second)
	var sentCmd corepb.ControlCommand
	if err := core.Decode(f.Payload, &sentCmd); err != nil {
		t.Fatalf("decode command: %v", err)
	}

	// 合法 env 注入 ACK（模拟 agent 应答）。
	ackPayload, aerr := core.Encode(&corepb.ControlCommandAck{
		CommandId: sentCmd.GetCommandId(), Code: corepb.CommandAckCode_COMMAND_ACK_CODE_APPLIED})
	if aerr != nil {
		t.Fatal(aerr)
	}
	legit.tr.ControlIn <- MakeFrame(core.TypeCommandAck, ackPayload)

	select {
	case err := <-ackCh:
		if err != nil {
			t.Fatalf("SendCommand: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for SendCommand return")
	}
	// 重放连接上不得有 COMMAND 潜行。
	if f2, ok := NextFrame(replay.tr.Sent, 200*time.Millisecond); ok && f2.Header.Type == core.TypeCommand {
		t.Fatal("COMMAND frame delivered to the replayed session（命令路由被重放会话接管）")
	}
}
