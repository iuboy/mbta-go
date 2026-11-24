package conformance

// close_drain_test.go：优雅关闭不丢数据（审查 2026-11-23 P0-1 回归）。
//
// 「发完即 Close」时，CLOSE 先于 BATCH 被服务端处理是常态交错（QUIC 上两者走不同
// stream，TCP 上控制路径快于数据路径）。修复前：服务端一进入 Draining 就把积压的
// BATCH 当作排空期新 seq 释放、或随 data loop 退出被直接遗弃；客户端排空中连接一断
// 就清账本，在途批次没有任何通知。修复后的断言：
//
//   - 服务端：CLOSE 之前到达的 BATCH 全部被投递并得到终态 RESULT；
//   - 客户端：发完即 Close 不丢批次；
//   - 客户端：排空被打断（连接中断 / 排空超时）时，未终态批次逐个以 "unknown" 上报；
//   - CLOSE 携带与本端 DrainTimeout 一致的排空预算。

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/protocol"
)

// gatedTransport 让 data 帧在 CLOSE 之后才被 dataLoop 取走：帧已到达（DataIn 里），
// 但闸门打开前 dataLoop 看不见它们；control 帧照常透传。以此确定性地构造「CLOSE 的
// 处置快于 data 面积压」——真实传输上这是调度竞态，无法稳定复现。
type gatedTransport struct {
	*FakeTransport
	gate      chan struct{} // 关闭 = 放行
	openOnce  sync.Once
	closeSeen chan struct{} // controlLoop 取走 CLOSE 时关闭
	seenOnce  sync.Once
}

func newGatedTransport() *gatedTransport {
	return &gatedTransport{
		FakeTransport: NewFakeTransport(),
		gate:          make(chan struct{}),
		closeSeen:     make(chan struct{}),
	}
}

// open 放行 data 面（幂等）。
func (g *gatedTransport) open() {
	g.openOnce.Do(func() { close(g.gate) })
}

// RecvDataFrame 在闸门打开前不返回任何帧。
func (g *gatedTransport) RecvDataFrame(ctx context.Context) (core.Frame, error) {
	select {
	case <-g.gate:
	case <-ctx.Done():
		return core.Frame{}, ctx.Err()
	}
	return g.FakeTransport.RecvDataFrame(ctx)
}

// RecvControlFrame 透传 control 帧，并在 controlLoop 取走 CLOSE 时发信号。
func (g *gatedTransport) RecvControlFrame(ctx context.Context) (core.Frame, error) {
	f, err := g.FakeTransport.RecvControlFrame(ctx)
	if err == nil && f.Header.Type == core.TypeClose {
		g.seenOnce.Do(func() { close(g.closeSeen) })
	}
	return f, err
}

// DataQuiescent 实现 protocol.DataQuiescer：闸门未开时 data 面不可能静默（dataLoop
// 取不到积压帧）；打开后与底层一致。
func (g *gatedTransport) DataQuiescent() bool {
	select {
	case <-g.gate:
		return len(g.DataIn) == 0
	default:
		return false
	}
}

// resultLog 是线程安全的结果回调记录（seq → level 序列，保持到达序）。
type resultLog struct {
	mu     sync.Mutex
	levels map[uint64][]string
	corr   map[uint64]string
	notify chan struct{} // 每次回调发一次信号（缓冲 1）
}

func newResultLog() *resultLog {
	return &resultLog{
		levels: make(map[uint64][]string),
		corr:   make(map[uint64]string),
		notify: make(chan struct{}, 1),
	}
}

func (l *resultLog) add(seq uint64, level string, _ uint32, correlation string) {
	l.mu.Lock()
	l.levels[seq] = append(l.levels[seq], level)
	l.corr[seq] = correlation
	l.mu.Unlock()
	select {
	case l.notify <- struct{}{}:
	default:
	}
}

// correlationOf 返回 seq 最近一次回调携带的 correlation 回显。
func (l *resultLog) correlationOf(seq uint64) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.corr[seq]
}

// lastLevel 返回 seq 最近一次回调的 level；没有回调返回空串。
func (l *resultLog) lastLevel(seq uint64) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	seqs := l.levels[seq]
	if len(seqs) == 0 {
		return ""
	}
	return seqs[len(seqs)-1]
}

// countLevel 返回 level 的回调总数。
func (l *resultLog) countLevel(level string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, seqs := range l.levels {
		for _, s := range seqs {
			if s == level {
				n++
			}
		}
	}
	return n
}

// waitFor 在 timeout 内等到 cond 为真（回调信号驱动，另有短周期兜底轮询——信号可能
// 已被前一次等待消费）。
func (l *resultLog) waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.After(timeout)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if cond() {
			return true
		}
		select {
		case <-l.notify:
		case <-tick.C:
		case <-deadline:
			return cond()
		}
	}
}

// closeRecorder 包装客户端管道，记录客户端写出的 CLOSE 帧载荷（密封态——
// P1-5 控制面认证使 C→S 控制帧带认证 trailer；断言侧剥固定长 trailer）。
type closeRecorder struct {
	*clientPipeTransport
	mu     sync.Mutex
	closes [][]byte
}

func newCloseRecorder(p *clientPipeTransport) *closeRecorder {
	return &closeRecorder{clientPipeTransport: p}
}

// WriteFrame 透传并截留 CLOSE 帧（密封态原样记录）。
func (p *closeRecorder) WriteFrame(ctx context.Context, typ uint8, payload []byte) error {
	if typ == core.TypeClose {
		cp := append([]byte(nil), payload...)
		p.mu.Lock()
		p.closes = append(p.closes, cp)
		p.mu.Unlock()
	}
	return p.clientPipeTransport.WriteFrame(ctx, typ, payload)
}

// assertCloseBudget 断言客户端恰好发出一个 CLOSE，且 drain_timeout_ms == want
// （剥去控制面认证 trailer 后解码）。
func (p *closeRecorder) assertCloseBudget(t *testing.T, want uint32) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.closes) != 1 {
		t.Fatalf("CLOSE frames written = %d, want 1", len(p.closes))
	}
	wire := p.closes[0]
	if len(wire) < core.ControlTrailerLen {
		t.Fatalf("close payload %dB shorter than auth trailer %dB", len(wire), core.ControlTrailerLen)
	}
	var c core.CloseMsg
	if err := core.Decode(wire[:len(wire)-core.ControlTrailerLen], &c); err != nil {
		t.Fatalf("decode close: %v", err)
	}
	if c.GetDrainTimeoutMs() != want {
		t.Errorf("CLOSE.drain_timeout_ms = %d, want %d（排空预算须与本端 DrainTimeout 一致）",
			c.GetDrainTimeoutMs(), want)
	}
}

// deadPipe 在「连接中断」后让客户端读循环得到 EOF（模拟对端关闭 / 网络中断）。
type deadPipe struct {
	*clientPipeTransport
	dead chan struct{}
}

// ReadFrame 透传服务端帧；连接中断后不再投递任何帧，直接 EOF。
func (p *deadPipe) ReadFrame(ctx context.Context) (core.Frame, error) {
	select {
	case <-p.dead:
		return core.Frame{}, io.EOF
	default:
	}
	select {
	case <-p.dead:
		return core.Frame{}, io.EOF
	case f, ok := <-p.tr.Sent:
		select {
		case <-p.dead:
			return core.Frame{}, io.EOF
		default:
		}
		if !ok {
			return core.Frame{}, io.EOF
		}
		return f, nil
	case <-ctx.Done():
		return core.Frame{}, ctx.Err()
	}
}

// collectResults 读取 n 个 RESULT 帧（跳过 CREDIT 等其他帧），按 ref_seq 归并。
func collectResults(t *testing.T, e *testEnv, n int, timeout time.Duration) map[uint64]*core.Result {
	t.Helper()
	out := make(map[uint64]*core.Result, n)
	for len(out) < n {
		f := AwaitFrame(t, e, core.TypeResult, timeout)
		var r core.Result
		if err := core.Decode(f.Payload, &r); err != nil {
			t.Fatalf("decode result: %v", err)
		}
		out[r.GetRefSeq()] = &r
	}
	return out
}

// waitHandleReturn 等待 Handle 返回并断言其返回值。
func waitHandleReturn(t *testing.T, env *testEnv, wantErr bool, timeout time.Duration) {
	t.Helper()
	select {
	case <-env.done:
	case <-time.After(timeout):
		t.Fatalf("handler did not return within %v", timeout)
	}
	err := <-env.handleErr
	if wantErr && err == nil {
		t.Fatal("Handle returned nil; want an error")
	}
	if !wantErr && err != nil {
		t.Errorf("Handle returned %v; want nil", err)
	}
}

// TestClose_DataBacklogBeforeCloseIsProcessed 服务端：CLOSE 之前到达的 BATCH 全部被
// 投递并得到 accepted——不得被当作排空期新 seq 释放，也不得被遗弃。
func TestClose_DataBacklogBeforeCloseIsProcessed(t *testing.T) {
	gtr := newGatedTransport()
	cfg := envConfig{initialCreditBatches: 8}
	cfg.normalize()
	sink := newSinkCapture()
	cfg.sink = sink.handler
	env := runHandler(t, cfg, gtr, gtr.FakeTransport)
	completeHandshake(t, env, env.cfg)

	const backlog = 4
	for seq := uint64(1); seq <= backlog; seq++ {
		env.sendBatch(t, seq, "arrived-before-close", "")
	}
	closePayload, err := core.Encode(&core.CloseMsg{Reason: "client closing", DrainTimeoutMs: 3000})
	if err != nil {
		t.Fatal(err)
	}
	env.tr.ControlIn <- env.SealControl(core.TypeClose, closePayload)

	// controlLoop 取到 CLOSE 的瞬间放行 data 面：此刻 4 帧仍是积压。
	select {
	case <-gtr.closeSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("controlLoop did not take the CLOSE frame")
	}
	gtr.open()

	results := collectResults(t, env, backlog, 5*time.Second)
	for seq := uint64(1); seq <= backlog; seq++ {
		r := results[seq]
		if r == nil {
			t.Fatalf("no RESULT for seq=%d（CLOSE 之前到达的 BATCH 被遗弃）", seq)
		}
		if r.GetLevel() != corepb.ResultLevel_RESULT_LEVEL_ACCEPTED {
			t.Errorf("seq=%d settled as %s code=%d; want accepted（积压被当作排空期新 seq 释放）",
				seq, r.GetLevel(), r.GetCode())
		}
	}
	sink.waitEvent(t, backlog, 5*time.Second)
	// CLOSE 是正常关闭：Handle 以 nil 收场。
	waitHandleReturn(t, env, false, 5*time.Second)
}

// TestClose_ClientFlushThenCloseIsLossless 客户端：「发 4 批后立即 Close」不丢批次。
// 握手由客户端自己完成（与下面两个客户端测试相同），服务端不另做测试侧握手。
func TestClose_ClientFlushThenCloseIsLossless(t *testing.T) {
	gtr := newGatedTransport()
	cfg := envConfig{initialCreditBatches: 8}
	cfg.normalize()
	sink := newSinkCapture()
	cfg.sink = sink.handler
	env := runHandler(t, cfg, gtr, gtr.FakeTransport)

	pipe := newCloseRecorder(newClientPipe(env.tr, false))
	cc := protocol.NewCoreClient(pipe, protocol.CoreClientConfig{
		AgentID:      env.cfg.agentID,
		Token:        env.cfg.token,
		Profile:      env.cfg.profile,
		DrainTimeout: 3 * time.Second,
	})
	cc.SetReadControlLoop(cc.ReadControlLoop)
	results := newResultLog()
	cc.SetResultHandler(results.add)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cc.Handshake(ctx); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cc.StartLifecycle()
	t.Cleanup(func() { _ = cc.Close() }) // LIFO：先于 runHandler 的收尾

	const batches = 4
	for range batches {
		if _, err := cc.SendOTLP(ctx, signalsOf(t, 1, "flush-then-close")); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	closeErr := make(chan error, 1)
	go func() { closeErr <- cc.Close() }()

	// 服务端取到 CLOSE 的瞬间放行 data 面：此刻 4 帧仍是积压。
	select {
	case <-gtr.closeSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("controlLoop did not take the CLOSE frame")
	}
	gtr.open()

	select {
	case err := <-closeErr:
		if err != nil {
			t.Errorf("Close() = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close() did not return")
	}
	sink.waitEvent(t, batches, 5*time.Second)
	for seq := uint64(1); seq <= batches; seq++ {
		if got := results.lastLevel(seq); got != corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String() {
			t.Errorf("seq=%d last level = %q; want accepted（发完即 Close 的批次丢失或结果不可知）", seq, got)
		}
	}
	pipe.assertCloseBudget(t, 3000)
}

// TestClose_DrainInterruptedReportsPendingAsUnknown 客户端：连接在终态 RESULT 到达
// 之前中断，在途批次逐个以 "unknown" 上报——不是静默丢失。
func TestClose_DrainInterruptedReportsPendingAsUnknown(t *testing.T) {
	sink := newSinkCapture()
	env := startHandlerOnly(t, envConfig{
		ackMode:  corepb.AckMode_ACK_MODE_DURABLE,
		sink:     sink.handler,
		sinkOpts: core.SinkOptions{Durable: true},
	})
	pipe := &deadPipe{clientPipeTransport: newClientPipe(env.tr, false), dead: make(chan struct{})}
	cc := protocol.NewCoreClient(pipe, protocol.CoreClientConfig{
		AgentID:      env.cfg.agentID,
		Token:        env.cfg.token,
		Profile:      env.cfg.profile,
		DrainTimeout: 3 * time.Second,
	})
	cc.SetReadControlLoop(cc.ReadControlLoop)
	results := newResultLog()
	cc.SetResultHandler(results.add)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cc.Handshake(ctx); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cc.StartLifecycle()
	t.Cleanup(func() { _ = cc.Close() }) // LIFO：先于 startHandlerOnly 的收尾

	const batches = 3
	for range batches {
		if _, err := cc.SendOTLP(ctx, signalsOf(t, 1, "inflight-when-link-drops")); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	sink.waitEvent(t, batches, 5*time.Second)
	accepted := corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()
	if !results.waitFor(5*time.Second, func() bool { return results.countLevel(accepted) == batches }) {
		t.Fatalf("accepted callbacks = %d, want %d", results.countLevel(accepted), batches)
	}

	close(pipe.dead) // 连接在终态 RESULT 到达之前中断

	if !results.waitFor(5*time.Second, func() bool { return results.countLevel(core.LocalResultUnknown) == batches }) {
		t.Fatalf("unknown callbacks = %d, want %d（在途批次在连接中断后没有任何通知）",
			results.countLevel(core.LocalResultUnknown), batches)
	}
	for seq := uint64(1); seq <= batches; seq++ {
		if got := results.lastLevel(seq); got != core.LocalResultUnknown {
			t.Errorf("seq=%d last level = %q; want %q", seq, got, core.LocalResultUnknown)
		}
	}
}

// TestClose_DrainTimeoutReportsPendingAsUnknown 客户端：Close 的排空超时后，仍未终态
// 的批次以 "unknown" 上报；Close 本身正常返回。服务端的 sink 扣住不返回，排空预算
// （CLOSE 携带，clamp 到 1s）耗尽后才对在途项发 released(server_draining)——客户端
// 的 200ms 排空窗口等不到它。
func TestClose_DrainTimeoutReportsPendingAsUnknown(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	sink := newSinkCapture()
	var env *testEnv // 先声明：sink 闭包在首次批次到达时捕获控制 MAC 密钥（env 已赋值）
	env = startHandlerOnly(t, envConfig{
		ackMode: corepb.AckMode_ACK_MODE_DURABLE,
		// handler 扣住不返回：服务端的 sink 排空要等满预算才放弃。
		sink: func(ctx context.Context, ev core.BatchEvent, done func(core.Outcome)) {
			env.CaptureCtrlKeys() // teardown 前捕获控制 MAC 密钥（收尾 Wipe 后读取用）
			sink.handler(ctx, ev, done)
			<-block
		},
		sinkOpts: core.SinkOptions{Durable: true},
	})
	pipe := newCloseRecorder(newClientPipe(env.tr, false))
	cc := protocol.NewCoreClient(pipe, protocol.CoreClientConfig{
		AgentID:      env.cfg.agentID,
		Token:        env.cfg.token,
		Profile:      env.cfg.profile,
		DrainTimeout: 200 * time.Millisecond,
	})
	cc.SetReadControlLoop(cc.ReadControlLoop)
	results := newResultLog()
	cc.SetResultHandler(results.add)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cc.Handshake(ctx); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cc.StartLifecycle()
	t.Cleanup(func() { _ = cc.Close() })

	const batches = 2
	for range batches {
		if _, err := cc.SendOTLP(ctx, signalsOf(t, 1, "inflight-at-drain-timeout")); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	sink.waitEvent(t, batches, 5*time.Second)
	accepted := corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()
	if !results.waitFor(5*time.Second, func() bool { return results.countLevel(accepted) == batches }) {
		t.Fatalf("accepted callbacks = %d, want %d", results.countLevel(accepted), batches)
	}

	start := time.Now()
	if err := cc.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("Close() took %v; want ≈ DrainTimeout", elapsed)
	}
	if !results.waitFor(3*time.Second, func() bool { return results.countLevel(core.LocalResultUnknown) == batches }) {
		t.Fatalf("unknown callbacks = %d, want %d（排空超时后在途批次没有任何通知）",
			results.countLevel(core.LocalResultUnknown), batches)
	}
	pipe.assertCloseBudget(t, 1000) // 200ms clamp 到服务端下限 1s

	// 服务端：排空预算（1s）耗尽后对在途项发 released(server_draining)。
	results2 := collectResults(t, env, batches, 5*time.Second)
	for seq := uint64(1); seq <= batches; seq++ {
		r := results2[seq]
		if r == nil || r.GetLevel() != corepb.ResultLevel_RESULT_LEVEL_RELEASED || r.GetCode() != core.CodeServerDraining {
			t.Errorf("seq=%d drained as %v; want released(server_draining)", seq, r)
		}
	}
}
