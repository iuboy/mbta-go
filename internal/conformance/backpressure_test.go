package conformance

// backpressure_test.go：可靠通道背压契约（审查 P1-2 回归）。
//
// 并发槽（batchSem）满时阻塞等槽位（背压传回发送端），而不是 released 直拒——
// 直拒会把攒批突发（credit 窗口 64 > 并发 8）变成大规模重投（实测约一半批次
// 首投被拒）。修复后同场景全部批次最终投递成功，零 released。

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
)

// TestBackpressure_NoCapacityRejection 突发 32 批（窗口 64 > 并发 8，sink 捕获
// done 但延迟放行）：全部 accepted（零 released——旧行为会在 sem 满时立刻
// released 直拒），放行后全部 durable。
func TestBackpressure_NoCapacityRejection(t *testing.T) {
	const batches = 32

	var mu sync.Mutex
	dones := make([]func(core.Outcome), 0, batches)
	sink := func(_ context.Context, ev core.BatchEvent, done func(core.Outcome)) {
		mu.Lock()
		dones = append(dones, done)
		mu.Unlock()
		// 不阻塞：done 的调用时机由测试在确认「32 个全部入队（accepted=32）」
		// 后统一放行——若在 handler 内等待全部到齐，8 个并发槽会被自身死锁
		// （后 24 帧永远进不了 processBatch）。
	}

	results := newResultLog()
	cfg := envConfig{
		initialCreditBatches: 64, // 窗口 64：让攒批突发越过并发槽 8（旧行为的拒绝现场）
		initialCreditBytes:   1 << 30,
		ackMode:              corepb.AckMode_ACK_MODE_DURABLE,
		sinkOpts:             core.SinkOptions{Durable: true},
		sink:                 sink,
	}
	cc, _ := startClientEnvCfg(t, cfg, false)
	cc.SetResultHandler(results.add)

	ctx := context.Background()
	for range batches {
		if _, err := cc.SendBatch(ctx, signalsOf(t, 1, "backpressure-probe")); err != nil {
			t.Fatalf("send: %v", err)
		}
	}

	accepted := corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()
	// 全部 accepted = 并发满时零拒绝（旧代码此处已出现 released）。
	if !results.waitFor(10*time.Second, func() bool { return results.countLevel(accepted) == batches }) {
		released := results.countLevel(corepb.ResultLevel_RESULT_LEVEL_RELEASED.String())
		t.Fatalf("accepted results = %d, want %d；released=%d（容量拒绝回归）",
			results.countLevel(accepted), batches, released)
	}
	if n := results.countLevel(corepb.ResultLevel_RESULT_LEVEL_RELEASED.String()); n != 0 {
		t.Fatalf("released results = %d, want 0（并发满必须背压而非拒绝）", n)
	}

	// 等 32 个 sink handler 全部执行（accepted 只证明入队；worker 可能未跑完），
	// 再统一放行——过早读 dones 会漏掉尚未执行的 handler（其 done 永不调用，
	// 落入 sink deadline 合成 released）。
	waitCond := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(dones) == batches
	}
	if !waitForCond(10*time.Second, waitCond) {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("sink handlers executed = %d, want %d", len(dones), batches)
	}
	mu.Lock()
	toRelease := append([]func(core.Outcome){}, dones...)
	mu.Unlock()
	for _, done := range toRelease {
		done(core.Outcome{Level: core.OutcomeDurable})
	}
	durable := corepb.ResultLevel_RESULT_LEVEL_DURABLE.String()
	if !results.waitFor(10*time.Second, func() bool { return results.countLevel(durable) == batches }) {
		t.Fatalf("durable results = %d, want %d", results.countLevel(durable), batches)
	}
}

// waitForCond 轮询等待 cond 为真（独立于 resultLog.waitFor——本文件的等待点）。
func waitForCond(timeout time.Duration, cond func() bool) bool {
	deadline := time.After(timeout)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if cond() {
			return true
		}
		select {
		case <-tick.C:
		case <-deadline:
			return cond()
		}
	}
}
