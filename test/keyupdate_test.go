//go:build integration

package mbta_test

// keyupdate_test.go：mbta/2（QUIC + RFC 8998 国密分支）跨多次 QUIC 密钥更新的长跑。
//
// QUIC 每收发约 10 万个 1-RTT 包做一次密钥更新（RFC 9001 §6；首个更新在 100 包
// 后）。2026-12 审查 P0-1：quic-go fork 的 GM 1-RTT AEAD 让头部保护密钥随流量
// 密钥一起轮换，违反 RFC 9001 §5.4（头部保护密钥整个连接不变）。先到阈值的一端
// 轮换后，对端用旧密钥解不开新包的头部——读不到 key phase 位就无从识别这次更新
// 并跟进，双向从此全部丢弃，直到空闲超时（默认 60s）。
//
// 现有的用例与默认时长的基准都只跑几秒、远不到 10 万包，所以从没触发。本用例让
// facade 客户端在没有 MBTA credit 背压的条件下持续发送大批次，直到跨过多次更新。
//
// 为什么这个流量形态在有缺陷的实现上卡死：客户端包数是服务端的约 8.5 倍（服务端
// 只回 RESULT 与 ACK-only 包），总是客户端先到阈值。它轮换之后，服务端的接收计数
// 冻结（新包解不开），发送计数只能靠重传在途的少量 RESULT 包与 PTO 探测包累加，
// 追不上阈值——于是永远停在旧相位。小批次下两端计数接近，服务端有时会碰巧同时
// 轮换而侥幸存活（审查实测 9 次里活 1 次），所以这里必须用大批次。

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"

	mbtago "github.com/iuboy/mbta-go"
	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
)

// TestIntegration_V1_GMKeyUpdates 在 mbta/2 上连续发送 3000 个大批次（约 22 万个
// QUIC 包，回环实测跨 6 个密钥阶段），断言每一批都拿到 accepted RESULT。
func TestIntegration_V1_GMKeyUpdates(t *testing.T) {
	const (
		signals  = 100 // 每批 100 条 LogRecord
		bodySize = 1 << 10
		// 每批约 104KB 线上数据。QUIC 包载荷不超过路径 MTU，每批至少约 72 个包
		// （回环实测 74 个）：3000 批至少 21 万包——首个更新在 100 包后，之后 10
		// 万包、20 万包各至少一次。批数就此打住：-race 下每千批约 8 秒。
		batches = 3000
		// 单批写超时：缺陷下数据面卡死时在这里失败，而不是等 60s 空闲超时。
		sendTimeout = 15 * time.Second
		// 尾部收敛：RESULT 回调与 sink 投递都是异步的。
		settleTimeout = 30 * time.Second
	)

	tok, agentID := "bench-tok", "bench-agent"
	sink := &batchRecorder{}
	srv := startServer(t, append(v1ServerOpts(tok, agentID),
		mbtago.WithPolicy(benchServerPolicy()), // 16384 批额度：发送全程不受 credit 背压
		mbtago.WithSink(core.SinkOptions{}, sink.handler),
		mbtago.WithSinkQueue(8192, 256<<20))...)
	client := benchFacadeClient(t, srv.Addr())
	results := newResultCollector()
	client.SetResultHandler(results.handler)
	batch := randomLogs(t, signals, bodySize)
	assertIncompressible(t, batch)

	start := time.Now()
	for i := 1; i <= batches; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
		_, err := client.SendOTLP(ctx, batch)
		cancel()
		if err != nil {
			t.Fatalf("batch %d/%d（已发约 %d 个 QUIC 包）: %v", i, batches, i*72, err)
		}
	}

	if !results.waitCount(batches, settleTimeout) {
		t.Fatalf("RESULT 回调 = %d，want %d（发送耗时 %s）", results.count.Load(), batches, time.Since(start).Round(time.Millisecond))
	}
	want := corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()
	results.mu.Lock()
	for seq, level := range results.seen {
		if level != want {
			t.Errorf("seq %d 的 RESULT = %s，want %s", seq, level, want)
		}
	}
	results.mu.Unlock()
	if !sink.waitCount(int64(batches), settleTimeout) {
		t.Errorf("sink 收到 %d 批，want %d", sink.count.Load(), batches)
	}
	t.Logf("sent %d batches (%d signals × %dB) over mbta/2 in %s; all RESULTs accepted",
		batches, signals, bodySize, time.Since(start).Round(time.Millisecond))
}

// randomLogs 构造 n 条 LogRecord 的 OTLP LogsData，每条 body 为 bodySize 字节互不
// 相同的伪随机内容（固定种子，可复现）。与 benchLogs 的 'x' 平铺不同：随机内容
// 不可压缩，每批在线上保持约 n×bodySize，QUIC 包数才与批数成正比——可压缩载荷会
// 让同样的批数只产生几十个包，就跨不到密钥更新阈值。
func randomLogs(t *testing.T, n, bodySize int) *logspb.LogsData {
	t.Helper()
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // 确定性测试数据，不需要密码学随机
	// 整批一个随机缓冲：n 条记录共用同一个 body 的话，批次内部高度重复，照样
	// 被 ZSTD 压掉。
	raw := make([]byte, n*bodySize)
	if _, err := rng.Read(raw); err != nil {
		t.Fatalf("generate payload: %v", err)
	}
	now := uint64(time.Now().UnixNano())
	recs := make([]*logspb.LogRecord, n)
	for i := range recs {
		recs[i] = &logspb.LogRecord{
			TimeUnixNano:   now,
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			Body:           &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: raw[i*bodySize : (i+1)*bodySize]}},
		}
	}
	return &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
	}}}
}

// assertIncompressible 守住本用例的前提：客户端对 ≥4KB 的 batch 一律选 ZSTD
// （CoreClient.pickCompression），批次只要能被压缩，线上字节数与 QUIC 包数就同
// 比例缩水，本用例就跨不到密钥更新阈值——那样它会在有缺陷的实现上照样通过。
func assertIncompressible(t *testing.T, batch *logspb.LogsData) {
	t.Helper()
	raw, err := proto.Marshal(batch)
	if err != nil {
		t.Fatalf("marshal batch: %v", err)
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	defer enc.Close()
	compressed := enc.EncodeAll(raw, nil)
	if len(compressed) < len(raw)*95/100 {
		t.Fatalf("测试载荷可压缩：%d → %d 字节，本用例将跨不到密钥更新阈值", len(raw), len(compressed))
	}
	// QUIC 包载荷不超过路径 MTU（quic-go 上限 1452B）：由此得到每批包数的下界。
	t.Logf("batch %d bytes (zstd %d) → ≥%d QUIC packets per batch", len(raw), len(compressed), (len(raw)+1451)/1452)
}
