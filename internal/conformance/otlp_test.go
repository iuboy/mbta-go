package conformance

// otlp_test.go：Batch OTLP 直通（批次 1）一致性断言。
//
//   - 端到端：SendOTLP(LogsData) → 服务端 DecodePayload 校验 → sink 类型化事件
//     （Meta.Kind/Encoding/SignalCount/Correlation）+ RESULT accepted + correlation
//     回显（P1-4）；
//   - 发送面守卫：不可承载的消息类型本地拒绝（不烧 seq/额度）；
//   - profiles 能力未协商：kind=PROFILES 本地拒绝（服务端同样拒绝，早失败）。

import (
	"context"
	"testing"
	"time"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	profilespb "go.opentelemetry.io/proto/slim/otlp/profiles/v1development"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
)

// otlpTestLogs 构造 n 条 LogRecord 的 LogsData（属性 key 合法）。
func otlpTestLogs(n int) *logspb.LogsData {
	recs := make([]*logspb.LogRecord, 0, n)
	for i := range n {
		recs = append(recs, &logspb.LogRecord{
			TimeUnixNano:   uint64(1_700_000_000_000_000_000 + i),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{
				StringValue: "otlp passthrough probe"}},
			Attributes: []*commonpb.KeyValue{{
				Key:   "probe.index",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: int64(i)}},
			}},
		})
	}
	return &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
	}}}
}

// profilesDataForTest 构造 n 条 Profile 的 ProfilesData（Development 信号——
// 内容对服务端不解释，仅需可解码 + 条数一致）。
func profilesDataForTest(n int) *profilespb.ProfilesData {
	profiles := make([]*profilespb.Profile, 0, n)
	for i := range n {
		profiles = append(profiles, &profilespb.Profile{ProfileId: []byte{
			byte(i >> 8), byte(i), 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a}})
	}
	return &profilespb.ProfilesData{ResourceProfiles: []*profilespb.ResourceProfiles{{
		ScopeProfiles: []*profilespb.ScopeProfiles{{Profiles: profiles}},
	}}}
}

// TestOTLP_PassthroughRoundTrip 直通端到端：SendOTLP(LogsData) → sink 类型化
// 事件 + correlation 透传 + RESULT accepted 回显。
// RESULT 断言走 SetResultHandler（客户端 ReadControlLoop 与测试争用 Sent 通道，
// 直接 AwaitResult 会与之竞争）。
func TestOTLP_PassthroughRoundTrip(t *testing.T) {
	sink := newSinkCapture()
	cc, _ := startClientEnv(t, nil, false, sink)
	results := newResultLog()
	cc.SetResultHandler(results.add)

	seq, err := cc.SendOTLP(context.Background(), otlpTestLogs(2), core.WithCorrelation("ord-otlp-1"))
	if err != nil {
		t.Fatalf("SendOTLP: %v", err)
	}
	if seq == 0 {
		t.Fatal("seq = 0")
	}

	ev := sink.waitEvent(t, 1, 5*time.Second)
	if ev.Logs == nil {
		t.Fatalf("sink event has no typed LogsData（直通未按类型供给）: %v", ev.Meta)
	}
	if got := len(ev.Logs.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()); got != 2 {
		t.Errorf("decoded log records = %d, want 2", got)
	}
	if ev.Meta.Kind != core.SignalKindLogs {
		t.Errorf("Meta.Kind = %v, want LOGS", ev.Meta.Kind)
	}
	if ev.Meta.Encoding != core.PayloadEncodingOTLPProtobuf {
		t.Errorf("Meta.Encoding = %v, want OTLP_PROTOBUF", ev.Meta.Encoding)
	}
	if ev.Meta.SignalCount != 2 {
		t.Errorf("Meta.SignalCount = %d, want 2（实际解码条数）", ev.Meta.SignalCount)
	}
	if ev.Meta.Correlation != "ord-otlp-1" {
		t.Errorf("Meta.Correlation = %q, want %q（correlation 直通断裂，审查 P1-4）", ev.Meta.Correlation, "ord-otlp-1")
	}
	if ev.Decoded != nil {
		t.Error("passthrough event must not carry a decoded SignalBatch")
	}

	// RESULT accepted + correlation 回显。
	accepted := corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()
	if !results.waitFor(5*time.Second, func() bool { return results.lastLevel(seq) == accepted }) {
		t.Fatalf("RESULT for seq=%d: last level = %q, want accepted", seq, results.lastLevel(seq))
	}
	if corr := results.correlationOf(seq); corr != "ord-otlp-1" {
		t.Errorf("RESULT correlation echo = %q, want %q", corr, "ord-otlp-1")
	}
}

// TestOTLP_SendGuards 发送面本地守卫：不可承载类型拒绝、profiles 未协商拒绝——
// 均在 seq 分配与 credit 消耗之前（失败后同实例可继续发送）。
func TestOTLP_SendGuards(t *testing.T) {
	sink := newSinkCapture()
	cc, _ := startClientEnv(t, nil, false, sink)

	// 不可承载类型。
	if _, err := cc.SendOTLP(context.Background(), &corepb.Batch{}); err == nil {
		t.Error("SendOTLP(non-Data message) accepted; want local rejection")
	}
	// profiles 未协商（默认 serverCaps 不含 profiles）。
	if _, err := cc.SendOTLP(context.Background(), profilesDataForTest(1)); err == nil {
		t.Error("SendOTLP(Profiles) accepted without profiles capability; want local rejection")
	}

	// 守卫路径不烧窗口：随后的合法发送仍被受理（额度未被失败消耗）。
	if _, err := cc.SendOTLP(context.Background(), otlpTestLogs(1), core.WithCorrelation("after-guards")); err != nil {
		t.Fatalf("SendOTLP after guards: %v", err)
	}
	ev := sink.waitEvent(t, 1, 5*time.Second)
	if ev.Meta.Correlation != "after-guards" {
		t.Errorf("Meta.Correlation = %q, want after-guards", ev.Meta.Correlation)
	}
}
