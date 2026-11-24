package core

// otlp_fuzz_test.go：DecodePayload 的 fuzz 靶（plan-otlp-passthrough §9-4 验收：
// 恶意 OTLP 载荷不得 panic、错误面收敛）。日常 CI 跑 seed corpus（go test）；
// soak 验收用 -fuzz 模式（验收标准：24h 无 crash；本地冒烟 -fuzztime=30s）。

import (
	"testing"
	"time"

	metricspb "go.opentelemetry.io/proto/slim/otlp/metrics/v1"
	profilespb "go.opentelemetry.io/proto/slim/otlp/profiles/v1development"
	tracepb "go.opentelemetry.io/proto/slim/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// fuzzMarshal 序列化种子消息（失败 panic——种子是编译期常量构造，失败即测试 bug）。
func fuzzMarshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	wire, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	return wire
}

// FuzzDecodePayload 恒等性质：任意 (payload, kind, encoding, count, devVersion)
// 组合下 DecodePayload 不 panic；拒绝路径错误码恒为 batch_invalid；接受路径
// 实际记录数与自报 signal_count 恒一致（交叉核对不可绕过）。
func FuzzDecodePayload(f *testing.F) {
	// seed：四类信号合法样本（logs 复用共享构造器；metrics 带指数直方图 +
	// exemplar；traces 带 Span；profiles 带 dev version）。
	f.Add(otlpTestPayload(1), uint32(1), uint32(1), uint32(1), uint32(0))

	metricsSeed := fuzzMarshal(f, &metricspb.MetricsData{ResourceMetrics: []*metricspb.ResourceMetrics{{
		ScopeMetrics: []*metricspb.ScopeMetrics{{Metrics: []*metricspb.Metric{{
			Name: "exp-hist",
			Data: &metricspb.Metric_ExponentialHistogram{
				ExponentialHistogram: &metricspb.ExponentialHistogram{
					DataPoints: []*metricspb.ExponentialHistogramDataPoint{{
						Count: 3, Scale: 1, ZeroCount: 1,
						Exemplars: []*metricspb.Exemplar{{
							TimeUnixNano: uint64(time.Now().UnixNano()),
							Value:        &metricspb.Exemplar_AsDouble{AsDouble: 1.5},
						}},
					}},
				},
			},
		}}},
		}}}})
	f.Add(metricsSeed, uint32(2), uint32(1), uint32(1), uint32(0))

	traceSeed := fuzzMarshal(f, &tracepb.TracesData{ResourceSpans: []*tracepb.ResourceSpans{{
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			SpanId:  []byte{1, 2, 3, 4, 5, 6, 7, 8},
			Name:    "span",
		}}}},
	}}})
	f.Add(traceSeed, uint32(3), uint32(1), uint32(1), uint32(0))

	profilesSeed := fuzzMarshal(f, &profilespb.ProfilesData{ResourceProfiles: []*profilespb.ResourceProfiles{{
		ScopeProfiles: []*profilespb.ScopeProfiles{{Profiles: []*profilespb.Profile{{
			ProfileId: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		}}}},
	}}})
	f.Add(profilesSeed, uint32(4), uint32(1), uint32(1), uint32(CurrentProfilesDevVersion))

	// 畸形种子：截断 / 非法 tag / 深嵌套前缀。
	f.Add([]byte{0x0a, 0xff}, uint32(1), uint32(1), uint32(1), uint32(0))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x01}, uint32(2), uint32(1), uint32(0), uint32(0))
	f.Add(append(otlpTestPayload(1), []byte{0xf8, 0x3e, 0x01}...), uint32(1), uint32(1), uint32(1), uint32(0))

	f.Fuzz(func(t *testing.T, payload []byte, kind, encoding, count, devVer uint32) {
		// kind/encoding 限注册表近邻（0..4 / 0..1），保留少量非法值路径；
		// 其余位翻转交给 payload 维度。
		k := SignalKind(kind % 5)
		e := PayloadEncoding(encoding % 2)
		msg, err := DecodePayload(k, e, count, devVer, payload, PayloadLimits{})
		if err != nil {
			if CodeNumOf(err) != CodeBatchInvalid {
				t.Fatalf("DecodePayload error code = %d, want batch_invalid (err=%v)", CodeNumOf(err), err)
			}
			return
		}
		n, cerr := CountOtlpRecords(k, msg)
		if cerr != nil {
			t.Fatalf("accepted payload fails count: %v", cerr)
		}
		// 不变式：count 非零（已声明）时实际条数必须一致；count==0 是文档化的
		// 「未声明」路径（跳过一致性核对，上限仍生效——见 DecodePayload）。
		if count != 0 && uint32(n) != count {
			t.Fatalf("accepted count = %d, want %d（交叉核对被绕过）", n, count)
		}
	})
}
