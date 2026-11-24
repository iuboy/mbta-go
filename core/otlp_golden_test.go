package core

// otlp_golden_test.go：OTLP 上游新字段的金标夹具（plan-otlp-passthrough §5
// 「每个 [Since vX] 字段至少一条，防止校验逻辑误拒新字段」）。矩阵见
// docs/otlp-tracking.md；上游升级后跑本文件即可发现校验逻辑对新字段的误拒。

import (
	"testing"
	"time"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/slim/otlp/metrics/v1"
	profilespb "go.opentelemetry.io/proto/slim/otlp/profiles/v1development"
	respb "go.opentelemetry.io/proto/slim/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/slim/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// goldenDecode 断言 (kind, devVersion, payload) 组合被 DecodePayload 接受，
// 返回实际记录数。
func goldenDecode(t *testing.T, kind SignalKind, devVersion uint32, payload []byte) int {
	t.Helper()
	msg, err := DecodePayload(kind, PayloadEncodingOTLPProtobuf, 1, devVersion, payload, PayloadLimits{})
	if err != nil {
		t.Fatalf("DecodePayload rejected golden fixture: %v（校验逻辑误拒上游新字段）", err)
	}
	n, cerr := CountOtlpRecords(kind, msg)
	if cerr != nil || n != 1 {
		t.Fatalf("count = (%d,%v), want (1,nil)", n, cerr)
	}
	return n
}

// goldenMarshal 序列化夹具消息。
func goldenMarshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	wire, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("marshal golden fixture: %v", err)
	}
	return wire
}

func goldenLogsWith(records ...*logspb.LogRecord) *logspb.LogsData {
	return &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: records}},
	}}}
}

// TestGolden_ComplexAttributeValues（OTEP 4485 / 0178，Stable）：异构数组、
// kvlist、bytes、以及 v1.9.0 语义下的空值 AnyValue 必须全部接受。
func TestGolden_ComplexAttributeValues(t *testing.T) {
	attrs := []*commonpb.KeyValue{
		{Key: "arr", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_ArrayValue{
			ArrayValue: &commonpb.ArrayValue{Values: []*commonpb.AnyValue{
				{Value: &commonpb.AnyValue_IntValue{IntValue: 1}},
				{Value: &commonpb.AnyValue_StringValue{StringValue: "s"}},
				{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0xde, 0xad}}},
			}},
		}}},
		{Key: "kv", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_KvlistValue{
			KvlistValue: &commonpb.KeyValueList{Values: []*commonpb.KeyValue{{
				Key:   "inner",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_DoubleValue{DoubleValue: 2.5}},
			}}},
		}}},
		{Key: "bytes", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_BytesValue{BytesValue: []byte{0x01}}}},
		{Key: "empty", Value: &commonpb.AnyValue{}}, // 零值 Value（v1.9.0：空值合法）
	}
	goldenDecode(t, SignalKindLogs, 0, goldenMarshal(t, goldenLogsWith(&logspb.LogRecord{Attributes: attrs})))
}

// TestGolden_ExemplarsAndExpHistogram（OTEP 0113 / 0149，Stable）：指数直方图
// 数据点与 exemplar 不得被拒。
func TestGolden_ExemplarsAndExpHistogram(t *testing.T) {
	metrics := &metricspb.MetricsData{ResourceMetrics: []*metricspb.ResourceMetrics{{
		ScopeMetrics: []*metricspb.ScopeMetrics{{Metrics: []*metricspb.Metric{{
			Name: "golden-exp-hist",
			Data: &metricspb.Metric_ExponentialHistogram{
				ExponentialHistogram: &metricspb.ExponentialHistogram{
					DataPoints: []*metricspb.ExponentialHistogramDataPoint{{
						Count: 2, Scale: 2, ZeroCount: 1,
						Exemplars: []*metricspb.Exemplar{{
							TimeUnixNano: uint64(time.Now().UnixNano()),
							Value:        &metricspb.Exemplar_AsDouble{AsDouble: 0.5},
						}},
					}},
				},
			},
		}}},
		}}}}
	goldenDecode(t, SignalKindMetrics, 0, goldenMarshal(t, metrics))
}

// TestGolden_LogRecordEventName（OTEP 265 / 4430，Stable，Since v1.6.0）：
// LogRecord.event_name 字段不得被拒。
func TestGolden_LogRecordEventName(t *testing.T) {
	goldenDecode(t, SignalKindLogs, 0,
		goldenMarshal(t, goldenLogsWith(&logspb.LogRecord{EventName: "order.created"})))
}

// TestGolden_ResourceEntityRefs（OTEP 256 / 264 / 4665，Development，Since
// v1.6.0）：Resource.entity_refs 不得被拒。
func TestGolden_ResourceEntityRefs(t *testing.T) {
	logs := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: &respb.Resource{
			Attributes: []*commonpb.KeyValue{{
				Key:   "service.name",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "golden"}},
			}},
			EntityRefs: []*commonpb.EntityRef{{
				SchemaUrl: "https://example.test/schema",
				Type:      "service",
				IdKeys:    []string{"service.instance.id"},
			}},
		},
		ScopeLogs: []*logspb.ScopeLogs{{
			LogRecords: []*logspb.LogRecord{{}},
		}},
	}}}
	goldenDecode(t, SignalKindLogs, 0, goldenMarshal(t, logs))
}

// TestGolden_ProfilesDevVersion（OTEP 212/239/4719/4947，Development）：Profiles
// Data 消息携带正 dev version 必须接受；dev version = CurrentProfilesDevVersion。
func TestGolden_ProfilesDevVersion(t *testing.T) {
	profiles := &profilespb.ProfilesData{ResourceProfiles: []*profilespb.ResourceProfiles{{
		ScopeProfiles: []*profilespb.ScopeProfiles{{Profiles: []*profilespb.Profile{{
			ProfileId: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		}}}},
	}}}
	goldenDecode(t, SignalKindProfiles, CurrentProfilesDevVersion, goldenMarshal(t, profiles))
}

// TestGolden_StrindexInOtherSignalsTolerated（OTLP Profiles 引用式属性，Alpha，
// 仅 Profiling 信号合法）：规范要求——引用式字段出现在其他信号里按缺失处理，
// 不报错。用未注册字段号模拟 strindex 形态（未知字段 = 容忍路径）。
func TestGolden_StrindexInOtherSignalsTolerated(t *testing.T) {
	// logs 载荷尾部追加两个未注册字段（模拟 Alpha 字段越界出现）：
	// field 100 varint 1（0xd8 0x06 0x01）、field 101 varint 2（0xe0 0x06 0x02）。
	wire := append(otlpTestPayload(1),
		0xd8, 0x06, 0x01, 0xe0, 0x06, 0x02)
	goldenDecode(t, SignalKindLogs, 0, wire)
}

// TestGolden_TracesRoundTrip（对照基线）：TracesData 最小合法 Span 通过。
func TestGolden_TracesRoundTrip(t *testing.T) {
	traces := &tracepb.TracesData{ResourceSpans: []*tracepb.ResourceSpans{{
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
			TraceId: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			SpanId:  []byte{1, 2, 3, 4, 5, 6, 7, 8},
			Name:    "golden",
		}}}},
	}}}
	goldenDecode(t, SignalKindTraces, 0, goldenMarshal(t, traces))
}
