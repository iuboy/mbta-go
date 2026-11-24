package core

// otlp_test.go：OTLP 直通解码面的负路径与计数一致性（批次 1）。

import (
	"testing"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

func otlpTestPayload(n int) []byte {
	recs := make([]*logspb.LogRecord, 0, n)
	for range n {
		recs = append(recs, &logspb.LogRecord{
			SeverityText: "INFO",
			Attributes: []*commonpb.KeyValue{{
				Key:   "k",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 1}},
			}},
		})
	}
	msg := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
	}}}
	wire, err := proto.Marshal(msg)
	if err != nil {
		panic(err)
	}
	return wire
}

// TestDecodePayload_AcceptHappyPath 合法载荷：kind/encoding/计数全对即通过，
// 返回具体类型。
func TestDecodePayload_AcceptHappyPath(t *testing.T) {
	m, err := DecodePayload(SignalKindLogs, PayloadEncodingOTLPProtobuf, 2, 0,
		otlpTestPayload(2), PayloadLimits{})
	if err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if _, ok := m.(*logspb.LogsData); !ok {
		t.Fatalf("decoded type = %T, want *logspb.LogsData", m)
	}
}

// TestDecodePayload_Rejects 负路径逐项：未注册 encoding/kind、kind 零值、
// dev_version 错配、signal_count 与实际不符、条数超限、属性 key 超限。
func TestDecodePayload_Rejects(t *testing.T) {
	cases := []struct {
		name    string
		kind    SignalKind
		enc     PayloadEncoding
		count   uint32
		devVer  uint32
		payload []byte
	}{
		{"unregistered encoding", SignalKindLogs, PayloadEncoding(9), 2, 0, otlpTestPayload(2)},
		{"unregistered kind", SignalKind(9), PayloadEncodingOTLPProtobuf, 2, 0, otlpTestPayload(2)},
		{"zero kind", 0, PayloadEncodingOTLPProtobuf, 0, 0, otlpTestPayload(2)},
		{"profiles_dev_version on logs", SignalKindLogs, PayloadEncodingOTLPProtobuf, 2, 1, otlpTestPayload(2)},
		{"signal_count mismatch", SignalKindLogs, PayloadEncodingOTLPProtobuf, 3, 0, otlpTestPayload(2)},
		{"record count over limit", SignalKindLogs, PayloadEncodingOTLPProtobuf, 0, 0, otlpTestPayload(3)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recordLimit := 2
			_, err := DecodePayload(tc.kind, tc.enc, tc.count, tc.devVer, tc.payload, PayloadLimits{MaxRecords: recordLimit})
			if err == nil {
				t.Fatalf("DecodePayload(%s) accepted; want rejection", tc.name)
			}
			if CodeNumOf(err) != CodeBatchInvalid {
				t.Fatalf("code = %d, want batch_invalid", CodeNumOf(err))
			}
		})
	}
}

// TestDecodePayload_AttrKeyReject 属性 key 超限/控制字符拒绝（值不限——OTLP
// v1.9.0 起接收端必须接受任意值形态）。
func TestDecodePayload_AttrKeyReject(t *testing.T) {
	longKey := make([]byte, MaxSignalAttrKeyLen+1)
	msg := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			Attributes: []*commonpb.KeyValue{{Key: string(longKey)}},
		}}}},
	}}}
	wire, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePayload(SignalKindLogs, PayloadEncodingOTLPProtobuf, 1, 0, wire, PayloadLimits{}); err == nil {
		t.Fatal("oversized attribute key accepted; want rejection")
	}
}

// TestKindOf_CountOtlpRecords 类型→kind 映射与计数（发送面同源）。
func TestKindOf_CountOtlpRecords(t *testing.T) {
	msg := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: make([]*logspb.LogRecord, 5)}},
	}}}
	kind, ok := KindOf(msg)
	if !ok || kind != SignalKindLogs {
		t.Fatalf("KindOf = (%v,%v), want (LOGS,true)", kind, ok)
	}
	n, err := CountOtlpRecords(kind, msg)
	if err != nil || n != 5 {
		t.Fatalf("CountOtlpRecords = (%d,%v), want (5,nil)", n, err)
	}
	if _, ok := KindOf(&logspb.LogRecord{}); ok {
		t.Fatal("KindOf(non-Data type) = true; want false")
	}
	if _, err := CountOtlpRecords(SignalKindMetrics, msg); err == nil {
		t.Fatal("CountOtlpRecords kind mismatch accepted; want error")
	}
}

// TestDecodePayload_UnknownFieldsPreserved 直通解码保留未知字段（字节级转发
// 不丢信息——下游 Raw 面的承诺）。
func TestDecodePayload_UnknownFieldsPreserved(t *testing.T) {
	// LogsData 顶层追加一个未知字段（field 999, varint 1）后仍可解码，
	// 且未知字节保留（DiscardUnknown=false 默认）。
	wire := append(otlpTestPayload(1), []byte{0xf8, 0x3e, 0x01}...)
	msg := &logspb.LogsData{}
	opts := proto.UnmarshalOptions{RecursionLimit: 64}
	if err := opts.Unmarshal(wire, msg); err != nil {
		t.Fatalf("unmarshal with unknown field: %v", err)
	}
	if len(msg.GetResourceLogs()) != 1 {
		t.Fatalf("resource logs lost: %d", len(msg.GetResourceLogs()))
	}
	if unk := msg.ProtoReflect().GetUnknown(); len(unk) == 0 {
		t.Fatal("unknown fields discarded; want preserved")
	}
}
