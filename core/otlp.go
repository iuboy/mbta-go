package core

// otlp.go：Batch OTLP 直通（批次 1）的解码与结构限流面。
//
// Batch.encoding = PAYLOAD_ENCODING_OTLP_PROTOBUF 时，Batch.payload 是由
// Batch.kind 决定的 OTLP Data 消息（protobuf 编码；schema 权威 = opentelemetry-proto，
// 依赖取 slim 档——只要求 protobuf-go，不引入 grpc）。本文件是该路径的唯一解码
// 入口：协议层（internal/protocol）据此做 fail-closed 校验，不直接 import OTLP
// 消息类型。
//
// 结构限流（取代旧模型的字符串规则，见 docs/plan-otlp-passthrough.md §4.5）：
//   - 条数：实际解码记录数 ≤ [PayloadLimits.MaxRecords]，且与自报
//     Batch.signal_count 一致（不一致 = batch_invalid——自报值仅作交叉核对）；
//   - 嵌套：解码 RecursionLimit 显式收紧（protobuf-go 默认 10000）；
//   - 键：属性 key 长度与控制字符校验保留；值不再限制类型/内容（OTLP v1.9.0
//     起接收端必须接受空值/bytes/异构数组/kvlist）。
// Profiles 为 Development 信号：只做条数与版本元数据校验，内容透传不解释。

import (
	"fmt"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	metricspb "go.opentelemetry.io/proto/slim/otlp/metrics/v1"
	profilespb "go.opentelemetry.io/proto/slim/otlp/profiles/v1development"
	tracepb "go.opentelemetry.io/proto/slim/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	corepb "github.com/iuboy/mbta-go/corepb"
)

// SignalKind / PayloadEncoding 是 Batch 直通字段的枚举别名（schema 权威
// proto/control.proto）。
type (
	SignalKind      = corepb.SignalKind
	PayloadEncoding = corepb.PayloadEncoding
)

// 直通枚举的注册值（接收端对零值/未注册值 fail-closed）。
const (
	PayloadEncodingOTLPProtobuf = corepb.PayloadEncoding_PAYLOAD_ENCODING_OTLP_PROTOBUF

	SignalKindLogs     = corepb.SignalKind_SIGNAL_KIND_LOGS
	SignalKindMetrics  = corepb.SignalKind_SIGNAL_KIND_METRICS
	SignalKindTraces   = corepb.SignalKind_SIGNAL_KIND_TRACES
	SignalKindProfiles = corepb.SignalKind_SIGNAL_KIND_PROFILES
)

// OTLP 直通的结构限流缺省值。
const (
	// DefaultMaxOtlpRecords 是单个直通 Batch 的记录/数据点/Span/Profile 总数上限
	// （与旧模型 maxBatchEvents 同值——上限对齐由 conformance 对齐测试钉住）。
	DefaultMaxOtlpRecords = 10000
	// DefaultMaxOtlpAttrsPerRecord 是单条记录的属性条数上限。
	DefaultMaxOtlpAttrsPerRecord = 128
	// MaxOtlpAttrKeyLen 是属性 key 的最大字节长度（日志/metrics label 注入面防线）。
	MaxOtlpAttrKeyLen = 256
	// otlpRecursionLimit 是 OTLP 消息解码的嵌套深度上限（合法结构深度 ~6；
	// protobuf-go 默认 10000 过宽，收紧到与 CBOR 解码同一量级）。
	otlpRecursionLimit = 64
)

// PayloadLimits 是直通 Batch 的结构限流集合（零值字段取对应缺省值）。
type PayloadLimits struct {
	// MaxRecords 是记录/数据点/Span/Profile 总数上限（0 = DefaultMaxOtlpRecords）。
	MaxRecords int
	// MaxAttrsPerRecord 是单记录属性条数上限（0 = DefaultMaxOtlpAttrsPerRecord）。
	MaxAttrsPerRecord int
}

func (l PayloadLimits) maxRecords() int {
	if l.MaxRecords <= 0 {
		return DefaultMaxOtlpRecords
	}
	return l.MaxRecords
}

func (l PayloadLimits) maxAttrs() int {
	if l.MaxAttrsPerRecord <= 0 {
		return DefaultMaxOtlpAttrsPerRecord
	}
	return l.MaxAttrsPerRecord
}

// KindOf 返回 OTLP Data 消息对应的 SignalKind；不可承载的类型返回 false。
// 客户端发送入口用它从 payload 消息推导 kind，避免调用方手填错位。
func KindOf(m proto.Message) (SignalKind, bool) {
	switch m.(type) {
	case *logspb.LogsData:
		return SignalKindLogs, true
	case *metricspb.MetricsData:
		return SignalKindMetrics, true
	case *tracepb.TracesData:
		return SignalKindTraces, true
	case *profilespb.ProfilesData:
		return SignalKindProfiles, true
	default:
		return 0, false
	}
}

// CurrentProfilesDevVersion 是 OTLP Profiles 当前的 development version
// （proto/profiles/v1development profiles.proto 注明，2026-11 核实为 1）。
// 发送端缺省填充值；接收端只要求 ≥1 并原样转发。
const CurrentProfilesDevVersion = 1

// CountOtlpRecords 统计 OTLP Data 消息的记录/数据点/Span/Profile 条数
// （与 DecodePayload 的计数同源——客户端发送入口据此填 Batch.signal_count，
// 服务端据此交叉核对）。不可承载的消息类型返回错误。
func CountOtlpRecords(kind SignalKind, m proto.Message) (int, error) {
	if _, ok := KindOf(m); !ok {
		return 0, NewError(ErrCodeBatchInvalid, "message is not an OTLP Data type this protocol can carry")
	}
	switch d := m.(type) {
	case *logspb.LogsData:
		if kind != SignalKindLogs {
			return 0, kindMismatch(kind)
		}
		return countLogs(d), nil
	case *metricspb.MetricsData:
		if kind != SignalKindMetrics {
			return 0, kindMismatch(kind)
		}
		return countMetrics(d), nil
	case *tracepb.TracesData:
		if kind != SignalKindTraces {
			return 0, kindMismatch(kind)
		}
		return countTraces(d), nil
	case *profilespb.ProfilesData:
		if kind != SignalKindProfiles {
			return 0, kindMismatch(kind)
		}
		return countProfiles(d), nil
	default:
		return 0, NewError(ErrCodeBatchInvalid, "message is not an OTLP Data type this protocol can carry")
	}
}

func countLogs(d *logspb.LogsData) int {
	n := 0
	for _, rl := range d.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			n += len(sl.GetLogRecords())
		}
	}
	return n
}

func countMetrics(d *metricspb.MetricsData) int {
	n := 0
	for _, rm := range d.GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			for _, metric := range sm.GetMetrics() {
				n += countMetricPoints(metric)
			}
		}
	}
	return n
}

func countTraces(d *tracepb.TracesData) int {
	n := 0
	for _, rs := range d.GetResourceSpans() {
		for _, ss := range rs.GetScopeSpans() {
			n += len(ss.GetSpans())
		}
	}
	return n
}

func countProfiles(d *profilespb.ProfilesData) int {
	n := 0
	for _, rp := range d.GetResourceProfiles() {
		for _, sp := range rp.GetScopeProfiles() {
			n += len(sp.GetProfiles())
		}
	}
	return n
}

func kindMismatch(kind SignalKind) error {
	return NewError(ErrCodeBatchInvalid, fmt.Sprintf("message type does not match signal kind %d", kind))
}

// DecodePayload 解码并校验一个直通 Batch 的 payload，返回具体类型的 OTLP Data
// 消息（调用方按 kind 断言取用）。
//
// 校验次序（逐级短路，全部 batch_invalid——结构问题在内容问题之前）：
//  1. encoding 已注册（零值 = 旧模型，不应进入本函数；未注册值 = 对端违约）；
//  2. kind 已注册且非零；
//  3. profiles_dev_version：kind=PROFILES 时 MUST ≥1（OTLP Profiles development
//     version——中继 MUST 原样保留），其余 kind MUST 置零；
//  4. 解码（RecursionLimit 收紧；未知字段保留——DiscardUnknown=false 默认）；
//  5. 实际记录数 ≤ MaxRecords 且与自报 signal_count 一致（发送端自报值仅作
//     交叉核对，不作数）；
//  6. 逐记录属性 key 校验（长度/控制字符；值不限制——OTLP v1.9.0）。
//
// kind=PROFILES 跳过第 6 步（Development 信号内容不解释，只做结构计数）。
// 计数函数与 CountOtlpRecords 同源。
func DecodePayload(kind SignalKind, encoding PayloadEncoding, signalCount uint32, devVersion uint32, payload []byte, limits PayloadLimits) (proto.Message, error) {
	if encoding != PayloadEncodingOTLPProtobuf {
		return nil, NewError(ErrCodeBatchInvalid, fmt.Sprintf("unregistered payload encoding %d", encoding))
	}
	if kind == 0 {
		return nil, NewError(ErrCodeBatchInvalid, "passthrough batch without signal kind")
	}
	if err := checkDevVersion(kind, devVersion); err != nil {
		return nil, err
	}

	var (
		m   proto.Message
		n   int
		err error
	)
	switch kind {
	case SignalKindLogs:
		d := new(logspb.LogsData)
		if err = unmarshalOtlp(payload, d); err != nil {
			return nil, err
		}
		m, n, err = d, countLogs(d), walkLogAttrs(d, limits.maxAttrs())
	case SignalKindMetrics:
		d := new(metricspb.MetricsData)
		if err = unmarshalOtlp(payload, d); err != nil {
			return nil, err
		}
		m, n, err = d, countMetrics(d), nil
	case SignalKindTraces:
		d := new(tracepb.TracesData)
		if err = unmarshalOtlp(payload, d); err != nil {
			return nil, err
		}
		m, n, err = d, countTraces(d), walkSpanAttrs(d, limits.maxAttrs())
	case SignalKindProfiles:
		d := new(profilespb.ProfilesData)
		if err = unmarshalOtlp(payload, d); err != nil {
			return nil, err
		}
		m, n, err = d, countProfiles(d), nil
	default:
		return nil, NewError(ErrCodeBatchInvalid, fmt.Sprintf("unregistered signal kind %d", kind))
	}
	if err != nil {
		return nil, err
	}
	if err := checkRecordCount(n, int(signalCount), limits.maxRecords()); err != nil {
		return nil, err
	}
	return m, nil
}

// checkDevVersion 校验 profiles_dev_version 的按 kind 配对规则。
func checkDevVersion(kind SignalKind, devVersion uint32) error {
	if kind == SignalKindProfiles && devVersion == 0 {
		return NewError(ErrCodeBatchInvalid, "profiles batch without profiles_dev_version (OTLP requires a positive development version)")
	}
	if kind != SignalKindProfiles && devVersion != 0 {
		return NewError(ErrCodeBatchInvalid, "profiles_dev_version set on non-profiles batch")
	}
	return nil
}

// walkLogAttrs 遍历 LogRecord 逐条属性 key 校验（DecodePayload 第 6 步）。
func walkLogAttrs(d *logspb.LogsData, attrLimit int) error {
	for _, rl := range d.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			for _, r := range sl.GetLogRecords() {
				if err := checkAttrKeys(r.GetAttributes(), attrLimit); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// walkSpanAttrs 遍历 Span（含 events/links）逐条属性 key 校验。
func walkSpanAttrs(d *tracepb.TracesData, attrLimit int) error {
	for _, rs := range d.GetResourceSpans() {
		for _, ss := range rs.GetScopeSpans() {
			for _, span := range ss.GetSpans() {
				if err := checkAttrKeys(span.GetAttributes(), attrLimit); err != nil {
					return err
				}
				for _, ev := range span.GetEvents() {
					if err := checkAttrKeys(ev.GetAttributes(), attrLimit); err != nil {
						return err
					}
				}
				for _, link := range span.GetLinks() {
					if err := checkAttrKeys(link.GetAttributes(), attrLimit); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// unmarshalOtlp 以收紧的 RecursionLimit 解码 OTLP 消息（未知字段保留）。
func unmarshalOtlp(payload []byte, m proto.Message) error {
	opts := proto.UnmarshalOptions{RecursionLimit: otlpRecursionLimit}
	if err := opts.Unmarshal(payload, m); err != nil {
		return WrapError(ErrCodeBatchInvalid, "decode otlp payload", err)
	}
	return nil
}

// countMetricPoints 统计一个 Metric 的数据点总数（五种聚合类型取一）。
func countMetricPoints(metric *metricspb.Metric) int {
	switch {
	case metric.GetGauge() != nil:
		return len(metric.GetGauge().GetDataPoints())
	case metric.GetSum() != nil:
		return len(metric.GetSum().GetDataPoints())
	case metric.GetHistogram() != nil:
		return len(metric.GetHistogram().GetDataPoints())
	case metric.GetExponentialHistogram() != nil:
		return len(metric.GetExponentialHistogram().GetDataPoints())
	case metric.GetSummary() != nil:
		return len(metric.GetSummary().GetDataPoints())
	default:
		return 0 // 无数据的空 Metric：不计数（内容不解释）
	}
}

// checkAttrKeys 校验单记录的属性条数与 key 合法性（长度/严格控制字符；值不限）。
func checkAttrKeys(attrs []*commonpb.KeyValue, attrLimit int) error {
	if len(attrs) > attrLimit {
		return NewError(ErrCodeBatchInvalid, fmt.Sprintf("record attributes exceed max %d (got %d)", attrLimit, len(attrs)))
	}
	for _, kv := range attrs {
		if len(kv.GetKey()) > MaxOtlpAttrKeyLen {
			return NewError(ErrCodeBatchInvalid, fmt.Sprintf("attribute key exceeds max length %d", MaxOtlpAttrKeyLen))
		}
		if hasStrictControlChars(kv.GetKey()) {
			return NewError(ErrCodeBatchInvalid, "attribute key contains control characters")
		}
	}
	return nil
}

// checkRecordCount 校验实际记录数：上限 + 与自报 signal_count 的一致性。
// signalCount == 0 视为发送端未声明，跳过一致性核对（上限仍然生效）。
func checkRecordCount(n, declared, recordLimit int) error {
	if n > recordLimit {
		return NewError(ErrCodeBatchInvalid, fmt.Sprintf("otlp record count exceeds max %d (got %d)", recordLimit, n))
	}
	if declared > 0 && declared != n {
		return NewError(ErrCodeBatchInvalid, fmt.Sprintf("signal_count mismatch: declared %d, decoded %d", declared, n))
	}
	return nil
}
