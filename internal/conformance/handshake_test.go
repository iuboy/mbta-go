package conformance

// handshake_test.go：真实 1-RTT 握手 harness（全部协议级测试的基建）。
//
// 客户端侧不走 protocol.CoreClient（避免传输适配耦合），直接用 core 包原语
// 构造 HELLO（GenerateEphemeral/TranscriptHello/TokenProof），并独立完成
// ECDH→DeriveSessionKeys→finished 校验——这同时是 §16-9（transcript 跨实现
// canonical 一致性）的最强断言：测试侧密钥日程与服务端派生的密钥必须一致，
// 否则后续 Envelope 开箱全部失败。

import (
	"context"
	"crypto/hmac"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/protocol"
	"google.golang.org/protobuf/proto"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"

	"github.com/iuboy/mbta-go/internal/testutil"
)

// envConfig 是 startEnv 的可调参数（零值字段由 defaults 归一）。
type envConfig struct {
	profile corepb.Profile // 0 = PROFILE_INTL
	ackMode corepb.AckMode // 0 = ACK_MODE_ACCEPTED_ONLY

	// credit/limits（0 = 小额默认：4 批 / 1MB —— 攒批阈值=1，单批终态即触发 CREDIT，
	// 便于流控断言）。
	initialCreditBatches uint64
	initialCreditBytes   uint64
	maxFrameBytes        uint64
	maxBatchBytes        uint64

	serverCaps      []string // 服务端 SupportedCapabilities（nil = core.KnownCaps 全集）
	clientCaps      []string // HELLO.capabilities
	agentID         string   // 空 = 随机
	token           string   // 空 = 随机
	meta            map[string]string
	epochs          *protocol.EpochAllocator // nil = 独立分配器
	sink            core.BatchHandler        // nil = 无 sink（仅握手路径）
	sinkOpts        core.SinkOptions
	sinkDeadline    time.Duration
	sinkQueueSize   int   // 0 = 默认异步队列 256；负 = 同步调用
	sinkQueueMaxByt int64 // 0 = 默认 32MB

	// zstd_dict：服务端静态字典（配了且协商成功才发 DICT 帧）。
	zstdDict   []byte
	zstdDictID uint32

	// dgramRate：Policy.DatagramRateBytes（0 = DefaultServerPolicy 的默认值；
	// 负 = 0 不限速）。DGRAM 令牌桶测试用。
	dgramRate int64

	// redirect：服务端 RedirectChecker（nil = 不注入）。
	redirect core.RedirectChecker

	// commands：服务端命令注册表（nil = 不注入）。
	commands *protocol.CommandRegistry

	// clientDrainTimeout：客户端 CoreClientConfig.DrainTimeout（0 = 测试默认 2s；
	// drain 谓词类测试注入更长窗口防 Close 提前切断断言）。
	clientDrainTimeout time.Duration

	// preAuthHandshakeTimeout：服务端握手总时限（0 = 缺省 30s）。
	preAuthHandshakeTimeout time.Duration

	// onSession：会话生命周期回调（nil = 不注入——契约允许，Handle 收尾
	// 的 DISCONNECTED 回调必须有 nil 守卫）。
	onSession core.OnSession
}

func (c *envConfig) normalize() {
	if c.profile == corepb.Profile_PROFILE_UNSPECIFIED {
		c.profile = corepb.Profile_PROFILE_INTL
	}
	if c.ackMode == corepb.AckMode_ACK_MODE_ENUM_UNSPECIFIED {
		c.ackMode = corepb.AckMode_ACK_MODE_ACCEPTED_ONLY
	}
	if c.initialCreditBatches == 0 {
		c.initialCreditBatches = 4
	}
	if c.initialCreditBytes == 0 {
		c.initialCreditBytes = 1 << 20
	}
	if c.maxFrameBytes == 0 {
		c.maxFrameBytes = core.MaxFrameBytes
	}
	if c.maxBatchBytes == 0 {
		c.maxBatchBytes = 8 << 20
	}
	if c.serverCaps == nil {
		c.serverCaps = []string{core.CapTraceContext, core.CapDatagram, core.CapCbor}
	}
	if c.agentID == "" {
		c.agentID = testutil.RandAgentID()
	}
	if c.token == "" {
		c.token = testutil.RandToken()
	}
	if c.sinkQueueMaxByt == 0 {
		c.sinkQueueMaxByt = 32 << 20
	}
}

// testEnv 是一次完整握手后的测试环境。
type testEnv struct {
	tr      *FakeTransport
	handler *protocol.CoreHandler
	cfg     envConfig
	keys    *core.SessionKeys // 测试侧派生（与服务端一致——经 finished + Envelope 互验）
	ctrlSeq atomic.Uint64     // 测试注入 C→S 控制帧的序号源（严格递增配套）
	// ctrlKeysSnap 是控制面 MAC 密钥的首见快照（P1-5）：cc 自行握手的用例
	// 没有 env.keys，经 handler 诊断面取；快照防收尾 Wipe 后读到零值。
	// sink goroutine（CaptureCtrlKeys）与测试 goroutine（unwrap/SealControl）
	// 并发访问——ctrlKeysMu 保护。
	ctrlKeysMu sync.Mutex
	s2cCtrlKey []byte
	c2sCtrlKey []byte
	ack        *core.HelloAck
	hello      *core.Hello
	thHello    []byte
	zz         []byte // ECDH 共享秘密（dual_integrity 追加派生用）
	sessionID  []byte
	handleErr  chan error // CoreHandler.Handle 的返回值
	// done 在 Handle 返回后关闭：测试可以先等它再取 handleErr，不必消费
	// handleErr 本身（消费后 t.Cleanup 的等待会白等满预算）。
	done chan struct{}
}

// envPolicy 由 envConfig 构造服务端策略（startEnv/startHandlerOnly 共用）。
func envPolicy(cfg envConfig) core.ServerPolicy {
	rate := cfg.dgramRate
	if rate == 0 {
		rate = core.DefaultDatagramRateBytes
	}
	if rate < 0 {
		rate = 0
	}
	return core.ServerPolicy{
		Profile:               cfg.profile,
		SupportedCapabilities: cfg.serverCaps,
		AckMode:               cfg.ackMode,
		InitialCreditBatches:  cfg.initialCreditBatches,
		InitialCreditBytes:    cfg.initialCreditBytes,
		MaxFrameBytes:         cfg.maxFrameBytes,
		MaxBatchBytes:         cfg.maxBatchBytes,
		ZstdDict:              cfg.zstdDict,
		ZstdDictID:            cfg.zstdDictID,
		DatagramRateBytes:     rate,
	}
}

// startEnv 建立 FakeTransport + CoreHandler 并完成真实 1-RTT 握手。
func startEnv(t *testing.T, cfg envConfig) *testEnv {
	t.Helper()
	cfg.normalize()
	env := startHandlerOnly(t, cfg)
	completeHandshake(t, env, env.cfg)
	return env
}

// startHandlerOnly 只建 handler 不做握手（负路径测试自行注入畸形 HELLO）。
func startHandlerOnly(t *testing.T, cfg envConfig) *testEnv {
	t.Helper()
	cfg.normalize()
	tr := NewFakeTransport()
	return runHandler(t, cfg, tr, tr)
}

// runHandler 以 tr 构造并在后台运行 handler 直到 ctx 取消。base 是测试读写帧用的
// 底层 FakeTransport（env.tr），可与 tr 不同——需要包装 transport 的测试（如
// close_drain_test.go 的闸门 transport）让 handler 看到包装层、测试看到底层。
func runHandler(t *testing.T, cfg envConfig, tr protocol.Transport, base *FakeTransport) *testEnv {
	t.Helper()
	return launchHandler(t, cfg, base, protocol.NewCoreHandler(tr, handlerConfigFor(cfg)))
}

// handlerConfigFor 是 envConfig → protocol.HandlerConfig 的映射（唯一出处）。
func handlerConfigFor(cfg envConfig) protocol.HandlerConfig {
	return protocol.HandlerConfig{
		Auth:              core.NewStaticTokenValidator(map[string]string{cfg.token: cfg.agentID}),
		Policy:            envPolicy(cfg),
		ServerID:          "srv-" + testutil.RandString(4),
		Epochs:            cfg.epochs,
		RedirectChecker:   cfg.redirect,
		Commands:          cfg.commands,
		SinkOpts:          cfg.sinkOpts,
		SinkHandler:       cfg.sink,
		SinkDeadline:      cfg.sinkDeadline,
		SinkQueueSize:     cfg.sinkQueueSize,
		SinkQueueMaxBytes: cfg.sinkQueueMaxByt,
		OnSession:         cfg.onSession,

		PreAuthHandshakeTimeout: cfg.preAuthHandshakeTimeout,
	}
}

// launchHandler 在后台运行已构造的 handler 并注册收尾等待。
func launchHandler(t *testing.T, cfg envConfig, base *FakeTransport, h *protocol.CoreHandler) *testEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	env := &testEnv{
		tr: base, handler: h, cfg: cfg,
		handleErr: make(chan error, 1),
		done:      make(chan struct{}),
	}
	t.Cleanup(func() {
		cancel()
		_ = base.Close()
		select {
		case <-env.done:
		case <-time.After(5 * time.Second):
			t.Logf("handler did not exit within budget")
		}
	})
	go func() {
		env.handleErr <- h.Handle(ctx) // handleErr 缓冲 1：无人读取也不阻塞
		close(env.done)
	}()
	return env
}

// completeHandshake 以真实临时密钥完成 HELLO → HELLO_ACK，并在测试侧独立派生
// 会话密钥。抽成可单独调用的步骤：包装了 transport 的环境（见 runHandler）同样
// 需要真实握手。
func completeHandshake(t *testing.T, env *testEnv, cfg envConfig) {
	t.Helper()
	priv, pub, err := core.GenerateEphemeral(cfg.profile)
	if err != nil {
		t.Fatalf("generate ephemeral: %v", err)
	}
	hello := &core.Hello{
		Profile:      cfg.profile,
		AgentId:      cfg.agentID,
		Meta:         cfg.meta,
		Capabilities: cfg.clientCaps,
		ClientEph:    pub,
	}
	thHello, err := core.TranscriptHello(cfg.profile, hello)
	if err != nil {
		t.Fatalf("transcript hello: %v", err)
	}
	hello.TokenProof = core.TokenProof(cfg.profile, cfg.token, thHello)

	payload, err := core.Encode(hello)
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	env.tr.ControlIn <- MakeFrame(core.TypeHello, payload)

	// --- HELLO_ACK + 客户端独立密钥日程 ---
	ackF := ReadFrame(t, env)
	if ackF.Header.Type != core.TypeHelloAck {
		t.Fatalf("expected HELLO_ACK, got type 0x%02x", ackF.Header.Type)
	}
	var ack core.HelloAck
	if err := core.Decode(ackF.Payload, &ack); err != nil {
		t.Fatalf("decode hello_ack: %v", err)
	}
	zz, err := core.DeriveZZ(cfg.profile, priv, ack.GetServerEph())
	if err != nil {
		t.Fatalf("derive zz: %v", err)
	}
	keys, err := core.DeriveSessionKeys(cfg.profile, zz, thHello, hello.TokenProof)
	if err != nil {
		t.Fatalf("derive session keys: %v", err)
	}
	// dual_integrity 协商启用 → 测试侧（客户端）同样追加派生（与服务端 handleHello
	// 对称），此后 sealBatch 自动附外层 mac。
	if slices.Contains(ack.GetSelectedCapabilities(), core.CapDualIntegrity) {
		dk, derr := core.DeriveDualMACKey(cfg.profile, zz, thHello, hello.TokenProof)
		if derr != nil {
			t.Fatalf("derive dual mac key: %v", derr)
		}
		keys.DualMACKey = dk
	}
	thFull, err := core.TranscriptFull(cfg.profile, hello, &ack)
	if err != nil {
		t.Fatalf("transcript full: %v", err)
	}
	if !hmac.Equal(core.FinishedMAC(keys, thFull), ack.GetFinished()) {
		t.Fatal("server finished MAC mismatch: server/client key schedule diverged")
	}

	env.keys = keys
	env.ack = &ack
	env.hello = hello
	env.thHello = thHello
	env.zz = zz
	env.sessionID = ack.GetSessionId()
}

// logRecords 返回 LogsData 中全部 LogRecord（平铺，测试断言用）。
func logRecords(d *logspb.LogsData) []*logspb.LogRecord {
	var out []*logspb.LogRecord
	for _, rl := range d.GetResourceLogs() {
		for _, sl := range rl.GetScopeLogs() {
			out = append(out, sl.GetLogRecords()...)
		}
	}
	return out
}

// logRecordBody 取 LogRecord body 的字符串值（非字符串返回 %v 渲染）。
func logRecordBody(r *logspb.LogRecord) string {
	if s, ok := r.GetBody().GetValue().(*commonpb.AnyValue_StringValue); ok {
		return s.StringValue
	}
	return fmt.Sprintf("%v", r.GetBody().GetValue())
}

// makeOTLPPayload 构造 n 条 log LogRecord 的 LogsData protobuf 编码
// （批次 2：Batch.payload = OTLP Data 消息直通）。
func makeOTLPPayload(t *testing.T, n int, body string) []byte {
	t.Helper()
	recs := make([]*logspb.LogRecord, 0, n)
	for range n {
		recs = append(recs, &logspb.LogRecord{
			TimeUnixNano:   uint64(time.Now().UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{
				StringValue: body}},
		})
	}
	wire, err := proto.Marshal(&logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: recs}},
	}}})
	if err != nil {
		t.Fatalf("marshal otlp logs: %v", err)
	}
	return wire
}

// unwrap 脱封服务端 S→C 控制帧的认证 trailer（P1-5）。豁免面（HELLO/ACK/NAK）
// 原样返回；测试侧密钥缺失（cc 自行握手的用例）时经 handler 诊断面取服务端
// 密钥（两侧派生恒一致——finished 互验即证）。
func (e *testEnv) unwrap(f core.Frame) core.Frame {
	if e.keys == nil && e.handler == nil {
		return f
	}
	if !core.IsControlType(f.Header.Type) {
		return f
	}
	switch f.Header.Type {
	case core.TypeHello, core.TypeHelloAck, core.TypeHelloNak:
		return f
	}
	s2cKey, _ := e.ctrlKeyPair()
	if s2cKey == nil {
		return f
	}
	payload, _, err := core.OpenControlFrame(e.cfg.profile, s2cKey, f.Header.Type, f.Payload)
	if err != nil {
		// unwrap 失败静默回退原帧：调用方按类型自行处置（本套件断言侧对
		// 已密封帧的解码失败即测试失败，负路径测试显式走密钥面）。
		return f
	}
	f.Payload = payload
	return f
}

// CaptureCtrlKeys 捕获控制面 MAC 密钥快照（cc 自行握手的用例专用：这类用例
// 的 env.keys 为 nil，且服务端收尾会 Wipe 基础密钥——必须在 teardown 前调用，
// sink 闭包首个批次到达时是天然时机）。
func (e *testEnv) CaptureCtrlKeys() {
	e.ctrlKeysMu.Lock()
	defer e.ctrlKeysMu.Unlock()
	if e.s2cCtrlKey != nil || e.handler == nil {
		return
	}
	if k := e.handler.SessionKeys(); k != nil {
		e.s2cCtrlKey = append([]byte(nil), k.S2CCtrlMACKey...)
		e.c2sCtrlKey = append([]byte(nil), k.C2SCtrlMACKey...)
	}
}

// ctrlKeyPair 返回快照密钥（惰性捕获；调用方不得写回）。
func (e *testEnv) ctrlKeyPair() (s2c, c2s []byte) {
	e.CaptureCtrlKeys()
	e.ctrlKeysMu.Lock()
	defer e.ctrlKeysMu.Unlock()
	return e.s2cCtrlKey, e.c2sCtrlKey
}

// SealControl 密封一个测试注入的 C→S 控制帧（模拟 agent 发送——与服务端
// 接收侧的严格递增 seq 判定配套）。密钥未就绪（pre-auth 注入面：服务端
// 门控对无密钥会话跳过校验）时降级为裸帧。
func (e *testEnv) SealControl(typ uint8, payload []byte) core.Frame {
	_, c2sKey := e.ctrlKeyPair()
	if c2sKey == nil {
		return MakeFrame(typ, payload)
	}
	seq := e.ctrlSeq.Add(1)
	return MakeFrame(typ, core.SealControlFrame(e.cfg.profile, c2sKey, typ, payload, seq))
}

// sealBatch 用握手派生密钥封装一个 batch：seq 为 Envelope/Batch 共用序号，
// innerSeqOverride 非零时制造 Envelope.seq ≠ Batch.seq（负路径测试）。

func (e *testEnv) sealBatch(t *testing.T, seq uint64, body, corr string, innerSeqOverride uint64, comp corepb.Compression) []byte {
	t.Helper()
	inner := seq
	if innerSeqOverride != 0 {
		inner = innerSeqOverride
	}
	batch := &core.Batch{
		Seq:         inner,
		Correlation: corr,
		Kind:        core.SignalKindLogs,
		Encoding:    core.PayloadEncodingOTLPProtobuf,
		SignalCount: 1,
		Payload:     makeOTLPPayload(t, 1, body),
	}
	bw, err := core.Encode(batch)
	if err != nil {
		t.Fatalf("encode batch: %v", err)
	}
	envPayload, err := core.SealEnvelope(core.SealParams{
		FrameType:   core.TypeBatch,
		SessionID:   e.sessionID,
		Seq:         seq,
		Compression: comp,
		Keys:        e.keys,
		BatchWire:   bw,
		DualMACKey:  e.keys.DualMACKey, // dual_integrity 协商时非 nil（startEnv 派生）
	})
	if err != nil {
		t.Fatalf("seal envelope: %v", err)
	}
	return envPayload
}

// sendBatch 发送一个 BATCH 帧并返回 envelope payload。
func (e *testEnv) sendBatch(t *testing.T, seq uint64, body, corr string) []byte {
	t.Helper()
	p := e.sealBatch(t, seq, body, corr, 0, corepb.Compression_COMPRESSION_NONE)
	e.tr.DataIn <- MakeFrame(core.TypeBatch, p)
	return p
}

// sinkCapture 记录 sink handler 收到的 batch（线程安全），done 由测试侧择机调用。
type sinkCapture struct {
	mu    sync.Mutex
	got   []core.BatchEvent
	dones []func(core.Outcome)
	recv  chan core.BatchEvent // 每次投递都发送（阻塞测试侧消费或带缓冲）
}

func newSinkCapture() *sinkCapture {
	return &sinkCapture{recv: make(chan core.BatchEvent, 128)}
}

func (s *sinkCapture) handler(_ context.Context, ev core.BatchEvent, done func(core.Outcome)) {
	s.mu.Lock()
	s.got = append(s.got, ev)
	s.dones = append(s.dones, done)
	s.mu.Unlock()
	s.recv <- ev
}

func (s *sinkCapture) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func (s *sinkCapture) countSeq(seq uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ev := range s.got {
		if ev.Meta.Seq == seq {
			n++
		}
	}
	return n
}

// waitEvent 等待第 n 次（1 起）投递。
func (s *sinkCapture) waitEvent(t *testing.T, n int, timeout time.Duration) core.BatchEvent { //nolint:unparam // 调用方统一 5s
	t.Helper()
	deadline := time.After(timeout)
	for s.count() < n {
		select {
		case <-s.recv:
		case <-deadline:
			t.Fatalf("timeout waiting for sink event #%d (got %d)", n, s.count())
			return core.BatchEvent{}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got[n-1]
}

func (s *sinkCapture) doneOf(seq uint64) func(core.Outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.got) - 1; i >= 0; i-- {
		if s.got[i].Meta.Seq == seq {
			return s.dones[i]
		}
	}
	return nil
}

// callDone 对 seq 的最近一次投递调用 done（幂等契约由 makeDone 保证）。
func (s *sinkCapture) callDone(seq uint64, o core.Outcome) {
	if fn := s.doneOf(seq); fn != nil {
		fn(o)
	}
}

// === 握手测试 ===

// TestHandshake_Success_Intl 验证 intl 握手全字段（session/epoch/ack_mode/limits/
// credits/selected_caps/server_eph/finished/expiry）。
func TestHandshake_Success_Intl(t *testing.T) {
	env := startEnv(t, envConfig{clientCaps: []string{core.CapTraceContext, core.CapCbor}})
	ack := env.ack

	if n := len(ack.GetSessionId()); n != 16 {
		t.Errorf("session_id len = %d, want 16 (ChunkID)", n)
	}
	if ack.GetEpoch() < 1 {
		t.Errorf("epoch = %d, want >= 1 (server-assigned, 从 1 起)", ack.GetEpoch())
	}
	if ack.GetAckMode() != corepb.AckMode_ACK_MODE_ACCEPTED_ONLY {
		t.Errorf("ack_mode = %v, want ACCEPTED_ONLY (policy 声明)", ack.GetAckMode())
	}
	if got := ack.GetSelectedCapabilities(); len(got) != 2 || got[0] != core.CapTraceContext || got[1] != core.CapCbor {
		t.Errorf("selected_capabilities = %v, want [trace_context cbor]", got)
	}
	if ack.GetLimits().GetMaxFrameBytes() != core.MaxFrameBytes {
		t.Errorf("limits.max_frame_bytes = %d, want %d", ack.GetLimits().GetMaxFrameBytes(), core.MaxFrameBytes)
	}
	if ack.GetLimits().GetMaxBatchBytes() != 8<<20 {
		t.Errorf("limits.max_batch_bytes = %d, want %d", ack.GetLimits().GetMaxBatchBytes(), 8<<20)
	}
	if ack.GetCredits().GetBatches() != 4 || ack.GetCredits().GetBytes() != 1<<20 {
		t.Errorf("credits = %v, want {4, 1MiB}", ack.GetCredits())
	}
	if n := len(ack.GetServerEph()); n != core.EphemeralPubLen(corepb.Profile_PROFILE_INTL) {
		t.Errorf("server_eph len = %d, want %d (X25519)", n, core.EphemeralPubLen(corepb.Profile_PROFILE_INTL))
	}
	if n := len(ack.GetFinished()); n != core.HMACKeyLenIntl {
		t.Errorf("finished len = %d, want %d (HMAC-SHA256)", n, core.HMACKeyLenIntl)
	}
	if ack.GetExpiryUnix() <= time.Now().Unix() {
		t.Errorf("expiry_unix = %d, not in the future", ack.GetExpiryUnix())
	}
	// 密钥长度（§18-H3 split：intl L=104 = 32+32+32+4+4）。
	if len(env.keys.C2SKey) != core.AEADKeyLenIntl || len(env.keys.S2CKey) != core.AEADKeyLenIntl {
		t.Errorf("c2s/s2c key len = %d/%d, want %d", len(env.keys.C2SKey), len(env.keys.S2CKey), core.AEADKeyLenIntl)
	}
	if len(env.keys.HandshakeKey) != core.HMACKeyLenIntl {
		t.Errorf("handshake key len = %d, want %d", len(env.keys.HandshakeKey), core.HMACKeyLenIntl)
	}
}

// TestHandshake_Success_GM 验证 gm（SM2/SM3/SM4）握手与密钥日程。
func TestHandshake_Success_GM(t *testing.T) {
	env := startEnv(t, envConfig{profile: corepb.Profile_PROFILE_GM})
	ack := env.ack
	if n := len(ack.GetServerEph()); n != 65 {
		t.Errorf("server_eph len = %d, want 65 (SM2 非压缩 0x04‖X‖Y)", n)
	}
	if n := len(ack.GetFinished()); n != core.HMACKeyLenGM {
		t.Errorf("finished len = %d, want %d (HMAC-SM3)", n, core.HMACKeyLenGM)
	}
	// gm split：L=72 = 16+16+32+4+4（SM4-GCM 16B 密钥）。
	if len(env.keys.C2SKey) != core.AEADKeyLenGM {
		t.Errorf("c2s key len = %d, want %d (SM4)", len(env.keys.C2SKey), core.AEADKeyLenGM)
	}
	if len(env.keys.HandshakeKey) != core.HMACKeyLenGM {
		t.Errorf("handshake key len = %d, want %d", len(env.keys.HandshakeKey), core.HMACKeyLenGM)
	}
}

// TestHandshake_WrongToken_NAKAuthFailed 验证错误 token → NAK(auth_failed)（未认证
// 维度唯一码 + retryable），且 NAK 不拆连接——同连接上更正后的 HELLO 仍可成功。
func TestHandshake_WrongToken_NAKAuthFailed(t *testing.T) {
	cfg := envConfig{}
	cfg.normalize()
	env := startEnvWithToken(t, cfg, "wrong-token-000") // 握手本身注入坏 token

	nakF := ReadFrame(t, env)
	if nakF.Header.Type != core.TypeHelloNak {
		t.Fatalf("expected HELLO_NAK, got type 0x%02x", nakF.Header.Type)
	}
	var nak core.HelloNak
	if err := core.Decode(nakF.Payload, &nak); err != nil {
		t.Fatalf("decode nak: %v", err)
	}
	if nak.GetCode() != core.CodeAuthFailed {
		t.Errorf("nak code = %d (%s), want %d (auth_failed)", nak.GetCode(), core.CodeName(nak.GetCode()), core.CodeAuthFailed)
	}
	if !nak.GetRetryable() {
		t.Error("nak retryable = false, want true（客户端应退避重试而非放弃）")
	}
	if nak.GetRetryHintMs() == 0 {
		t.Error("nak retry_hint_ms = 0, want non-zero")
	}

	// 同连接更正 token 重握手 → 成功（NAK 路径不返回错误、不拆传输）。
	_, pub, err := core.GenerateEphemeral(cfg.profile)
	if err != nil {
		t.Fatalf("generate ephemeral: %v", err)
	}
	hello := &core.Hello{Profile: cfg.profile, AgentId: cfg.agentID, ClientEph: pub}
	thHello, err := core.TranscriptHello(cfg.profile, hello)
	if err != nil {
		t.Fatalf("transcript hello: %v", err)
	}
	hello.TokenProof = core.TokenProof(cfg.profile, cfg.token, thHello)
	payload, err := core.Encode(hello)
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	env.tr.ControlIn <- MakeFrame(core.TypeHello, payload)
	ackF := ReadFrame(t, env)
	if ackF.Header.Type != core.TypeHelloAck {
		t.Fatalf("corrected HELLO rejected: type 0x%02x (NAK 不应拆连接)", ackF.Header.Type)
	}
}

// TestHandshake_UnknownCapabilitiesFiltered 验证服务端只回交集：未知 capability
// 被静默过滤（不拒绝握手、不回显）。
func TestHandshake_UnknownCapabilitiesFiltered(t *testing.T) {
	env := startEnv(t, envConfig{clientCaps: []string{
		core.CapTraceContext, "x-experimental-unknown", "definitely-not-a-cap",
	}})
	got := env.ack.GetSelectedCapabilities()
	if len(got) != 1 || got[0] != core.CapTraceContext {
		t.Errorf("selected_capabilities = %v, want [trace_context]（未知能力被过滤）", got)
	}
}

// TestHandshake_DuplicateHello_Rejected 验证 Ready 后重复 HELLO → NAK
// (bad_handshake_message) 且连接以错误收场。
func TestHandshake_DuplicateHello_Rejected(t *testing.T) {
	env := startEnv(t, envConfig{})
	payload, err := core.Encode(env.hello)
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	env.tr.ControlIn <- MakeFrame(core.TypeHello, payload)

	nakF := ReadFrame(t, env)
	if nakF.Header.Type != core.TypeHelloNak {
		t.Fatalf("expected HELLO_NAK for duplicate HELLO, got type 0x%02x", nakF.Header.Type)
	}
	var nak core.HelloNak
	if err := core.Decode(nakF.Payload, &nak); err != nil {
		t.Fatalf("decode nak: %v", err)
	}
	if nak.GetCode() != core.CodeBadHandshakeMessage {
		t.Errorf("nak code = %d (%s), want %d (bad_handshake_message)",
			nak.GetCode(), core.CodeName(nak.GetCode()), core.CodeBadHandshakeMessage)
	}
	select {
	case err := <-env.handleErr:
		if core.CodeNumOf(err) != core.CodeBadHandshakeMessage {
			t.Errorf("handle err code = %d, want %d", core.CodeNumOf(err), core.CodeBadHandshakeMessage)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after duplicate HELLO")
	}
}

// TestHandshake_BadEphLength_NAK 验证 client_eph 长度非法 → NAK(hello_eph_invalid)。
func TestHandshake_BadEphLength_NAK(t *testing.T) {
	cfg := envConfig{}
	cfg.normalize()
	hello := &core.Hello{
		Profile:   cfg.profile,
		AgentId:   cfg.agentID,
		ClientEph: make([]byte, core.EphemeralPubLen(cfg.profile)-1), // 长度错
	}
	thHello, err := core.TranscriptHello(cfg.profile, hello)
	if err != nil {
		t.Fatalf("transcript hello: %v", err)
	}
	hello.TokenProof = core.TokenProof(cfg.profile, cfg.token, thHello)

	env := startHandlerOnly(t, cfg)
	payload, err := core.Encode(hello)
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	env.tr.ControlIn <- MakeFrame(core.TypeHello, payload)

	nakF := ReadFrame(t, env)
	if nakF.Header.Type != core.TypeHelloNak {
		t.Fatalf("expected HELLO_NAK, got type 0x%02x", nakF.Header.Type)
	}
	var nak core.HelloNak
	if err := core.Decode(nakF.Payload, &nak); err != nil {
		t.Fatalf("decode nak: %v", err)
	}
	if nak.GetCode() != core.CodeHelloEphInvalid {
		t.Errorf("nak code = %d (%s), want %d (hello_eph_invalid)",
			nak.GetCode(), core.CodeName(nak.GetCode()), core.CodeHelloEphInvalid)
	}
}

// TestHandshake_EpochAllocator_Monotonic 验证 epoch 服务端分配且同 agent 跨连接
// 单调递增（共享 EpochAllocator；无票据重连同样获得更高 epoch——§16-7）。
func TestHandshake_EpochAllocator_Monotonic(t *testing.T) {
	epochs := &protocol.EpochAllocator{}
	agent := testutil.RandAgentID()

	var first uint64
	for i := range 3 {
		cfg := envConfig{epochs: epochs, agentID: agent}
		env := startEnv(t, cfg)
		got := env.ack.GetEpoch()
		if got < 1 {
			t.Fatalf("handshake %d: epoch = %d, want >= 1", i, got)
		}
		if i == 0 {
			first = got
		} else if got != first+uint64(i) {
			t.Fatalf("handshake %d: epoch = %d, want %d (单调递增)", i, got, first+uint64(i))
		}
	}
}

// startEnvWithToken 以指定 token（可与注册 token 不同）完成握手尝试，返回环境。
// 坏 token 场景下握手必然失败（NAK），env.keys/ack 为 nil——仅供 NAK 断言用。
func startEnvWithToken(t *testing.T, cfg envConfig, helloToken string) *testEnv {
	t.Helper()
	cfg.normalize()
	env := startHandlerOnly(t, cfg)

	_, pub, err := core.GenerateEphemeral(cfg.profile)
	if err != nil {
		t.Fatalf("generate ephemeral: %v", err)
	}
	hello := &core.Hello{Profile: cfg.profile, AgentId: cfg.agentID, ClientEph: pub}
	thHello, err := core.TranscriptHello(cfg.profile, hello)
	if err != nil {
		t.Fatalf("transcript hello: %v", err)
	}
	hello.TokenProof = core.TokenProof(cfg.profile, helloToken, thHello)
	payload, err := core.Encode(hello)
	if err != nil {
		t.Fatalf("encode hello: %v", err)
	}
	env.tr.ControlIn <- MakeFrame(core.TypeHello, payload)
	env.hello = hello
	env.thHello = thHello
	return env
}

// ReadFrame 从 env 的 Sent 通道读一帧并脱封（10s 上限）；channel 已排空
// 关闭时 Fatal。
func ReadFrame(t Fatalf, e *testEnv) core.Frame {
	return e.unwrap(ReadFrameRaw(t, e.tr.Sent))
}

// ReadFrameRaw 读原始帧（不脱封——预认证面与豁免面用）。
func ReadFrameRaw(t Fatalf, ch chan core.Frame) core.Frame {
	select {
	case f, ok := <-ch:
		if !ok {
			t.Fatalf("frame channel closed before a frame arrived")
			return core.Frame{}
		}
		return f
	case <-time.After(10 * time.Second):
		t.Fatalf("timeout waiting for frame")
		return core.Frame{}
	}
}

// NextFrame 非致命版：timeout 内读到返回帧与 true；超时返回 false（不 Fatal，
// 供「断言不出现」类测试使用）。
func NextFrame(ch chan core.Frame, timeout time.Duration) (core.Frame, bool) {
	select {
	case f, ok := <-ch:
		if !ok {
			return core.Frame{}, false
		}
		return f, true
	case <-time.After(timeout):
		return core.Frame{}, false
	}
}

// AwaitFrame 轮询 env 的 Sent 直到出现指定 type 的帧（跳过其他帧，逐帧脱封），
// 超时 Fatal。
func AwaitFrame(t Fatalf, e *testEnv, typ uint8, timeout time.Duration) core.Frame {
	deadline := time.After(timeout)
	for {
		select {
		case f, ok := <-e.tr.Sent:
			if !ok {
				t.Fatalf("frame channel closed while waiting for type 0x%02x", typ)
				return core.Frame{}
			}
			if f.Header.Type == typ {
				return e.unwrap(f)
			}
		case <-deadline:
			t.Fatalf("timeout waiting for frame type 0x%02x", typ)
			return core.Frame{}
		}
	}
}

// AwaitResult 等待 ref_seq 匹配的 RESULT 帧（跳过 CREDIT 等无关帧），超时 Fatal。
func AwaitResult(t Fatalf, e *testEnv, refSeq uint64, timeout time.Duration) *core.Result {
	f := AwaitFrame(t, e, core.TypeResult, timeout)
	var r core.Result
	if err := core.Decode(f.Payload, &r); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if r.GetRefSeq() != refSeq {
		t.Fatalf("result ref_seq = %d, want %d", r.GetRefSeq(), refSeq)
	}
	return &r
}

// AwaitCredit 等待下一帧 CREDIT，超时 Fatal。
func AwaitCredit(t Fatalf, e *testEnv, timeout time.Duration) *core.Credit {
	f := AwaitFrame(t, e, core.TypeCredit, timeout)
	var c core.Credit
	if err := core.Decode(f.Payload, &c); err != nil {
		t.Fatalf("decode credit: %v", err)
	}
	return &c
}
