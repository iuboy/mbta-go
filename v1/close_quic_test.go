package v1

// close_quic_test.go：QUIC binding 的关闭语义与 pre-auth 回归（审查 2026-11-23
// P0-1 / P1-1）。走真实 QUIC 传输——被测行为只在真实传输上出现：
//
//   - CLOSE（control stream）先于 BATCH（data stream）被处理是常态交错；
//   - quic-go 的 CloseWithError 不冲刷仍在排队的 stream 数据，写完最终帧立刻关闭
//     会丢帧（零丢包下也丢）。
//
// 证书在测试内自签生成，不依赖 make gen-certs 的产物。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/internal/protocol"
	"github.com/quic-go/quic-go"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	// 测试凭证字面量仅用于本文件的内存 token 表（无外部系统），非生产凭证。
	closeTestAgent = "agent-quic-close-test" //nolint:gosec // G101: 测试内存凭证
	closeTestToken = "token-quic-close-test" //nolint:gosec // G101: 测试内存凭证
)

// writeSelfSignedCert 生成自签服务端证书（ECDSA P-256，SAN = localhost / 127.0.0.1）
// 并以 PEM 写入 dir，供 v1.Listen 使用。
func writeSelfSignedCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	write := func(name, blockType string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	return write("server.crt", "CERTIFICATE", der), write("server.key", "EC PRIVATE KEY", keyDER)
}

// startCloseTestServer 以真实 QUIC 监听启动 v1 服务端，返回其地址与停机函数。
// durable=true 时 ack_mode 为 durable（sink 须经 done 回报持久化结果）。
func startCloseTestServer(t *testing.T, durable bool, sink core.BatchHandler) (addr string, stop func()) {
	t.Helper()
	certFile, keyFile := writeSelfSignedCert(t, t.TempDir())
	policy := core.DefaultServerPolicy(corepb.Profile_PROFILE_INTL)
	if durable {
		policy.AckMode = corepb.AckMode_ACK_MODE_DURABLE
	}
	srv, err := NewServer(ServerConfig{
		Transport: QUICServerConfig{
			Address:     "127.0.0.1:0",
			Credentials: &ServerCredentials{CertFile: certFile, KeyFile: keyFile},
			IdleTimeout: 10 * time.Second,
		},
		Auth:        core.NewStaticTokenValidator(map[string]string{closeTestToken: closeTestAgent}),
		Policy:      policy,
		SinkOpts:    core.SinkOptions{Durable: durable},
		SinkHandler: sink,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		_ = srv.Close()
	}
	t.Cleanup(stop)
	go func() { _ = srv.Start(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for srv.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond) // eventually 轮询：等 listener 就绪
	}
	if srv.Addr() == "" {
		t.Fatal("server did not start listening")
	}
	return srv.Addr(), stop
}

// dialCloseTestClient 经完整客户端栈连接到 addr。
func dialCloseTestClient(t *testing.T, addr string) *Client {
	t.Helper()
	c, err := NewClient(ClientConfig{
		Transport: QUICClientConfig{
			Server:      addr,
			Credentials: &ClientCredentials{InsecureSkipVerify: true}, //nolint:gosec // 测试内自签证书
			IdleTimeout: 10 * time.Second,
		},
		AgentID:      closeTestAgent,
		Token:        closeTestToken,
		DrainTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	return c
}

// closeTestBatch 构造一个小 batch。
func closeTestBatch(body string) *logspb.LogsData {
	return &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano:   uint64(time.Now().UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{
				StringValue: body}},
		}}}},
	}}}
}

// resultChan 记录结果回调（到达序）。
type resultChan struct {
	ch chan string
}

func newResultChan() *resultChan { return &resultChan{ch: make(chan string, 256)} }

func (r *resultChan) handler(_ uint64, level string, _ uint32, _ string) { r.ch <- level }

// waitLevel 等到 n 个指定 level 的回调；期间出现的其他 level 一并带回报错。
// 返回空串表示达成。
func (r *resultChan) waitLevel(level string) string {
	const (
		want    = 4               // 所有调用点的批次常量
		timeout = 5 * time.Second // 所有调用点的等待上限
	)
	var other []string
	deadline := time.After(timeout)
	got := 0
	for got < want {
		select {
		case l := <-r.ch:
			if l == level {
				got++
			} else {
				other = append(other, l)
			}
		case <-deadline:
			return fmt.Sprintf("got %d/%d %s callbacks, other levels: %s", got, want, level, joinOrNone(other))
		}
	}
	if len(other) > 0 {
		return "unexpected callbacks alongside " + level + ": " + strings.Join(other, ", ")
	}
	return ""
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}

// waitUntil 轮询直到 cond 为真或超时。
func waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// TestClose_FlushThenCloseIsLossless 「发 4 批后立即 Close」在 QUIC 上不丢批次。
// 修复前服务端一处理 CLOSE 就取消 data loop，另一条 stream 上的 4 个 BATCH 一个都没
// 被处理，客户端 Close() 却返回 nil、零回调。
func TestClose_FlushThenCloseIsLossless(t *testing.T) {
	const iterations, batches = 8, 4
	for i := range iterations {
		var sinkCount atomic.Int64
		addr, stop := startCloseTestServer(t, false, func(context.Context, core.BatchEvent, func(core.Outcome)) {
			sinkCount.Add(1)
		})
		c := dialCloseTestClient(t, addr)
		results := newResultChan()
		c.SetResultHandler(results.handler)

		for j := range batches {
			if _, err := c.SendOTLP(context.Background(), closeTestBatch("flush-then-close")); err != nil {
				t.Fatalf("iteration %d, batch %d: SendBatch: %v", i, j, err)
			}
		}
		if err := c.Close(); err != nil {
			t.Fatalf("iteration %d: Close() = %v, want nil", i, err)
		}
		if !waitUntil(5*time.Second, func() bool { return sinkCount.Load() == batches }) {
			t.Fatalf("iteration %d: sink processed %d/%d batches（发完即 Close 丢失）", i, sinkCount.Load(), batches)
		}
		if msg := results.waitLevel(corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()); msg != "" {
			t.Errorf("iteration %d: %v", i, msg)
		}
		stop()
	}
}

// TestClose_DurableInFlightDeliversFinalResults durable 批次在途时 Close：最终 RESULT
// 在连接关闭前送达。修复前服务端写完最后一批 RESULT 就 CloseWithError，排队的帧被
// 丢弃（实测零丢包下 20 次里 15 次拿不齐），客户端排空被对端关闭打断。
func TestClose_DurableInFlightDeliversFinalResults(t *testing.T) {
	const iterations, batches = 8, 4
	// 模拟持久化耗时：慢 sink 让最终 RESULT 恰好在服务端收尾前写出。
	sink := func(_ context.Context, _ core.BatchEvent, done func(core.Outcome)) {
		time.Sleep(40 * time.Millisecond) // 模拟持久化延迟，非同步用途
		done(core.Outcome{Level: core.OutcomeDurable})
	}
	for i := range iterations {
		addr, stop := startCloseTestServer(t, true, sink)
		c := dialCloseTestClient(t, addr)
		results := newResultChan()
		c.SetResultHandler(results.handler)

		for j := range batches {
			if _, err := c.SendOTLP(context.Background(), closeTestBatch("durable-inflight")); err != nil {
				t.Fatalf("iteration %d, batch %d: SendBatch: %v", i, j, err)
			}
		}
		// 等 4 个 accepted（中间态）：批次已被服务端受理，正在持久化。
		if msg := results.waitLevel(corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()); msg != "" {
			t.Fatalf("iteration %d: %v", i, msg)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("iteration %d: Close() = %v, want nil", i, err)
		}
		if msg := results.waitLevel(corepb.ResultLevel_RESULT_LEVEL_DURABLE.String()); msg != "" {
			t.Errorf("iteration %d: %v（最终 RESULT 在连接关闭时丢失）", i, msg)
		}
		stop()
	}
}

// TestClose_ServerShutdownDeliversFinalResults 服务端停机（ctx 取消）时在途的 durable
// 批次照常完成并送达最终 RESULT。这是「发版 / 滚动重启」路径：修复前写完最终帧立刻
// CloseWithError，客户端拿不到 durable 回执。
func TestClose_ServerShutdownDeliversFinalResults(t *testing.T) {
	const iterations, batches = 6, 4
	sink := func(_ context.Context, _ core.BatchEvent, done func(core.Outcome)) {
		time.Sleep(40 * time.Millisecond) // 模拟持久化延迟，非同步用途
		done(core.Outcome{Level: core.OutcomeDurable})
	}
	for i := range iterations {
		var stoppedAt time.Time
		addr, stop := startCloseTestServer(t, true, sink)
		c := dialCloseTestClient(t, addr)
		results := newResultChan()
		c.SetResultHandler(results.handler)

		for j := range batches {
			if _, err := c.SendOTLP(context.Background(), closeTestBatch("server-shutdown")); err != nil {
				t.Fatalf("iteration %d, batch %d: SendBatch: %v", i, j, err)
			}
		}
		if msg := results.waitLevel(corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String()); msg != "" {
			t.Fatalf("iteration %d: %v", i, msg)
		}
		stoppedAt = time.Now()
		stop() // 服务端停机

		if msg := results.waitLevel(corepb.ResultLevel_RESULT_LEVEL_DURABLE.String()); msg != "" {
			t.Errorf("iteration %d (stop called %v ago): %v（停机时最终 RESULT 丢失，客户端只能按结果未知处理）", i, time.Since(stoppedAt).Round(time.Millisecond), msg)
		}
	}
}

// TestPreAuth_DataFramesNotQueued 认证前的 data 帧不入队，且受认证前帧上限约束
// （审查 2026-11-23 P1-1）。修复前 9 个 16MiB 的帧可被完整读入并滞留在 data 通道里
// （实测约 144MiB/连接）。白盒断言 transport 内部状态。
func TestPreAuth_DataFramesNotQueued(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t, t.TempDir())
	ln, err := Listen(QUICServerConfig{
		Address:     "127.0.0.1:0",
		Credentials: &ServerCredentials{CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type accepted struct {
		tr  *quicTransport
		err error
	}
	ac := make(chan accepted, 1)
	// 服务端 transport 在收到首个（control）流时才建立：先开流，再等 transport。
	go func() {
		conn, err := ln.Accept(ctx) // 已是 *v1.Conn（内含 *quic.Conn）
		if err != nil {
			ac <- accepted{err: err}
			return
		}
		tr, err := newQuicTransport(ctx, conn, 0)
		if err != nil {
			_ = conn.Close()
			ac <- accepted{err: err}
			return
		}
		ac <- accepted{tr: tr}
	}()

	// 原始 QUIC 对端，不经 v1.Client：不做 HELLO。
	attackerUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer attackerUDP.Close()
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{ALPNProtocol},
		InsecureSkipVerify: true, //nolint:gosec // 测试内自签证书
	}
	aconn, err := quic.Dial(ctx, attackerUDP, ln.Addr(), tlsCfg, &quic.Config{MaxIdleTimeout: 10 * time.Second, EnableDatagrams: true})
	if err != nil {
		t.Fatalf("QUIC dial: %v", err)
	}
	defer aconn.CloseWithError(0, "done") //nolint:errcheck // 测试收尾的尽力关闭

	// 首个流必须是 control：发一个未注册类型的空 control 帧让服务端建立 transport。
	ctrl, err := aconn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open control stream: %v", err)
	}
	if err := core.Write(ctrl, 0x7F, 0, nil); err != nil {
		t.Fatalf("write control frame: %v", err)
	}
	acc := <-ac
	if acc.err != nil {
		t.Fatalf("server transport setup: %v", acc.err)
	}
	tr := acc.tr
	defer tr.Close()

	ds, err := aconn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open data stream: %v", err)
	}

	// 超过 dataCh 容量（8）的小帧：认证前一律读出即丢弃，不进入 data 通道。
	const frames = 12
	payload := make([]byte, 1024)
	for range frames {
		if err := core.Write(ds, core.TypeBatch, 0, payload); err != nil {
			t.Fatalf("write data frame: %v", err)
		}
	}
	if !waitUntil(5*time.Second, func() bool { return tr.preAuthDropped.Load() == frames }) {
		t.Fatalf("pre-auth data frames dropped = %d, want %d（认证前的 data 帧没有全部被丢弃）",
			tr.preAuthDropped.Load(), frames)
	}
	if n := len(tr.dataCh); n != 0 {
		t.Errorf("%d data frame(s) queued before authentication; want 0", n)
	}

	// 声明长度超过认证前上限（core.MaxHandshakeFrameBytes）的帧：读出 length 后即被
	// 拒，不按声明长度分配；该 data stream 的读 goroutine 随之退出。
	header := append([]byte{core.TypeBatch, 0x00}, protowire.AppendVarint(nil, uint64(core.MaxHandshakeFrameBytes+1))...)
	if _, err := ds.Write(header); err != nil {
		t.Fatalf("write oversized header: %v", err)
	}
	if !waitUntil(5*time.Second, func() bool { return tr.openDataStreams.Load() == 0 }) {
		t.Errorf("data stream still open after an oversized pre-auth frame（认证前帧上限未生效）")
	}
}

// 编译期断言：quicTransport 实现服务端 CLOSE 排空所依赖的可选接口。
var _ protocol.DataQuiescer = (*quicTransport)(nil)

// 编译期断言：v1ClientTransport 实现客户端 CLOSE 之前结束 data 发送方向的可选接口。
var _ protocol.DataCloser = (*v1ClientTransport)(nil)
