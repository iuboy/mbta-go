package ntls

// tcp_preauth_test.go 验证认证前的连接策略（未认证连接钉死 connSem 槽位的 DoS 防线）：
//
//   - 逐帧读超时：静默对端被按期拆连；
//   - 认证前的 data 帧不入队：灌满 data 通道不再让读超时失效；
//   - 认证前的帧上限：超额帧在分配之前被拒。

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	"google.golang.org/protobuf/encoding/protowire"
)

// TestRegression_TCPTransport_PreAuthReadTimeout 验证：静默对端（完成 TCP 连接后
// 不发任何 MBTA 帧）在认证前的等待是有界的——readLoop 的 pre-auth 读 deadline 到期
// 后逻辑通道关闭，RecvControlFrame 返回错误。修复前 readLoop 无任何读超时，
// 未认证连接可无限占用并发槽位。
func TestRegression_TCPTransport_PreAuthReadTimeout(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	silent, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("silent client dial: %v", err)
	}
	defer silent.Close() // 全程不发送任何字节

	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	defer srvConn.Close()

	old := tcpPreAuthReadTimeout
	tcpPreAuthReadTimeout = 200 * time.Millisecond
	defer func() { tcpPreAuthReadTimeout = old }()

	tr := newTCPTransport(srvConn, 0)
	defer tr.Close()

	start := time.Now()
	_, rerr := tr.RecvControlFrame(context.Background())
	if rerr == nil {
		t.Fatal("expected error after pre-auth read timeout")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("pre-auth timeout took %v to fire (unauthenticated slot-pinning regression)", elapsed)
	}
}

// TestRegression_TCPTransport_PreAuthDataFramesNotQueued 验证认证前的 data 帧不入队
// （审查 2026-11-23 P1-1）。修复前 dataCh（容量 8）被灌满后读循环阻塞在通道发送上，
// pre-auth 读超时随之失效——未认证对端发 9 帧后静默，即可无限期钉住连接槽位与内存。
func TestRegression_TCPTransport_PreAuthDataFramesNotQueued(t *testing.T) {
	attacker, victim := net.Pipe()
	defer attacker.Close()

	old := tcpPreAuthReadTimeout
	tcpPreAuthReadTimeout = 150 * time.Millisecond
	defer func() { tcpPreAuthReadTimeout = old }()

	tr := newTCPTransport(victim, 0)
	defer tr.Close()

	// 超过 dataCh 容量（8）的 data 帧，然后静默。net.Pipe 是同步的：写入放在单独
	// goroutine，读循环若卡住不会连带卡住测试 goroutine。
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		frame := make([]byte, 1024)
		for range 12 {
			if err := core.Write(attacker, core.TypeBatch, 0, frame); err != nil {
				return
			}
		}
	}()

	// 帧被读出并丢弃后，读循环回到带 pre-auth 超时的读：静默对端被按期拆连，逻辑
	// 通道随之关闭（RecvControlFrame 得到 io.EOF）。
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := tr.RecvControlFrame(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("read loop still blocked 3s after the last frame（pre-auth data 帧入队使读超时失效）")
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("RecvControlFrame = %v, want io.EOF（pre-auth 超时后逻辑通道关闭）", err)
	}
	select {
	case <-sent:
	default:
		t.Error("attacker writes did not complete: the read loop stopped reading")
	}
	if n := len(tr.dataCh); n != 0 {
		t.Errorf("%d data frame(s) queued before authentication; want 0", n)
	}
}

// TestRegression_TCPTransport_PreAuthFrameLimit 验证认证前的帧上限：声明长度超过
// core.MaxHandshakeFrameBytes 的帧在读出 length 之后、分配之前被拒，连接被拆。
// 修复前沿用 16MiB 默认上限——未认证对端先让读循环按声明长度分配，再缓慢滴注载荷
// （每次都早于逐帧读超时）即可长期占住内存。
func TestRegression_TCPTransport_PreAuthFrameLimit(t *testing.T) {
	attacker, victim := net.Pipe()
	defer attacker.Close()

	tr := newTCPTransport(victim, 0)
	defer tr.Close()

	// 超额帧头（声明 1MiB）+ 持续滴注载荷，直到连接被拆。
	header := append([]byte{core.TypeBatch, 0x00}, protowire.AppendVarint(nil, 1<<20)...)
	go func() {
		if _, err := attacker.Write(header); err != nil {
			return
		}
		chunk := make([]byte, 4096)
		for {
			if _, err := attacker.Write(chunk); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := tr.RecvControlFrame(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("oversized pre-auth frame was not rejected: read loop still waiting for its payload")
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("RecvControlFrame = %v, want io.EOF（超额帧被拒后逻辑通道关闭）", err)
	}
}
