//go:build integration

package mbta_test

// certverify_test.go：mbta/2（QUIC + RFC 8998 国密分支）客户端的证书校验。
//
// 2026-12 审查 P0-2：quic-go fork 的 GMCryptoSetup 把每个 CRYPTO 帧的内容直接
// 交给 tls13gm 解析，不重组跨帧的握手消息。带 ServerName 的客户端（tls13gm 在
// 开启证书校验时要求必须有）会在 SNI 处把 ClientHello 拆成 3 个 CRYPTO 帧，于是
// GMClientCredentials{CAFile, ServerName} 这个唯一做证书校验的配置连不上任何
// mbta/2 服务端。本包其余 QUIC 用例都走 InsecureSkipVerify（无 SNI），所以从未
// 触发。
//
// 正例守住「校验模式下能连上并传数据」。反例守住修复没有把校验绕过去：名字不
// 匹配、CA 不对、既没有 CA 又没显式跳过，都仍然在证书校验这一步被拒——所以每个
// 反例都要求错误出自证书校验，而不是握手消息解析。

import (
	"context"
	"strings"
	"testing"
	"time"

	mbtago "github.com/iuboy/mbta-go"
	"github.com/iuboy/mbta-go/core"
	"github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/quic"
)

// dialCertVerify 以给定凭证连一个 mbta/2 客户端到 addr，返回客户端与 Connect
// 的结果（反例要看 Connect 的错误，所以不在这里 fatal）。
func dialCertVerify(t *testing.T, addr, agentID, token string, creds quic.GMClientCredentials) (*mbtago.Client, error) {
	t.Helper()
	c, err := mbtago.NewClient(
		mbtago.WithServer(addr),
		mbtago.WithAgent(agentID, token),
		mbtago.WithVersion(mbtago.VersionQUIC),
		mbtago.WithQUICCredentials(creds),
		mbtago.WithClientProfile(corepb.Profile_PROFILE_INTL),
		mbtago.WithDrainTimeout(5*time.Second),
	)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return c, c.Connect(ctx)
}

// TestIntegration_V1_GMCertificateVerification 在同一台 mbta/2 服务端上跑证书校验
// 的正例与三个反例。服务端证书由 data/ntls/sm2_ca.pem 签发，SAN 为 localhost。
func TestIntegration_V1_GMCertificateVerification(t *testing.T) {
	sink := &batchRecorder{}
	tok, agentID := randToken(), randAgentID()
	srv := startServer(t, append(v1ServerOpts(tok, agentID),
		mbtago.WithSink(core.SinkOptions{}, sink.handler))...)

	t.Run("CAFile and ServerName", func(t *testing.T) {
		client, err := dialCertVerify(t, srv.Addr(), agentID, tok, quic.GMClientCredentials{
			CAFile:     "data/ntls/sm2_ca.pem",
			ServerName: "localhost",
		})
		if err != nil {
			t.Fatalf("Connect with certificate verification: %v", err)
		}
		results := newResultCollector()
		client.SetResultHandler(results.handler)

		seq, err := client.SendLogs(context.Background(), smallBatch(1, 64))
		if err != nil {
			t.Fatalf("SendLogs: %v", err)
		}
		results.waitLevel(t, seq, corepb.ResultLevel_RESULT_LEVEL_ACCEPTED.String(), 5*time.Second)
		if !sink.waitCount(1, 5*time.Second) {
			t.Fatalf("sink count = %d, want 1", sink.count.Load())
		}
	})

	const sm2CA = "data/ntls/sm2_ca.pem"
	for _, tc := range []struct {
		name  string
		creds quic.GMClientCredentials
		// wantErr 是 tls13gm 拒绝理由里的片段。它没有导出哨兵错误，只能匹配
		// 文案；片段取自证书校验本身，足以把「校验拒绝」与「解析失败」区分开。
		wantErr string
	}{
		{
			name:    "server name does not match the certificate",
			creds:   quic.GMClientCredentials{CAFile: sm2CA, ServerName: "elsewhere.example"},
			wantErr: "certificate verification failed",
		},
		{
			name: "CA did not issue the server certificate",
			// TLS 分支的 ECDSA CA：能被解析并装入信任池，但没有签过这张 SM2 证书。
			creds:   quic.GMClientCredentials{CAFile: "data/certificates/ca.crt", ServerName: "localhost"},
			wantErr: "certificate verification failed",
		},
		{
			name:    "neither a CA nor an explicit skip",
			creds:   quic.GMClientCredentials{},
			wantErr: "Roots is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := dialCertVerify(t, srv.Addr(), agentID, tok, tc.creds)
			if err == nil {
				t.Fatalf("Connect with %+v succeeded, want it refused", tc.creds)
			}
			if strings.Contains(err.Error(), "truncated handshake") {
				t.Fatalf("refused while parsing a handshake message instead of verifying the certificate: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Connect error = %q, want it to mention %q", err, tc.wantErr)
			}
			t.Logf("refused: %v", err)
		})
	}
}
