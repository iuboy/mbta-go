// Package main 演示一个最小的 MBTA 服务端：接收 agent 连接，把 OTLP 日志批次
// 投递给注册的 BatchHandler。
package main

import (
	"context"
	"fmt"
	"log"
	"os/signal"
	"syscall"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"

	mbtago "github.com/iuboy/mbta-go"
	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/quic"
)

// demoHandler 打印收到的 OTLP 日志到控制台（core.BatchHandler 注册式投递面）。
// accepted-only 模式下 done 无 wire 效果，但仍按契约调用以保持幂等语义。
func demoHandler(_ context.Context, ev core.BatchEvent, done func(core.Outcome)) {
	if ev.Logs != nil {
		for _, rl := range ev.Logs.GetResourceLogs() {
			for _, sl := range rl.GetScopeLogs() {
				for _, rec := range sl.GetLogRecords() {
					body := ""
					if s, ok := rec.GetBody().GetValue().(*commonpb.AnyValue_StringValue); ok {
						body = s.StringValue
					}
					fmt.Printf("[agent=%s] severity=%s body=%s\n", ev.Agent, rec.GetSeverityText(), body)
				}
			}
		}
	}
	done(core.Outcome{Level: core.OutcomeAccepted})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	server, err := mbtago.NewServer(
		// 需要原始字节供给时置 Raw=true（Raw 为 OTLP protobuf 字节），需要持久化
		// 确认时置 Durable=true（配合 policy ack_mode=durable）。
		mbtago.WithSink(core.SinkOptions{}, demoHandler),
		mbtago.WithAuth(core.NewStaticTokenValidator(map[string]string{
			"my-secret-token": "example-agent",
		})),
		// QUIC binding（mbta/2）：RFC 8998 国密传输，SM2 证书（make gen-certs 生成）。
		mbtago.WithQUIC(quic.TransportServerConfig{
			Address: "0.0.0.0:7400",
			GMCredentials: &quic.GMServerCredentials{
				CertFile: "../../test/data/ntls/sm2_sign_cert.pem",
				KeyFile:  "../../test/data/ntls/sm2_sign_key.pem",
			},
		}),
		// 应用层 profile MUST 显式（facade 不再按 binding 推断默认）。
		mbtago.WithProfile(corepb.Profile_PROFILE_GM),
	)
	if err != nil {
		log.Fatalf("create server: %v", err)
	}
	defer server.Close()

	fmt.Println("starting MBTA server on :7400...")
	if err := server.Start(ctx); err != nil {
		server.Close() // 确保 listener/goroutine 清理后再 Fatal（log.Fatalf 会 os.Exit 跳过 defer）
		log.Fatalf("server error: %v", err)
	}
}
