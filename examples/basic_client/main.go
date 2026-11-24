// Package main 演示一个最小的 MBTA 客户端：连接服务端并发送一批 OTLP 日志。
package main

import (
	"context"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/slim/otlp/logs/v1"

	mbtago "github.com/iuboy/mbta-go"
	corepb "github.com/iuboy/mbta-go/corepb"
	"github.com/iuboy/mbta-go/quic"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	client, err := mbtago.NewClient(
		mbtago.WithServer("localhost:7400"),
		mbtago.WithAgent("example-agent", "my-secret-token"),
		// QUIC binding（mbta/2）走 RFC 8998 国密传输：证书为 SM2（make gen-certs
		// 生成，路径相对本示例目录，与 server 示例一致）。应用层 profile 同样
		// MUST 显式（facade 不再按 binding 推断默认）。
		mbtago.WithQUICCredentials(quic.GMClientCredentials{
			CAFile:     "../../test/data/ntls/sm2_ca.pem",
			ServerName: "localhost",
		}),
		mbtago.WithClientProfile(corepb.Profile_PROFILE_GM),
	)
	if err != nil {
		log.Fatalf("create client: %v", err)
	}
	defer client.Close()

	// 注册 RESULT 回调：seq 与 SendLogs 返回值对账（level=accepted/durable/...）。
	client.SetResultHandler(func(seq uint64, level string, code uint32, correlation string) {
		fmt.Printf("batch seq=%d result=%s code=%d\n", seq, level, code)
	})

	if err := client.Connect(ctx); err != nil {
		log.Fatalf("connect: %v", err)
	}
	fmt.Println("connected to MBTA server")

	logs := &logspb.LogsData{ResourceLogs: []*logspb.ResourceLogs{{
		ScopeLogs: []*logspb.ScopeLogs{{LogRecords: []*logspb.LogRecord{{
			TimeUnixNano:   uint64(time.Now().UnixNano()),
			SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
			SeverityText:   "INFO",
			Body: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{
				StringValue: "hello from mbta-go client example"}},
			Attributes: []*commonpb.KeyValue{{
				Key:   "service",
				Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "example"}},
			}},
		}}}},
	}}}

	seq, err := client.SendLogs(ctx, logs)
	if err != nil {
		log.Fatalf("send logs: %v", err)
	}
	fmt.Printf("batch sent, seq=%d\n", seq)
}
