package mbta

// legacy_fixes_test.go：facade profile 配置契约的回归——默认映射废止后
// （plan-quic-upgrade.md §7-4），profile MUST 显式配置，未设置时构造期报错；
// 显式设置后经 derivePolicy 原样落到各子服务器策略。

import (
	"context"
	"strings"
	"testing"

	"github.com/iuboy/mbta-go/core"
	corepb "github.com/iuboy/mbta-go/corepb"
	ntls "github.com/iuboy/mbta-go/ntls"
	"github.com/iuboy/mbta-go/quic"
)

// facadeServerForTest 构造能完成子服务器初始化的最小 facade Server（不 Listen）。
func facadeServerForTest(t *testing.T, profile corepb.Profile) *Server {
	t.Helper()
	s := &Server{cfg: &ServerConfig{
		EnableV1: false,
		Profile:  profile,
		QUIC:     quic.TransportServerConfig{Address: "127.0.0.1:0"},
		NTLSCfg:  ntlsServerCfgFor(t, ""),
		Auth:     core.NewStaticTokenValidator(map[string]string{"t": "a"}),
		SinkHandler: func(ctx context.Context, ev core.BatchEvent, done func(core.Outcome)) {
			done(core.Outcome{Level: core.OutcomeAccepted})
		},
	}}
	return s
}

// TestProfileExplicitRequired 验证 profile 未显式配置时，两个 binding 的 init
// 都在构造期报错（不再按 binding 推断默认——mbta/1 时代 v1=intl / ntls=gm）。
func TestProfileExplicitRequired(t *testing.T) {
	t.Parallel()

	s := facadeServerForTest(t, corepb.Profile_PROFILE_UNSPECIFIED)
	err := s.initNTLSServer()
	if err == nil || !strings.Contains(err.Error(), "profile is required") {
		t.Errorf("initNTLSServer without profile: err = %v, want profile is required", err)
	}

	if err := s.initQUICServer(); err == nil || !strings.Contains(err.Error(), "profile is required") {
		t.Errorf("initQUICServer without profile: err = %v, want profile is required", err)
	}
}

// TestProfileExplicitFlowsToPolicy 验证显式 profile 经 derivePolicy 原样落到
// 两个子服务器的策略（零值 Policy 回退 DefaultServerPolicy(profile)）。
func TestProfileExplicitFlowsToPolicy(t *testing.T) {
	t.Parallel()

	for _, prof := range []corepb.Profile{corepb.Profile_PROFILE_INTL, corepb.Profile_PROFILE_GM} {
		s := facadeServerForTest(t, prof)
		if err := s.initNTLSServer(); err != nil {
			t.Fatalf("initNTLSServer(%v): %v", prof, err)
		}
		if err := s.initQUICServer(); err != nil {
			t.Fatalf("initQUICServer(%v): %v", prof, err)
		}
		if got := s.ntlsServer.Config().Policy.Profile; got != prof {
			t.Errorf("ntls policy profile = %v, want %v", got, prof)
		}
		if got := s.quicServer.Config().Policy.Profile; got != prof {
			t.Errorf("quic policy profile = %v, want %v", got, prof)
		}
	}
}

// TestQUICALPNs 验证 QUIC binding 双分支 ALPN：mbta/1（TLS 1.3 保留分支）与
// mbta/2（RFC 8998 主力分支），见 plan-quic-upgrade.md §7 三分支裁决。
func TestQUICALPNs(t *testing.T) {
	t.Parallel()
	if got := quic.ALPNMbta2; got != "mbta/2" {
		t.Errorf("mbta/2 ALPN = %q, want mbta/2", got)
	}
	if got := quic.ALPNMbta1; got != "mbta/1" {
		t.Errorf("mbta/1 ALPN = %q, want mbta/1", got)
	}
}

// ntlsServerCfgFor 构造能通过 NewServer 校验的最小配置（证书路径仅校验非空）。
func ntlsServerCfgFor(t *testing.T, mode ntls.Mode) ntls.ServerConfig {
	t.Helper()
	cfg := ntls.ServerConfig{Address: "127.0.0.1:0", Mode: mode}
	if mode.IsTLS13() {
		cfg.CertFile, cfg.KeyFile = "placeholder.crt", "placeholder.key"
	} else {
		cfg.SignCertFile, cfg.SignKeyFile = "s.pem", "s.key"
		cfg.EncCertFile, cfg.EncKeyFile = "e.pem", "e.key"
	}
	return cfg
}
