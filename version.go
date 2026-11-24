// Package mbta 提供 MBTA 协议的多 binding 客户端/服务端 facade。
//
// 支持的 binding：
//   - quic：QUIC + RFC 8998 国密（mbta/2）——传输恒 SM2/SM4-GCM/SM3
//   - ntls：TCP + TLCP / TLS 1.3（mbta-ntls/1、mbta-tls/1）
//
// 传输与应用层密码组合（profile）正交（core spec §9.5）：profile MUST 经
// [WithProfile] 显式配置——facade 不再按 binding 推断默认（mbta/1 时代的
// v1=intl / ntls=gm 映射已废止，plan-quic-upgrade.md §7-4）。
package mbta

import (
	"errors"
	"fmt"

	corepb "github.com/iuboy/mbta-go/corepb"
)

// ProtocolVersion 是 MBTA binding 标识。类型化（而非裸 string）让 WithVersion /
// Dial / ClientConfig.Version 在编译期拒绝拼错的版本串（"V1"、"quic2"）。
type ProtocolVersion string

// binding 标识，用于 [NewClient] 的分派。
const (
	// VersionQUIC 是 QUIC binding mbta/2 分支（RFC 8998 国密传输，主力）。
	VersionQUIC ProtocolVersion = "quic"
	// VersionV1 是 QUIC binding mbta/1 分支（TLS 1.3 传输，保留分支）。
	VersionV1   ProtocolVersion = "v1"
	VersionNTLS ProtocolVersion = "ntls"
)

// ImplementedVersions 返回当前已实现的 binding 集枚举（顺序即注册序：quic 先于
// ntls）。这是"支持哪些 binding"的唯一权威：ParseVersion 的合法集与 server
// facade 的 binding 注册集都以此为准——新增 binding 时在此追加一项。
func ImplementedVersions() []ProtocolVersion {
	return []ProtocolVersion{VersionQUIC, VersionV1, VersionNTLS}
}

// ParseVersion 把字符串解析为 ProtocolVersion。用于从配置文件/环境变量读取的场景
// （那里只能是 string）。合法集 = [ImplementedVersions] 枚举，未知返回 error。
// 用 fmt.Errorf（而非 core error）避免 version.go 反向依赖 core 包。
func ParseVersion(s string) (ProtocolVersion, error) {
	for _, v := range ImplementedVersions() {
		if ProtocolVersion(s) == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("unsupported version: %s (implemented: %v)", s, ImplementedVersions())
}

// requireProfile 校验 profile 已显式配置（facade 默认映射废止的唯一守卫点，
// 客户端/服务端两处 init 共用；错误信息按调用侧指名对应选项）。
func requireProfile(p corepb.Profile) error {
	if p == corepb.Profile_PROFILE_UNSPECIFIED {
		return errors.New("profile is required: set it explicitly via WithClientProfile/WithProfile (facade no longer infers profile from binding)")
	}
	return nil
}
