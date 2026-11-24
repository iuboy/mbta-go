package core

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxSignalFieldLen 是网络来源字符串进入日志前的截断上限（[SanitizeForLog] 使用，
// 名称沿用旧 SignalBatch 字符串字段界）。取值保守（远小于 max_batch_bytes 默认
// 8MB），兼顾日志注入防护与内存放大抑制。
const MaxSignalFieldLen = 4096

// MaxAgentIDLen 是 agent_id 字段的最大字节长度。agent_id 作为 metrics label 来源、
// sink 调用参数、命令寻址目标及日志标识，须严格限制长度以防 DoS 与日志注入。
const MaxAgentIDLen = 256

// MaxBatchCorrelationLen 是 Batch.correlation 的最大字节长度（与单个 signal 字段
// 同界）。correlation 是解密后 batch 内的明文字符串、无 8MB 解压上限之外的独立
// 约束：不设界时恶意对端可在 in-flight slot 与 Duplicate 回执回显路径驻留/放大
// 近 8MB（64 slot 并发 ≈ 448MB 驻留）。
const MaxBatchCorrelationLen = 4096

// validateAgentID 校验 agent_id：非空、长度上限、不含控制字符（含 \t \n \r）。
// agent_id 是客户端自报的服务/实例标识符，若含换行等控制字符可被用于日志注入攻击
// （syslog/ELK 行伪造），因此使用严格的控制字符校验（含 \t \n \r）。
func validateAgentID(agentID string) error {
	if len(agentID) == 0 {
		return NewError(ErrCodeBatchInvalid, "agent_id must not be empty")
	}
	if len(agentID) > MaxAgentIDLen {
		return NewError(ErrCodeBatchInvalid, fmt.Sprintf("agent_id exceeds maximum length %d", MaxAgentIDLen))
	}
	if hasStrictControlChars(agentID) {
		return NewError(ErrCodeBatchInvalid, "agent_id contains control characters")
	}
	return nil
}

// hasStrictControlChars 报告 s 是否含任何控制字符（含 \t \n \r 和 DEL）。
// 用于 agent_id、attribute key、metric field key 等标识符——这些字段会出现在
// 日志/metrics label 中，含换行符可构造日志注入攻击。
func hasStrictControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ValidateHostPort 校验 host:port 格式的网络地址（v1 UDP / ntls TCP 共用）。
// 在 NewClient 构造期 fail-fast 调用，避免错误地址拖到 Connect 的 dial 层才报
// 一个低层 resolver 错误（错误归因不准）。接受 IPv6 字面量如 "[::1]:7400"。
func ValidateHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return NewError(ErrCodeConfig, fmt.Sprintf("invalid address %q: %v", addr, err))
	}
	if host == "" {
		return NewError(ErrCodeConfig, fmt.Sprintf("invalid address %q: missing host", addr))
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return NewError(ErrCodeConfig, fmt.Sprintf("invalid address %q: port out of range", addr))
	}
	return nil
}

// ValidateListenAddr 校验服务端监听地址（v1 QUIC/UDP 与 ntls TCP 共用）。
//
// 与 ValidateHostPort 的关键区别：监听地址允许 host 为空（":7400" = 全网卡，
// Go net.Listen/quic.Listen 合法）和 port=0（系统分配端口，e2e 测试常用）。
// 客户端 dial 地址则要求 host 非空 + port 1-65535，故二者用不同 helper。
//
// 仅校验结构性错误（缺端口、端口越界）；IP/host 合法性判断留给操作系统 listen
// （listen 是权威校验源，能区分格式错/地址不可 bind/权限不足/端口占用，库内重复
// 实现这套判断既不完整又可能与 OS 行为不一致）。在 NewServer 构造期 fail-fast 调用，
// 避免错误地址拖到 Start→Listen 才报低层错误。
func ValidateListenAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return NewError(ErrCodeConfig, fmt.Sprintf("invalid listen address %q: %v", addr, err))
	}
	if port == "" {
		return NewError(ErrCodeConfig, fmt.Sprintf("invalid listen address %q: missing port", addr))
	}
	// port=0 合法（系统分配端口）；非 0 时校验范围。
	if port != "0" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return NewError(ErrCodeConfig, fmt.Sprintf("invalid listen address %q: port out of range", addr))
		}
	}
	return nil
}

// SanitizeForLog 清洗用于日志输出的网络来源字符串：截断超长值，把所有 C0 控制字符
// （0x00-0x1F）和 DEL（0x7F）替换为空格。用于 slog 打印 reason 等不可信字段，
// 防御日志注入（换行伪造日志行、ANSI 转义终端注入、null 截断等）。
//
// 注意：\n \r 也被替换——防御换行注入。slog 自身已对结构化值做转义，
// 但当日志被转发到 syslog/journald/ELK 等外部系统时，中间层可能丢失转义。
// SanitizeForLog 提供 defense-in-depth。
func SanitizeForLog(s string) string {
	truncated := false
	if len(s) > MaxSignalFieldLen {
		// 截断到最后一个有效 UTF-8 边界，避免在多字节字符中间截断产生无效 UTF-8。
		end := MaxSignalFieldLen
		for end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		s = s[:end]
		truncated = true
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if truncated {
		s += "…(truncated)"
	}
	return s
}
