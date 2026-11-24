package core

// controlframe.go：控制平面认证（审查 P1-5 完整解，方案 A——控制帧 MAC 尾接）。
//
// 握手完成后的控制帧（S→C 与 C→S，除 §3 规定的豁免面）payload 后附 trailer：
//
//	trailer = seq(8B BE) ‖ mac(12B)
//	mac     = HMAC(profileHash, ctrl_mac_key, frame_type ‖ payload ‖ seq)[:12]
//
// 双向独立密钥（C2SCtrlMACKey / S2CCtrlMACKey，spec §2.3 追加 Expand 段）——
// 方向混淆 = MAC 必然不匹配。seq 双向独立、单调递增：控制帧走可靠有序通道
// （TCP 单流 / QUIC control stream），协议层发送侧串行化保证 wire 顺序 = seq
// 顺序，接收侧严格递增判定即可防重放（无需滑动窗口）。
//
// 豁免面（不附 trailer）：C→S 的 HELLO（密钥尚未派生）；S→C 的 HELLO_NAK
// （认证失败语义本身）；S→C 的 HELLO_ACK（由 finished MAC 认证，密钥日程内建）。
// 数据域帧（BATCH/DGRAM）不涉——Envelope 已有 AEAD。
//
// 校验失败 = `control_auth_bad` + 拆连（维护者裁决：控制面完整性破坏即会话
// 不可信，与数据面 envelope_open_failed 拆连语义对齐）。

import (
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"

	corepb "github.com/iuboy/mbta-go/corepb"
)

// ControlMACLen 是控制帧 trailer 的 HMAC 截断长度（96-bit：控制帧低频且校验
// 失败即拆连，安全余量充足；数据面 AEAD tag 仍为 128-bit）。
const ControlMACLen = 12

// ControlSeqLen 是 trailer 中 seq 字段的字节宽（u64 BE）。
const ControlSeqLen = 8

// ControlTrailerLen 是控制帧 trailer 总长（seq + mac）。
const ControlTrailerLen = ControlSeqLen + ControlMACLen

// controlMAC 计算 trailer MAC：HMAC(profileHash, key, frame_type‖payload‖seq)[:12]。
func controlMAC(p corepb.Profile, key []byte, typ uint8, payload []byte, seq uint64) []byte {
	mac := hmac.New(ProfileHash(p), key)
	var typBuf [1]byte
	typBuf[0] = typ
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	// HMAC 的 hash.Write 恒 (len, nil)——错误可安全忽略（go vet 静默路径，
	// revive 要求显式处置）。
	_, _ = mac.Write(typBuf[:])
	_, _ = mac.Write(payload)
	_, _ = mac.Write(seqBuf[:])
	return mac.Sum(nil)[:ControlMACLen]
}

// SealControlFrame 为控制帧附加认证 trailer，返回 wire payload（原 payload +
// trailer）。发送侧在写序列化临界区内调用（seq 分配与写同锁，保证 wire 顺序
// = seq 顺序）。
func SealControlFrame(p corepb.Profile, key []byte, typ uint8, payload []byte, seq uint64) []byte {
	out := make([]byte, 0, len(payload)+ControlTrailerLen)
	out = append(out, payload...)
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	out = append(out, seqBuf[:]...)
	out = append(out, controlMAC(p, key, typ, payload, seq)...)
	return out
}

// OpenControlFrame 校验并剥离控制帧 trailer，返回原 payload 与发送侧 seq。
// 错误恒为 `control_auth_bad`（trailer 长度不足、MAC 不匹配；seq 单调性由
// 协议层判定——本函数只做内容认证）。
func OpenControlFrame(p corepb.Profile, key []byte, typ uint8, wire []byte) (payload []byte, seq uint64, err error) {
	if len(wire) < ControlTrailerLen {
		return nil, 0, NewError(ErrCodeControlAuthBad,
			"control frame shorter than auth trailer")
	}
	body := wire[:len(wire)-ControlTrailerLen]
	trailer := wire[len(wire)-ControlTrailerLen:]
	seq = binary.BigEndian.Uint64(trailer[:ControlSeqLen])
	want := controlMAC(p, key, typ, body, seq)
	got := trailer[ControlSeqLen:]
	if subtle.ConstantTimeCompare(want, got) != 1 {
		return nil, 0, NewError(ErrCodeControlAuthBad,
			"control frame MAC mismatch")
	}
	return body, seq, nil
}
