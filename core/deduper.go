package core

// deduper.go：应用层关联去重器（CorrelationDeduper）。
//
// 用途：跨连接 at-least-once 边界的应用层闭环（spec"部署模型与投递语义"节）。
// batch 在连接 1 上 accepted 未 durable → 连接死亡 → 客户端在连接 2 以新 seq
// 重发——任何 seq/epoch 设计都无法跨连接关联，标准做法是 sink 实现者按
// Batch.Meta.Correlation 幂等（Kafka consumer、Fluentd chunk dedup 同款）。
// 本类型提供进程级 LRU + 可选 TTL 的一行式实现：
//
//	d := core.NewCorrelationDeduper(65536, time.Hour)
//	func(ctx, ev, done) {
//	    if d.Dedup(ev.Meta.Correlation) { process(ev) }  // true=首次
//	    done(core.Outcome{Level: core.OutcomeDurable})    // 重复也确认（已处理过）
//	}
//
// 空 correlation 视为"不去重"（恒放行）——correlation 是可选字段，
// 未携带者的去重责任在应用自身。

import (
	"container/list"
	"sync"
	"time"
)

// CorrelationDeduper 是进程级 LRU 关联去重器（并发安全）。
//
// 去重键为 (agentID, correlation) 复合——不同 agent 的相同 correlation 互不影响
// （此前单键会让多 agent 舰队的同值句柄互相吞掉，审查 P1-4）。
type CorrelationDeduper struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	seen  map[string]time.Time
	order list.List                // key 到达序（队首最旧，容量淘汰）
	pos   map[string]*list.Element // key → order 节点反向索引（O(1) 定位淘汰）
}

// NewCorrelationDeduper 创建去重器。capacity ≤0 取 65536；ttl ≤0 表示不过期
// （仅容量淘汰）。
func NewCorrelationDeduper(capacity int, ttl time.Duration) *CorrelationDeduper {
	if capacity <= 0 {
		capacity = 65536
	}
	return &CorrelationDeduper{
		cap:  capacity,
		ttl:  ttl,
		seen: make(map[string]time.Time, 1024),
		pos:  make(map[string]*list.Element, 1024),
	}
}

// dedupKey 构造内部复合键（\x1f 分隔——correlation 已禁止控制字符，
// 服务端 MaxBatchCorrelationLen 校验链保证分隔符不冲突）。
func dedupKey(agentID, correlation string) string {
	return agentID + "\x1f" + correlation
}

// Dedup 报告 (agentID, correlation) 是否首次出现：首次返回 true（放行）并登记；
// 重复或已过期被淘汰后重新出现也返回 true。空 correlation 视为「不去重」
// （恒放行）——correlation 是可选字段，未携带者的去重责任在应用自身。
func (d *CorrelationDeduper) Dedup(agentID, correlation string) bool {
	if correlation == "" {
		return true
	}
	return d.dedup(dedupKey(agentID, correlation))
}

// Seen 报告 (agentID, correlation) 是否在窗口内（不登记）。
func (d *CorrelationDeduper) Seen(agentID, correlation string) bool {
	if correlation == "" {
		return false
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	ts, ok := d.seen[dedupKey(agentID, correlation)]
	if !ok {
		return false
	}
	return d.ttl <= 0 || now.Sub(ts) < d.ttl
}

// Len 返回当前登记数。
func (d *CorrelationDeduper) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}

// dedup 是键已合成的去重实现（Dedup 的内部路径）。
func (d *CorrelationDeduper) dedup(key string) bool {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if ts, ok := d.seen[key]; ok {
		if d.ttl <= 0 || now.Sub(ts) < d.ttl {
			return false // 窗口内重复
		}
		// 过期：视作首次。经反向索引 O(1) 定位旧节点（此前线性扫描 order——
		// 攻击者控制 correlation 值在过期边界精准重放可放大到 O(cap)/次）。
		if e, ok := d.pos[key]; ok {
			d.order.Remove(e)
			delete(d.pos, key)
		}
		delete(d.seen, key)
	}
	d.seen[key] = now
	d.pos[key] = d.order.PushBack(key)
	for len(d.seen) > d.cap {
		front := d.order.Front()
		if front == nil {
			break
		}
		delete(d.seen, front.Value.(string))
		delete(d.pos, front.Value.(string))
		d.order.Remove(front)
	}
	return true
}
