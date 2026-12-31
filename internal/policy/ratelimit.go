package policy

import (
	"hash/fnv"
	"net"
	"sync"
	"time"
)

const rlShards = 64

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

type rlShard struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type RateLimiter struct {
	qps    float64
	burst  float64
	shards [rlShards]rlShard
}

func NewRateLimiter(qps, burst int) *RateLimiter {
	if qps <= 0 {
		return nil
	}
	if burst < qps {
		burst = qps
	}
	rl := &RateLimiter{
		qps:   float64(qps),
		burst: float64(burst),
	}
	for i := range rl.shards {
		rl.shards[i].buckets = make(map[string]*bucket, 64)
	}
	return rl
}

func (rl *RateLimiter) Allow(ip net.IP) bool {
	if rl == nil || ip == nil {
		return true
	}
	return rl.allowKey(ip.String())
}

func (rl *RateLimiter) AllowSubnet(ip net.IP) bool {
	if rl == nil || ip == nil {
		return true
	}
	return rl.allowKey(subnetKey(ip))
}

func subnetKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func (rl *RateLimiter) allowKey(key string) bool {
	shard := rl.shardFor(key)
	now := time.Now()

	shard.mu.Lock()
	defer shard.mu.Unlock()

	if len(shard.buckets) > 4096 {
		for k, b := range shard.buckets {
			if now.Sub(b.lastSeen) > 2*time.Minute {
				delete(shard.buckets, k)
			}
		}
	}

	b, ok := shard.buckets[key]
	if !ok {
		shard.buckets[key] = &bucket{
			tokens:   rl.burst - 1,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * rl.qps
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	b.lastSeen = now

	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

func (rl *RateLimiter) shardFor(key string) *rlShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &rl.shards[h.Sum32()%rlShards]
}
