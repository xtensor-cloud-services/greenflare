package dns

import (
	"hash/fnv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	shardCount       = 64
	defaultStaleGrace = 5 * time.Minute
	negativeTTL       = 30 * time.Second
)

type cacheEntry struct {
	msg        *dns.Msg
	expiresAt  time.Time
	staleUntil time.Time
}

type cacheShard struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	maxSize int
}

type ShardedCache struct {
	shards [shardCount]cacheShard
}

func NewShardedCache(maxEntries int) *ShardedCache {
	perShard := maxEntries / shardCount
	if perShard < 16 {
		perShard = 16
	}
	c := &ShardedCache{}
	for i := range c.shards {
		c.shards[i] = cacheShard{
			entries: make(map[string]cacheEntry, perShard),
			maxSize: perShard,
		}
	}
	return c
}

func cacheKey(qname string, qtype, qclass uint16) string {
	return strings.ToLower(qname) + "|" + dns.TypeToString[qtype] + "|" + dns.ClassToString[qclass]
}

func (c *ShardedCache) shardFor(key string) *cacheShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.shards[h.Sum32()%shardCount]
}

func (c *ShardedCache) Get(qname string, qtype, qclass uint16) (msg *dns.Msg, stale bool, ok bool) {
	key := cacheKey(qname, qtype, qclass)
	shard := c.shardFor(key)
	now := time.Now()

	shard.mu.RLock()
	entry, found := shard.entries[key]
	shard.mu.RUnlock()

	if !found {
		return nil, false, false
	}
	if now.After(entry.staleUntil) {
		shard.mu.Lock()
		delete(shard.entries, key)
		shard.mu.Unlock()
		return nil, false, false
	}

	cp := entry.msg.Copy()
	if now.After(entry.expiresAt) {
		return cp, true, true
	}

	remaining := uint32(entry.expiresAt.Sub(now).Seconds())
	if remaining == 0 {
		remaining = 1
	}
	for _, rr := range cp.Answer {
		rr.Header().Ttl = remaining
	}
	return cp, false, true
}

func (c *ShardedCache) Set(qname string, qtype, qclass uint16, msg *dns.Msg) {
	if msg == nil {
		return
	}

	ttl := minTTL(msg)
	if ttl == 0 {
		if msg.Rcode == dns.RcodeNameError {
			ttl = negativeTTL
		} else {
			return
		}
	}

	key := cacheKey(qname, qtype, qclass)
	shard := c.shardFor(key)
	now := time.Now()

	entry := cacheEntry{
		msg:        msg.Copy(),
		expiresAt:  now.Add(ttl),
		staleUntil: now.Add(ttl + defaultStaleGrace),
	}

	shard.mu.Lock()
	if len(shard.entries) >= shard.maxSize {
		evictOne(shard, now)
	}
	shard.entries[key] = entry
	shard.mu.Unlock()
}

func (c *ShardedCache) Purge() {
	for i := range c.shards {
		c.shards[i].mu.Lock()
		clear(c.shards[i].entries)
		c.shards[i].mu.Unlock()
	}
}

func evictOne(s *cacheShard, now time.Time) {
	var oldestKey string
	var oldestExp time.Time
	for k, v := range s.entries {
		if now.After(v.staleUntil) {
			delete(s.entries, k)
			return
		}
		if oldestKey == "" || v.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = v.expiresAt
		}
	}
	if oldestKey != "" {
		delete(s.entries, oldestKey)
	}
}

func minTTL(msg *dns.Msg) time.Duration {
	var min uint32
	for _, rr := range msg.Answer {
		t := rr.Header().Ttl
		if min == 0 || t < min {
			min = t
		}
	}
	if min == 0 {
		return 0
	}
	return time.Duration(min) * time.Second
}
