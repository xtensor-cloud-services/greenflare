package dns

import (
	"sync"
	"sync/atomic"
	"time"
)

const maxRecentLogs = 100

type QueryLog struct {
	Time      time.Time `json:"time"`
	Client    string    `json:"client"`
	QName     string    `json:"qname"`
	QType     string    `json:"qtype"`
	Outcome   string    `json:"outcome"`
	LatencyUs int64     `json:"latency_us"`
}

type StatsSnapshot struct {
	Total       uint64     `json:"total"`
	Auth        uint64     `json:"auth"`
	Cache       uint64     `json:"cache"`
	Upstream    uint64     `json:"upstream"`
	NXDOMAIN    uint64     `json:"nxdomain"`
	Blocked     uint64     `json:"blocked"`
	RateLimited uint64     `json:"rate_limited"`
	Errors      uint64     `json:"errors"`
	Recent      []QueryLog `json:"recent"`
}

type Stats struct {
	total       atomic.Uint64
	auth        atomic.Uint64
	cache       atomic.Uint64
	upstream    atomic.Uint64
	nxdomain    atomic.Uint64
	blocked     atomic.Uint64
	rateLimited atomic.Uint64
	errors      atomic.Uint64

	mu   sync.Mutex
	logs []QueryLog
	pos  int
	full bool
}

func NewStats() *Stats {
	return &Stats{
		logs: make([]QueryLog, maxRecentLogs),
	}
}

func (s *Stats) Record(entry QueryLog) {
	s.total.Add(1)
	switch entry.Outcome {
	case "auth":
		s.auth.Add(1)
	case "cache", "cache-stale":
		s.cache.Add(1)
	case "upstream":
		s.upstream.Add(1)
	case "nxdomain":
		s.auth.Add(1)
		s.nxdomain.Add(1)
	case "blocked", "sinkhole":
		s.blocked.Add(1)
	case "ratelimit":
		s.rateLimited.Add(1)
	case "error":
		s.errors.Add(1)
	}

	s.mu.Lock()
	s.logs[s.pos] = entry
	s.pos = (s.pos + 1) % maxRecentLogs
	if s.pos == 0 {
		s.full = true
	}
	s.mu.Unlock()
}

func (s *Stats) Snapshot() StatsSnapshot {
	s.mu.Lock()
	var recent []QueryLog
	if s.full {
		recent = make([]QueryLog, 0, maxRecentLogs)
		for i := 0; i < maxRecentLogs; i++ {
			idx := (s.pos - 1 - i + maxRecentLogs) % maxRecentLogs
			recent = append(recent, s.logs[idx])
		}
	} else {
		recent = make([]QueryLog, 0, s.pos)
		for i := s.pos - 1; i >= 0; i-- {
			recent = append(recent, s.logs[i])
		}
	}
	s.mu.Unlock()

	return StatsSnapshot{
		Total:       s.total.Load(),
		Auth:        s.auth.Load(),
		Cache:       s.cache.Load(),
		Upstream:    s.upstream.Load(),
		NXDOMAIN:    s.nxdomain.Load(),
		Blocked:     s.blocked.Load(),
		RateLimited: s.rateLimited.Load(),
		Errors:      s.errors.Load(),
		Recent:      recent,
	}
}
