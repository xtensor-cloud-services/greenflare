package policy

import (
	"net"
	"testing"

	"github.com/greenflare/greenflare/internal/store"
)

func TestPolicyEvaluation(t *testing.T) {
	ps := NewPolicyStore()
	err := ps.Swap([]store.Rule{
		{Priority: 10, Name: "allow vip", MatchType: "exact", Pattern: "vip.ads.example.com", Action: "allow", Enabled: true},
		{Priority: 20, Name: "block ads", MatchType: "suffix", Pattern: "ads.example.com", Action: "block", Enabled: true},
		{Priority: 30, Name: "sinkhole", MatchType: "exact", Pattern: "bad.test", Action: "sinkhole", Target: "127.0.0.1", Enabled: true},
		{Priority: 40, Name: "cidr block", MatchType: "cidr", Pattern: "198.51.100.0/24", Action: "block", Enabled: true},
	})
	if err != nil {
		t.Fatalf("swap rules: %v", err)
	}

	cs := ps.Load()
	ip := net.ParseIP("192.0.2.5")

	if act, _ := cs.Evaluate("vip.ads.example.com.", ip); act != ActionAllow {
		t.Fatalf("expected allow, got %q", act)
	}
	if act, _ := cs.Evaluate("track.ads.example.com.", ip); act != ActionBlock {
		t.Fatalf("expected block, got %q", act)
	}
	if act, tgt := cs.Evaluate("bad.test.", ip); act != ActionSinkhole || !tgt.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("expected sinkhole 127.0.0.1, got %q %v", act, tgt)
	}
	if act, _ := cs.Evaluate("example.org.", net.ParseIP("198.51.100.42")); act != ActionBlock {
		t.Fatalf("expected cidr block, got %q", act)
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, 2)
	ip := net.ParseIP("203.0.113.9")

	if !rl.Allow(ip) || !rl.Allow(ip) {
		t.Fatal("expected initial burst of 2 to pass")
	}
	if rl.Allow(ip) {
		t.Fatal("expected 3rd immediate request to be rate limited")
	}
}
