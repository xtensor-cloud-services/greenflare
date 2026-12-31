package dns

import (
	"testing"

	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

func TestSnapshotLookup(t *testing.T) {
	zones := []store.Zone{
		{
			ID:   1,
			Name: "example.com.",
			Records: []store.Record{
				{Name: "example.com.", Type: "A", Content: "192.0.2.1", TTL: 300},
				{Name: "www.example.com.", Type: "CNAME", Content: "example.com.", TTL: 300},
				{Name: "*.dev.example.com.", Type: "A", Content: "192.0.2.99", TTL: 60},
			},
		},
	}

	ss := NewSnapshotStore()
	if err := ss.Swap(zones); err != nil {
		t.Fatalf("swap snapshot: %v", err)
	}
	snap := ss.Load()

	res := snap.Lookup("example.com.", dns.TypeA)
	if !res.Authoritative || len(res.Answers) != 1 {
		t.Fatalf("expected 1 authoritative answer, got %+v", res)
	}

	// CNAME fallback when asking for A on a CNAME label
	res = snap.Lookup("www.example.com.", dns.TypeA)
	if !res.Authoritative || len(res.Answers) != 1 || res.Answers[0].Header().Rrtype != dns.TypeCNAME {
		t.Fatalf("expected CNAME fallback, got %+v", res)
	}

	// Wildcard match
	res = snap.Lookup("app.dev.example.com.", dns.TypeA)
	if !res.Authoritative || len(res.Answers) != 1 {
		t.Fatalf("expected wildcard match, got %+v", res)
	}
	if res.Answers[0].Header().Name != "app.dev.example.com." {
		t.Fatalf("expected rewritten wildcard owner name, got %s", res.Answers[0].Header().Name)
	}

	// Authoritative NXDOMAIN
	res = snap.Lookup("missing.example.com.", dns.TypeA)
	if !res.Authoritative || res.FoundName || len(res.Answers) != 0 {
		t.Fatalf("expected authoritative NXDOMAIN, got %+v", res)
	}

	// Authoritative NODATA
	res = snap.Lookup("example.com.", dns.TypeAAAA)
	if !res.Authoritative || !res.FoundName || len(res.Answers) != 0 {
		t.Fatalf("expected authoritative NODATA, got %+v", res)
	}

	// Non-authoritative
	res = snap.Lookup("google.com.", dns.TypeA)
	if res.Authoritative {
		t.Fatalf("expected non-authoritative miss, got %+v", res)
	}
}

func TestShardedCache(t *testing.T) {
	c := NewShardedCache(1024)

	msg := new(dns.Msg)
	msg.SetQuestion("example.org.", dns.TypeA)
	rr, _ := dns.NewRR("example.org. 60 IN A 93.184.216.34")
	msg.Answer = append(msg.Answer, rr)

	c.Set("example.org.", dns.TypeA, dns.ClassINET, msg)

	got, stale, ok := c.Get("example.org.", dns.TypeA, dns.ClassINET)
	if !ok || stale || len(got.Answer) != 1 {
		t.Fatalf("expected fresh cache hit, got ok=%v stale=%v answers=%d", ok, stale, len(got.Answer))
	}
}
