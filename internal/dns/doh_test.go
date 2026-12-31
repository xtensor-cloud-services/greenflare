package dns

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

func TestDoHHandler(t *testing.T) {
	snaps := NewSnapshotStore()
	_ = snaps.Swap([]store.Zone{
		{
			ID:   1,
			Name: "doh.local.",
			Records: []store.Record{
				{Name: "doh.local.", Type: "A", Content: "192.0.2.77", TTL: 60},
			},
		},
	})

	srv := NewServer(":0", nil, snaps, NewShardedCache(64), nil)
	h := srv.DoHHandler()

	q := new(dns.Msg)
	q.SetQuestion("doh.local.", dns.TypeA)
	wire, _ := q.Pack()

	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(rec.Body.Bytes()); err != nil {
		t.Fatalf("unpack doh response: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
}
