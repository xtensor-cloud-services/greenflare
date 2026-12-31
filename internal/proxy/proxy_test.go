package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/store"
)

func TestGreenCloudProxyAndCache(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write([]byte("hello from origin"))
	}))
	defer origin.Close()

	originAddr := strings.TrimPrefix(origin.URL, "http://")

	snaps := gfdns.NewSnapshotStore()
	err := snaps.Swap([]store.Zone{
		{
			ID:   1,
			Name: "edge.local.",
			Records: []store.Record{
				{Name: "app.edge.local.", Type: "CNAME", Content: originAddr, Proxied: true},
				{Name: "direct.edge.local.", Type: "A", Content: "192.0.2.1", Proxied: false},
			},
		},
	})
	if err != nil {
		t.Fatalf("swap: %v", err)
	}

	srv := NewServer(":0", snaps, nil)
	h := srv.Handler()

	// Non-proxied host returns 404
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "direct.edge.local"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-proxied host, got %d", rec.Code)
	}

	// First proxied request -> MISS
	req = httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Host = "app.edge.local"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("GF-Cache-Status") != "MISS" {
		t.Fatalf("expected 200 MISS, got %d (%s)", rec.Code, rec.Header().Get("GF-Cache-Status"))
	}

	// Second proxied request -> HIT
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || rec2.Header().Get("GF-Cache-Status") != "HIT" {
		t.Fatalf("expected 200 HIT, got %d (%s)", rec2.Code, rec2.Header().Get("GF-Cache-Status"))
	}
	if originHits.Load() != 1 {
		t.Fatalf("expected 1 origin hit, got %d", originHits.Load())
	}
}

func TestWAFAndHTTPRateLimitAndTLS(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	snaps := gfdns.NewSnapshotStore()
	_ = snaps.Swap([]store.Zone{
		{
			ID:   1,
			Name: "waf.local.",
			Records: []store.Record{
				{Name: "app.waf.local.", Type: "CNAME", Content: strings.TrimPrefix(origin.URL, "http://"), Proxied: true},
			},
		},
	})

	waf := NewWAFStore()
	err := waf.Swap([]store.HTTPRule{
		{Priority: 10, Name: "allow health", Field: "path", Operator: "exact", Pattern: "/admin/health", Action: "allow", Enabled: true},
		{Priority: 20, Name: "block admin", Field: "path", Operator: "prefix", Pattern: "/admin", Action: "block", Enabled: true},
		{Priority: 30, Name: "block curl", Field: "ua", Operator: "contains", Pattern: "badbot", Action: "block", Enabled: true},
	})
	if err != nil {
		t.Fatalf("waf swap: %v", err)
	}

	srv := NewServer(":0", snaps, nil)
	srv.WAF = waf
	srv.Limiter = policy.NewRateLimiter(5, 5)
	h := srv.Handler()

	// Blocked path -> 403
	req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
	req.Host = "app.waf.local"
	req.RemoteAddr = "198.51.100.10:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on blocked path, got %d", rec.Code)
	}

	// Allowed exception -> 200
	req = httptest.NewRequest(http.MethodGet, "/admin/health", nil)
	req.Host = "app.waf.local"
	req.RemoteAddr = "198.51.100.10:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on allowed path, got %d", rec.Code)
	}

	// Rate limit exceeded -> 429
	for i := 0; i < 4; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst, got %d", rec.Code)
	}

	// Self-signed TLS cert generation works
	cert, err := loadOrGenerateTLS("", "")
	if err != nil || len(cert.Certificate) == 0 {
		t.Fatalf("expected generated self-signed cert, got err=%v", err)
	}
}
