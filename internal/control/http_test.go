package control

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

func TestControlAPIHotReloadAndPhase2(t *testing.T) {
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "ctrl.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	snaps := gfdns.NewSnapshotStore()
	policies := policy.NewPolicyStore()
	cache := gfdns.NewShardedCache(256)
	stats := gfdns.NewStats()
	srv := NewServer(":0", st, snaps, policies, cache, stats, nil)
	h := srv.Handler()

	// Create zone
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zones", bytes.NewBufferString(`{"name":"demo.local"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create zone failed: %d %s", rec.Code, rec.Body.String())
	}
	var z store.Zone
	_ = json.Unmarshal(rec.Body.Bytes(), &z)

	// Add record and verify hot-reload
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/records", z.ID),
		bytes.NewBufferString(`{"name":"api","type":"A","content":"10.0.0.5","ttl":60,"proxied":true}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create record failed: %d %s", rec.Code, rec.Body.String())
	}

	res := snaps.Load().Lookup("api.demo.local.", dns.TypeA)
	if !res.Authoritative || len(res.Answers) != 1 {
		t.Fatalf("expected hot-reloaded authoritative record, got %+v", res)
	}

	// Export & Import BIND
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/zones/%d/export", z.ID), nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Fatalf("unexpected BIND export: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/import", z.ID),
		bytes.NewBufferString(`{"zone_file":"cdn 120 IN A 10.0.0.9\n"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("BIND import failed: %d %s", rec.Code, rec.Body.String())
	}
	if res := snaps.Load().Lookup("cdn.demo.local.", dns.TypeA); !res.Authoritative || len(res.Answers) != 1 {
		t.Fatalf("expected imported record in live snapshot, got %+v", res)
	}

	// Rollback to rev 2 (before BIND import)
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/rollback", z.ID),
		bytes.NewBufferString(`{"revision":2}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", rec.Code, rec.Body.String())
	}
	if res := snaps.Load().Lookup("cdn.demo.local.", dns.TypeA); len(res.Answers) != 0 {
		t.Fatalf("expected cdn record removed after rollback, got %+v", res)
	}

	// Create firewall rule and verify hot-reload
	req = httptest.NewRequest(http.MethodPost, "/api/v1/rules",
		bytes.NewBufferString(`{"priority":10,"name":"block bad","match_type":"suffix","pattern":"bad.example","action":"block"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create rule failed: %d %s", rec.Code, rec.Body.String())
	}
	if act, _ := policies.Load().Evaluate("sub.bad.example.", nil); act != policy.ActionBlock {
		t.Fatalf("expected block policy, got %q", act)
	}

	// Audit log should have entries
	req = httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "rollback_zone") {
		t.Fatalf("expected audit log entries, got %d %s", rec.Code, rec.Body.String())
	}
}
