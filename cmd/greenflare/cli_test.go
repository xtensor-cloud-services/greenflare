package main

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/greenflare/greenflare/internal/control"
	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/store"
)

func TestCLIAgainstLiveControlServer(t *testing.T) {
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "cli.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	snaps := gfdns.NewSnapshotStore()
	policies := policy.NewPolicyStore()
	cache := gfdns.NewShardedCache(64)
	ctrl := control.NewServer(":0", st, snaps, policies, cache, gfdns.NewStats(), nil)
	ctrl.APIToken = "secret-token"

	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	t.Setenv("GREENFLARE_URL", ts.URL)
	t.Setenv("GREENFLARE_TOKEN", "secret-token")

	if err := runZone([]string{"create", "--json", "agent.local"}); err != nil {
		t.Fatalf("zone create: %v", err)
	}
	if err := runRecord([]string{"add", "--proxied", "--ttl", "120", "agent.local", "api", "A", "10.0.0.8"}); err != nil {
		t.Fatalf("record add: %v", err)
	}
	if err := runRule([]string{"add", "--priority", "10", "block-ads", "suffix", "ads.agent.local", "block"}); err != nil {
		t.Fatalf("rule add: %v", err)
	}
	if err := runStatus([]string{"--json"}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if err := runCache([]string{"purge"}); err != nil {
		t.Fatalf("cache purge: %v", err)
	}
}
