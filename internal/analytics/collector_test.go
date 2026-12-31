package analytics

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestCollectorRollupsAndQueries(t *testing.T) {
	c, err := NewCollector(filepath.Join(t.TempDir(), "analytics.db"), 64)
	if err != nil {
		t.Fatalf("new collector: %v", err)
	}
	defer c.Close()

	now := time.Now().UTC()
	c.Record(Event{Time: now, Client: "127.0.0.1", QName: "api.example.com.", QType: "A", Outcome: "auth", LatencyUs: 120})
	c.Record(Event{Time: now, Client: "127.0.0.1", QName: "api.example.com.", QType: "A", Outcome: "cache", LatencyUs: 40})
	c.Record(Event{Time: now, Client: "127.0.0.1", QName: "ads.example.com.", QType: "A", Outcome: "blocked", LatencyUs: 15})

	ctx := context.Background()
	if err := c.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}

	ts, err := c.TimeSeries(ctx, 10)
	if err != nil || len(ts) != 1 {
		t.Fatalf("expected 1 rollup bucket, got %+v (err=%v)", ts, err)
	}
	if ts[0].Total != 3 || ts[0].Auth != 1 || ts[0].Cache != 1 || ts[0].Blocked != 1 {
		t.Fatalf("unexpected bucket counts: %+v", ts[0])
	}

	top, err := c.TopDomains(ctx, 5)
	if err != nil || len(top) != 2 || top[0].QName != "api.example.com." || top[0].Count != 2 {
		t.Fatalf("unexpected top domains: %+v (err=%v)", top, err)
	}

	logs, err := c.QueryLogs(ctx, "ads", "blocked", 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 filtered log, got %+v (err=%v)", logs, err)
	}

	pct, err := c.LatencyPercentiles(ctx)
	if err != nil || pct.P99Us < 120 {
		t.Fatalf("unexpected percentiles: %+v (err=%v)", pct, err)
	}
}
