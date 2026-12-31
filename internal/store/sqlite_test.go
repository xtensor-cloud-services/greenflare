package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestSQLiteZoneAndRecords(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	z, err := st.CreateZone(ctx, "example.com")
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}
	if z.Name != "example.com." {
		t.Fatalf("expected normalized name example.com., got %q", z.Name)
	}

	if _, err := st.CreateZone(ctx, "EXAMPLE.COM."); err != ErrConflict {
		t.Fatalf("expected ErrConflict on duplicate zone, got %v", err)
	}

	r1, err := st.CreateRecord(ctx, Record{
		ZoneID:  z.ID,
		Name:    "@",
		Type:    "A",
		Content: "192.0.2.10",
		TTL:     120,
		Proxied: true,
	})
	if err != nil {
		t.Fatalf("create apex record: %v", err)
	}
	if r1.Name != "example.com." || !r1.Proxied {
		t.Fatalf("unexpected apex record: %+v", r1)
	}

	r2, err := st.CreateRecord(ctx, Record{
		ZoneID:  z.ID,
		Name:    "api",
		Type:    "A",
		Content: "192.0.2.20",
	})
	if err != nil {
		t.Fatalf("create sub record: %v", err)
	}
	if r2.Name != "api.example.com." || r2.TTL != 300 {
		t.Fatalf("unexpected sub record: %+v", r2)
	}

	zones, err := st.LoadSnapshotData(ctx)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	if len(zones) != 1 || len(zones[0].Records) != 2 {
		t.Fatalf("expected 1 zone with 2 records, got %+v", zones)
	}
	if zones[0].Revision != 3 {
		t.Fatalf("expected revision 3 after 2 record mutations, got %d", zones[0].Revision)
	}
}
