package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS zones (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	name       TEXT NOT NULL UNIQUE,
	revision   INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS records (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id    INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	type       TEXT NOT NULL,
	content    TEXT NOT NULL,
	ttl        INTEGER NOT NULL DEFAULT 300,
	priority   INTEGER NOT NULL DEFAULT 0,
	proxied    INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_records_lookup ON records(zone_id, name, type);

CREATE TABLE IF NOT EXISTS zone_revisions (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id       INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	revision      INTEGER NOT NULL,
	snapshot_json TEXT NOT NULL,
	created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS rules (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	priority   INTEGER NOT NULL DEFAULT 100,
	name       TEXT NOT NULL,
	match_type TEXT NOT NULL,
	pattern    TEXT NOT NULL,
	action     TEXT NOT NULL,
	target     TEXT NOT NULL DEFAULT '',
	enabled    INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	actor      TEXT NOT NULL,
	action     TEXT NOT NULL,
	target     TEXT NOT NULL,
	detail     TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_routes (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	zone_id     INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
	source      TEXT NOT NULL UNIQUE,
	destination TEXT NOT NULL,
	enabled     INTEGER NOT NULL DEFAULT 1,
	created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_logs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	direction  TEXT NOT NULL,
	sender     TEXT NOT NULL,
	recipient  TEXT NOT NULL,
	subject    TEXT NOT NULL DEFAULT '',
	status     TEXT NOT NULL,
	detail     TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS http_rules (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	priority   INTEGER NOT NULL DEFAULT 100,
	name       TEXT NOT NULL,
	field      TEXT NOT NULL,
	operator   TEXT NOT NULL,
	pattern    TEXT NOT NULL,
	action     TEXT NOT NULL,
	enabled    INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

type SQLiteStore struct {
	db *sql.DB
}

func NewSQLiteStore(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// SQLite WAL allows concurrent readers without blocking writers,
	// though a single writer connection avoids SQLITE_BUSY under load.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return &SQLiteStore{db: db}, nil
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func NormalizeFQDN(name string) string {
	return strings.ToLower(dns.Fqdn(strings.TrimSpace(name)))
}

func (s *SQLiteStore) CreateZone(ctx context.Context, name string) (Zone, error) {
	fqdn := NormalizeFQDN(name)
	now := time.Now().UTC()

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO zones (name, revision, created_at, updated_at) VALUES (?, 1, ?, ?)`,
		fqdn, now, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return Zone{}, ErrConflict
		}
		return Zone{}, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return Zone{}, err
	}

	return Zone{
		ID:        id,
		Name:      fqdn,
		Revision:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func (s *SQLiteStore) GetZone(ctx context.Context, id int64) (Zone, error) {
	var z Zone
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, revision, created_at, updated_at FROM zones WHERE id = ?`,
		id,
	).Scan(&z.ID, &z.Name, &z.Revision, &z.CreatedAt, &z.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Zone{}, ErrNotFound
	}
	return z, err
}

func (s *SQLiteStore) GetZoneByName(ctx context.Context, name string) (Zone, error) {
	fqdn := NormalizeFQDN(name)
	var z Zone
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, revision, created_at, updated_at FROM zones WHERE name = ?`,
		fqdn,
	).Scan(&z.ID, &z.Name, &z.Revision, &z.CreatedAt, &z.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Zone{}, ErrNotFound
	}
	return z, err
}

func (s *SQLiteStore) ListZones(ctx context.Context) ([]Zone, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, revision, created_at, updated_at FROM zones ORDER BY name ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var zones []Zone
	for rows.Next() {
		var z Zone
		if err := rows.Scan(&z.ID, &z.Name, &z.Revision, &z.CreatedAt, &z.UpdatedAt); err != nil {
			return nil, err
		}
		zones = append(zones, z)
	}
	return zones, rows.Err()
}

func (s *SQLiteStore) DeleteZone(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM zones WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) CreateRecord(ctx context.Context, rec Record) (Record, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, err
	}
	defer tx.Rollback()

	var zoneName string
	err = tx.QueryRowContext(ctx, `SELECT name FROM zones WHERE id = ?`, rec.ZoneID).Scan(&zoneName)
	if errors.Is(err, sql.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}

	rec.Name = qualifyRecordName(rec.Name, zoneName)
	rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
	if rec.TTL == 0 {
		rec.TTL = 300
	}

	now := time.Now().UTC()
	proxied := 0
	if rec.Proxied {
		proxied = 1
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO records (zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ZoneID, rec.Name, rec.Type, rec.Content, rec.TTL, rec.Priority, proxied, now, now,
	)
	if err != nil {
		return Record{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE zones SET revision = revision + 1, updated_at = ? WHERE id = ?`,
		now, rec.ZoneID,
	); err != nil {
		return Record{}, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return Record{}, err
	}

	if err := saveRevisionTx(ctx, tx, rec.ZoneID, now); err != nil {
		return Record{}, err
	}

	if err := tx.Commit(); err != nil {
		return Record{}, err
	}

	rec.ID = id
	rec.CreatedAt = now
	rec.UpdatedAt = now
	return rec, nil
}

func (s *SQLiteStore) CreateRecordsBulk(ctx context.Context, zoneID int64, recs []Record) ([]Record, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var zoneName string
	err = tx.QueryRowContext(ctx, `SELECT name FROM zones WHERE id = ?`, zoneID).Scan(&zoneName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	out := make([]Record, 0, len(recs))
	for _, rec := range recs {
		rec.ZoneID = zoneID
		rec.Name = qualifyRecordName(rec.Name, zoneName)
		rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
		if rec.TTL == 0 {
			rec.TTL = 300
		}
		proxied := 0
		if rec.Proxied {
			proxied = 1
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO records (zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.ZoneID, rec.Name, rec.Type, rec.Content, rec.TTL, rec.Priority, proxied, now, now,
		)
		if err != nil {
			return nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, err
		}
		rec.ID = id
		rec.CreatedAt = now
		rec.UpdatedAt = now
		out = append(out, rec)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE zones SET revision = revision + 1, updated_at = ? WHERE id = ?`,
		now, zoneID,
	); err != nil {
		return nil, err
	}

	if err := saveRevisionTx(ctx, tx, zoneID, now); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) ListRecords(ctx context.Context, zoneID int64) ([]Record, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at
		 FROM records WHERE zone_id = ? ORDER BY name ASC, type ASC`,
		zoneID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var recs []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		recs = append(recs, r)
	}
	return recs, rows.Err()
}

func (s *SQLiteStore) DeleteRecord(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var zoneID int64
	err = tx.QueryRowContext(ctx, `SELECT zone_id FROM records WHERE id = ?`, id).Scan(&zoneID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ?`, id); err != nil {
		return err
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE zones SET revision = revision + 1, updated_at = ? WHERE id = ?`,
		now, zoneID,
	); err != nil {
		return err
	}

	if err := saveRevisionTx(ctx, tx, zoneID, now); err != nil {
		return err
	}

	return tx.Commit()
}

func saveRevisionTx(ctx context.Context, tx *sql.Tx, zoneID int64, now time.Time) error {
	var rev int64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM zones WHERE id = ?`, zoneID).Scan(&rev); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at
		 FROM records WHERE zone_id = ? ORDER BY name ASC, type ASC`,
		zoneID,
	)
	if err != nil {
		return err
	}
	var recs []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	blob, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO zone_revisions (zone_id, revision, snapshot_json, created_at) VALUES (?, ?, ?, ?)`,
		zoneID, rev, string(blob), now,
	)
	return err
}

func (s *SQLiteStore) ListZoneRevisions(ctx context.Context, zoneID int64) ([]ZoneRevision, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, zone_id, revision, snapshot_json, created_at
		 FROM zone_revisions WHERE zone_id = ? ORDER BY revision DESC LIMIT 25`,
		zoneID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ZoneRevision
	for rows.Next() {
		var zr ZoneRevision
		var raw string
		if err := rows.Scan(&zr.ID, &zr.ZoneID, &zr.Revision, &raw, &zr.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &zr.Records)
		out = append(out, zr)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RollbackZone(ctx context.Context, zoneID, revision int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var raw string
	err = tx.QueryRowContext(ctx,
		`SELECT snapshot_json FROM zone_revisions WHERE zone_id = ? AND revision = ?`,
		zoneID, revision,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	var recs []Record
	if err := json.Unmarshal([]byte(raw), &recs); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ?`, zoneID); err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, r := range recs {
		proxied := 0
		if r.Proxied {
			proxied = 1
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO records (zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			zoneID, r.Name, r.Type, r.Content, r.TTL, r.Priority, proxied, now, now,
		); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE zones SET revision = revision + 1, updated_at = ? WHERE id = ?`,
		now, zoneID,
	); err != nil {
		return err
	}

	if err := saveRevisionTx(ctx, tx, zoneID, now); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *SQLiteStore) CreateRule(ctx context.Context, rule Rule) (Rule, error) {
	if rule.Priority == 0 {
		rule.Priority = 100
	}
	rule.MatchType = strings.ToLower(strings.TrimSpace(rule.MatchType))
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	rule.Pattern = strings.ToLower(strings.TrimSpace(rule.Pattern))
	now := time.Now().UTC()
	enabled := 0
	if rule.Enabled {
		enabled = 1
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO rules (priority, name, match_type, pattern, action, target, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.Priority, rule.Name, rule.MatchType, rule.Pattern, rule.Action, rule.Target, enabled, now,
	)
	if err != nil {
		return Rule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Rule{}, err
	}
	rule.ID = id
	rule.CreatedAt = now
	return rule, nil
}

func (s *SQLiteStore) ListRules(ctx context.Context) ([]Rule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, priority, name, match_type, pattern, action, target, enabled, created_at
		 FROM rules ORDER BY priority ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Rule
	for rows.Next() {
		var r Rule
		var enabled int
		if err := rows.Scan(&r.ID, &r.Priority, &r.Name, &r.MatchType, &r.Pattern, &r.Action, &r.Target, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) AppendAudit(ctx context.Context, entry AuditLog) error {
	if entry.Actor == "" {
		entry.Actor = "admin"
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs (actor, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)`,
		entry.Actor, entry.Action, entry.Target, entry.Detail, now,
	)
	return err
}

func (s *SQLiteStore) ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor, action, target, detail, created_at FROM audit_logs ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditLog
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateEmailRoute(ctx context.Context, route EmailRoute) (EmailRoute, error) {
	route.Source = strings.ToLower(strings.TrimSpace(route.Source))
	route.Destination = strings.ToLower(strings.TrimSpace(route.Destination))
	now := time.Now().UTC()
	enabled := 0
	if route.Enabled {
		enabled = 1
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO email_routes (zone_id, source, destination, enabled, created_at) VALUES (?, ?, ?, ?, ?)`,
		route.ZoneID, route.Source, route.Destination, enabled, now,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return EmailRoute{}, ErrConflict
		}
		return EmailRoute{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return EmailRoute{}, err
	}
	route.ID = id
	route.CreatedAt = now
	return route, nil
}

func (s *SQLiteStore) ListEmailRoutes(ctx context.Context) ([]EmailRoute, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, zone_id, source, destination, enabled, created_at FROM email_routes ORDER BY source ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EmailRoute
	for rows.Next() {
		var r EmailRoute
		var enabled int
		if err := rows.Scan(&r.ID, &r.ZoneID, &r.Source, &r.Destination, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteEmailRoute(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM email_routes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) AppendEmailLog(ctx context.Context, entry EmailLog) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO email_logs (direction, sender, recipient, subject, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.Direction, entry.Sender, entry.Recipient, entry.Subject, entry.Status, entry.Detail, now,
	)
	return err
}

func (s *SQLiteStore) ListEmailLogs(ctx context.Context, limit int) ([]EmailLog, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, direction, sender, recipient, subject, status, detail, created_at FROM email_logs ORDER BY id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []EmailLog
	for rows.Next() {
		var e EmailLog
		if err := rows.Scan(&e.ID, &e.Direction, &e.Sender, &e.Recipient, &e.Subject, &e.Status, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateHTTPRule(ctx context.Context, rule HTTPRule) (HTTPRule, error) {
	if rule.Priority == 0 {
		rule.Priority = 100
	}
	rule.Field = strings.ToLower(strings.TrimSpace(rule.Field))
	rule.Operator = strings.ToLower(strings.TrimSpace(rule.Operator))
	rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
	now := time.Now().UTC()
	enabled := 0
	if rule.Enabled {
		enabled = 1
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO http_rules (priority, name, field, operator, pattern, action, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.Priority, rule.Name, rule.Field, rule.Operator, rule.Pattern, rule.Action, enabled, now,
	)
	if err != nil {
		return HTTPRule{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return HTTPRule{}, err
	}
	rule.ID = id
	rule.CreatedAt = now
	return rule, nil
}

func (s *SQLiteStore) ListHTTPRules(ctx context.Context) ([]HTTPRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, priority, name, field, operator, pattern, action, enabled, created_at
		 FROM http_rules ORDER BY priority ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HTTPRule
	for rows.Next() {
		var r HTTPRule
		var enabled int
		if err := rows.Scan(&r.ID, &r.Priority, &r.Name, &r.Field, &r.Operator, &r.Pattern, &r.Action, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteHTTPRule(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM http_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) LoadSnapshotData(ctx context.Context) ([]Zone, error) {
	zones, err := s.ListZones(ctx)
	if err != nil {
		return nil, err
	}

	byID := make(map[int64]int, len(zones))
	for i, z := range zones {
		byID[z.ID] = i
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, zone_id, name, type, content, ttl, priority, proxied, created_at, updated_at
		 FROM records ORDER BY zone_id, name, type`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		if idx, ok := byID[r.ZoneID]; ok {
			zones[idx].Records = append(zones[idx].Records, r)
		}
	}
	return zones, rows.Err()
}

func scanRecord(s interface{ Scan(...any) error }) (Record, error) {
	var r Record
	var proxied int
	err := s.Scan(
		&r.ID, &r.ZoneID, &r.Name, &r.Type, &r.Content,
		&r.TTL, &r.Priority, &proxied, &r.CreatedAt, &r.UpdatedAt,
	)
	r.Proxied = proxied != 0
	return r, err
}

func qualifyRecordName(name, zoneFQDN string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "@" {
		return zoneFQDN
	}
	if strings.HasSuffix(n, ".") {
		return n
	}
	zoneNoDot := strings.TrimSuffix(zoneFQDN, ".")
	if n == zoneNoDot || strings.HasSuffix(n, "."+zoneNoDot) {
		return n + "."
	}
	return n + "." + zoneFQDN
}
