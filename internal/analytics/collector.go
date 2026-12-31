package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

const analyticsSchema = `
CREATE TABLE IF NOT EXISTS rollup_1m (
	bucket_ts      INTEGER PRIMARY KEY,
	total          INTEGER NOT NULL DEFAULT 0,
	auth           INTEGER NOT NULL DEFAULT 0,
	cache          INTEGER NOT NULL DEFAULT 0,
	upstream       INTEGER NOT NULL DEFAULT 0,
	blocked        INTEGER NOT NULL DEFAULT 0,
	nxdomain       INTEGER NOT NULL DEFAULT 0,
	errors         INTEGER NOT NULL DEFAULT 0,
	latency_sum_us INTEGER NOT NULL DEFAULT 0,
	latency_max_us INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS query_logs (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	ts         INTEGER NOT NULL,
	client     TEXT NOT NULL,
	qname      TEXT NOT NULL,
	qtype      TEXT NOT NULL,
	outcome    TEXT NOT NULL,
	latency_us INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_query_logs_ts ON query_logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_query_logs_qname ON query_logs(qname);
`

type Event struct {
	Time      time.Time `json:"time"`
	Client    string    `json:"client"`
	QName     string    `json:"qname"`
	QType     string    `json:"qtype"`
	Outcome   string    `json:"outcome"`
	LatencyUs int64     `json:"latency_us"`
}

type Bucket struct {
	BucketTs     int64 `json:"bucket_ts"`
	Total        int64 `json:"total"`
	Auth         int64 `json:"auth"`
	Cache        int64 `json:"cache"`
	Upstream     int64 `json:"upstream"`
	Blocked      int64 `json:"blocked"`
	NXDOMAIN     int64 `json:"nxdomain"`
	Errors       int64 `json:"errors"`
	AvgLatencyUs int64 `json:"avg_latency_us"`
	MaxLatencyUs int64 `json:"max_latency_us"`
}

type DomainCount struct {
	QName string `json:"qname"`
	Count int64  `json:"count"`
}

type Percentiles struct {
	P50Us int64 `json:"p50_us"`
	P95Us int64 `json:"p95_us"`
	P99Us int64 `json:"p99_us"`
}

type Collector struct {
	db      *sql.DB
	ch      chan Event
	dropped atomic.Uint64
	wg      sync.WaitGroup
	stopCh  chan struct{}
	once    sync.Once
}

func NewCollector(dsn string, bufSize int) (*Collector, error) {
	if bufSize <= 0 {
		bufSize = 4096
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open analytics db: %w", err)
	}
	db.SetMaxOpenConns(1)

	for _, p := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
	} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("analytics pragma %q: %w", p, err)
		}
	}
	if _, err := db.Exec(analyticsSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("analytics schema: %w", err)
	}

	c := &Collector{
		db:     db,
		ch:     make(chan Event, bufSize),
		stopCh: make(chan struct{}),
	}
	c.wg.Add(1)
	go c.loop()
	return c, nil
}

func (c *Collector) Record(ev Event) {
	if c == nil {
		return
	}
	select {
	case c.ch <- ev:
	default:
		c.dropped.Add(1)
	}
}

func (c *Collector) Dropped() uint64 {
	if c == nil {
		return 0
	}
	return c.dropped.Load()
}

func (c *Collector) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		close(c.stopCh)
		c.wg.Wait()
	})
	return c.db.Close()
}

func (c *Collector) loop() {
	defer c.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	batch := make([]Event, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		_ = c.writeBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case ev := <-c.ch:
			batch = append(batch, ev)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-c.stopCh:
			for {
				select {
				case ev := <-c.ch:
					batch = append(batch, ev)
					if len(batch) >= 256 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (c *Collector) writeBatch(batch []Event) error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	logStmt, err := tx.Prepare(`INSERT INTO query_logs (ts, client, qname, qtype, outcome, latency_us) VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer logStmt.Close()

	type agg struct {
		total, auth, cache, upstream, blocked, nxdomain, errs int64
		latSum, latMax                                        int64
	}
	buckets := make(map[int64]*agg)

	for _, ev := range batch {
		ts := ev.Time.Unix()
		if _, err := logStmt.Exec(ts, ev.Client, ev.QName, ev.QType, ev.Outcome, ev.LatencyUs); err != nil {
			return err
		}
		bTs := (ts / 60) * 60
		a := buckets[bTs]
		if a == nil {
			a = &agg{}
			buckets[bTs] = a
		}
		a.total++
		a.latSum += ev.LatencyUs
		if ev.LatencyUs > a.latMax {
			a.latMax = ev.LatencyUs
		}
		switch ev.Outcome {
		case "auth":
			a.auth++
		case "cache", "cache-stale":
			a.cache++
		case "upstream":
			a.upstream++
		case "blocked", "sinkhole", "ratelimit":
			a.blocked++
		case "nxdomain":
			a.auth++
			a.nxdomain++
		case "error":
			a.errs++
		}
	}

	rollupStmt, err := tx.Prepare(`
		INSERT INTO rollup_1m (bucket_ts, total, auth, cache, upstream, blocked, nxdomain, errors, latency_sum_us, latency_max_us)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bucket_ts) DO UPDATE SET
			total = total + excluded.total,
			auth = auth + excluded.auth,
			cache = cache + excluded.cache,
			upstream = upstream + excluded.upstream,
			blocked = blocked + excluded.blocked,
			nxdomain = nxdomain + excluded.nxdomain,
			errors = errors + excluded.errors,
			latency_sum_us = latency_sum_us + excluded.latency_sum_us,
			latency_max_us = MAX(latency_max_us, excluded.latency_max_us)
	`)
	if err != nil {
		return err
	}
	defer rollupStmt.Close()

	for bTs, a := range buckets {
		if _, err := rollupStmt.Exec(bTs, a.total, a.auth, a.cache, a.upstream, a.blocked, a.nxdomain, a.errs, a.latSum, a.latMax); err != nil {
			return err
		}
	}

	// Keep raw logs bounded to the last 24 hours.
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	_, _ = tx.Exec(`DELETE FROM query_logs WHERE ts < ?`, cutoff)

	return tx.Commit()
}

func (c *Collector) Flush(ctx context.Context) error {
	var batch []Event
	for {
		select {
		case ev := <-c.ch:
			batch = append(batch, ev)
		default:
			if len(batch) > 0 {
				return c.writeBatch(batch)
			}
			return nil
		}
	}
}

func (c *Collector) TimeSeries(ctx context.Context, minutes int) ([]Bucket, error) {
	if minutes <= 0 {
		minutes = 30
	}
	since := time.Now().Add(-time.Duration(minutes) * time.Minute).Unix()
	rows, err := c.db.QueryContext(ctx,
		`SELECT bucket_ts, total, auth, cache, upstream, blocked, nxdomain, errors, latency_sum_us, latency_max_us
		 FROM rollup_1m WHERE bucket_ts >= ? ORDER BY bucket_ts ASC`,
		since,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Bucket
	for rows.Next() {
		var b Bucket
		var latSum int64
		if err := rows.Scan(&b.BucketTs, &b.Total, &b.Auth, &b.Cache, &b.Upstream, &b.Blocked, &b.NXDOMAIN, &b.Errors, &latSum, &b.MaxLatencyUs); err != nil {
			return nil, err
		}
		if b.Total > 0 {
			b.AvgLatencyUs = latSum / b.Total
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (c *Collector) TopDomains(ctx context.Context, limit int) ([]DomainCount, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := c.db.QueryContext(ctx,
		`SELECT qname, COUNT(*) AS cnt FROM query_logs GROUP BY qname ORDER BY cnt DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DomainCount
	for rows.Next() {
		var d DomainCount
		if err := rows.Scan(&d.QName, &d.Count); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (c *Collector) LatencyPercentiles(ctx context.Context) (Percentiles, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT latency_us FROM query_logs ORDER BY id DESC LIMIT 1000`)
	if err != nil {
		return Percentiles{}, err
	}
	defer rows.Close()

	var vals []int64
	for rows.Next() {
		var v int64
		if err := rows.Scan(&v); err != nil {
			return Percentiles{}, err
		}
		vals = append(vals, v)
	}
	if err := rows.Err(); err != nil {
		return Percentiles{}, err
	}
	if len(vals) == 0 {
		return Percentiles{}, nil
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	pct := func(p float64) int64 {
		idx := int(math.Ceil(float64(len(vals))*p)) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(vals) {
			idx = len(vals) - 1
		}
		return vals[idx]
	}
	return Percentiles{
		P50Us: pct(0.50),
		P95Us: pct(0.95),
		P99Us: pct(0.99),
	}, nil
}

func (c *Collector) QueryLogs(ctx context.Context, qnameFilter, outcomeFilter string, limit int) ([]Event, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `SELECT ts, client, qname, qtype, outcome, latency_us FROM query_logs WHERE 1=1`
	var args []any
	if qnameFilter != "" {
		query += ` AND qname LIKE ?`
		args = append(args, "%"+qnameFilter+"%")
	}
	if outcomeFilter != "" {
		query += ` AND outcome = ?`
		args = append(args, outcomeFilter)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Event
	for rows.Next() {
		var ts int64
		var ev Event
		if err := rows.Scan(&ts, &ev.Client, &ev.QName, &ev.QType, &ev.Outcome, &ev.LatencyUs); err != nil {
			return nil, err
		}
		ev.Time = time.Unix(ts, 0).UTC()
		out = append(out, ev)
	}
	return out, rows.Err()
}
