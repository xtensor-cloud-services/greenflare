package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

type Zone struct {
	ID        int64
	Name      string
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
	Records   []Record
}

type Record struct {
	ID        int64
	ZoneID    int64
	Name      string
	Type      string
	Content   string
	TTL       uint32
	Priority  uint16
	Proxied   bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

type ZoneRevision struct {
	ID        int64
	ZoneID    int64
	Revision  int64
	Records   []Record
	CreatedAt time.Time
}

type Rule struct {
	ID        int64
	Priority  int
	Name      string
	MatchType string
	Pattern   string
	Action    string
	Target    string
	Enabled   bool
	CreatedAt time.Time
}

type AuditLog struct {
	ID        int64
	Actor     string
	Action    string
	Target    string
	Detail    string
	CreatedAt time.Time
}

type EmailRoute struct {
	ID          int64
	ZoneID      int64
	Source      string
	Destination string
	Enabled     bool
	CreatedAt   time.Time
}

type EmailLog struct {
	ID        int64
	Direction string
	Sender    string
	Recipient string
	Subject   string
	Status    string
	Detail    string
	CreatedAt time.Time
}

type HTTPRule struct {
	ID        int64
	Priority  int
	Name      string
	Field     string
	Operator  string
	Pattern   string
	Action    string
	Enabled   bool
	CreatedAt time.Time
}

type Store interface {
	Close() error
	CreateZone(ctx context.Context, name string) (Zone, error)
	GetZone(ctx context.Context, id int64) (Zone, error)
	GetZoneByName(ctx context.Context, name string) (Zone, error)
	ListZones(ctx context.Context) ([]Zone, error)
	DeleteZone(ctx context.Context, id int64) error

	CreateRecord(ctx context.Context, rec Record) (Record, error)
	CreateRecordsBulk(ctx context.Context, zoneID int64, recs []Record) ([]Record, error)
	ListRecords(ctx context.Context, zoneID int64) ([]Record, error)
	DeleteRecord(ctx context.Context, id int64) error

	ListZoneRevisions(ctx context.Context, zoneID int64) ([]ZoneRevision, error)
	RollbackZone(ctx context.Context, zoneID, revision int64) error

	CreateRule(ctx context.Context, rule Rule) (Rule, error)
	ListRules(ctx context.Context) ([]Rule, error)
	DeleteRule(ctx context.Context, id int64) error

	AppendAudit(ctx context.Context, entry AuditLog) error
	ListAuditLogs(ctx context.Context, limit int) ([]AuditLog, error)

	CreateEmailRoute(ctx context.Context, route EmailRoute) (EmailRoute, error)
	ListEmailRoutes(ctx context.Context) ([]EmailRoute, error)
	DeleteEmailRoute(ctx context.Context, id int64) error
	AppendEmailLog(ctx context.Context, entry EmailLog) error
	ListEmailLogs(ctx context.Context, limit int) ([]EmailLog, error)

	CreateHTTPRule(ctx context.Context, rule HTTPRule) (HTTPRule, error)
	ListHTTPRules(ctx context.Context) ([]HTTPRule, error)
	DeleteHTTPRule(ctx context.Context, id int64) error

	LoadSnapshotData(ctx context.Context) ([]Zone, error)
}
