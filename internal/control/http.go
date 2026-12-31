package control

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/greenflare/greenflare/internal/analytics"
	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/email"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/proxy"
	"github.com/greenflare/greenflare/internal/store"
)

//go:embed ui/index.html
var uiFS embed.FS

type Server struct {
	ListenAddr  string
	APIToken    string
	Store       store.Store
	Snapshots   *gfdns.SnapshotStore
	Policies    *policy.PolicyStore
	WAF         *proxy.WAFStore
	Shield      *proxy.DDoSShield
	EmailRoutes *email.RouteStore
	EmailSender *email.Sender
	Cache       *gfdns.ShardedCache
	Stats       *gfdns.Stats
	Collector   *analytics.Collector
	Logger      *slog.Logger
}

func NewServer(listenAddr string, st store.Store, snapshots *gfdns.SnapshotStore, policies *policy.PolicyStore, cache *gfdns.ShardedCache, stats *gfdns.Stats, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		ListenAddr: listenAddr,
		Store:      st,
		Snapshots:  snapshots,
		Policies:   policies,
		Cache:      cache,
		Stats:      stats,
		Logger:     logger,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	mux.HandleFunc("GET /api/v1/stats", s.auth(s.handleStats))
	mux.HandleFunc("GET /api/v1/analytics/timeseries", s.auth(s.handleTimeSeries))
	mux.HandleFunc("GET /api/v1/analytics/top", s.auth(s.handleTopDomains))
	mux.HandleFunc("GET /api/v1/analytics/logs", s.auth(s.handleQueryLogs))
	mux.HandleFunc("GET /api/v1/zones", s.auth(s.handleListZones))
	mux.HandleFunc("POST /api/v1/zones", s.auth(s.handleCreateZone))
	mux.HandleFunc("DELETE /api/v1/zones/{id}", s.auth(s.handleDeleteZone))

	mux.HandleFunc("GET /api/v1/zones/{id}/records", s.auth(s.handleListRecords))
	mux.HandleFunc("POST /api/v1/zones/{id}/records", s.auth(s.handleCreateRecord))
	mux.HandleFunc("DELETE /api/v1/records/{id}", s.auth(s.handleDeleteRecord))

	mux.HandleFunc("GET /api/v1/zones/{id}/revisions", s.auth(s.handleListRevisions))
	mux.HandleFunc("POST /api/v1/zones/{id}/rollback", s.auth(s.handleRollbackZone))
	mux.HandleFunc("GET /api/v1/zones/{id}/export", s.auth(s.handleExportBIND))
	mux.HandleFunc("POST /api/v1/zones/{id}/import", s.auth(s.handleImportBIND))
	mux.HandleFunc("POST /api/v1/zones/{id}/email-dns", s.auth(s.handleSetupEmailDNS))

	mux.HandleFunc("GET /api/v1/email/routes", s.auth(s.handleListEmailRoutes))
	mux.HandleFunc("POST /api/v1/email/routes", s.auth(s.handleCreateEmailRoute))
	mux.HandleFunc("DELETE /api/v1/email/routes/{id}", s.auth(s.handleDeleteEmailRoute))
	mux.HandleFunc("POST /api/v1/email/send", s.auth(s.handleSendEmail))
	mux.HandleFunc("GET /api/v1/email/logs", s.auth(s.handleListEmailLogs))

	mux.HandleFunc("GET /api/v1/rules", s.auth(s.handleListRules))
	mux.HandleFunc("POST /api/v1/rules", s.auth(s.handleCreateRule))
	mux.HandleFunc("DELETE /api/v1/rules/{id}", s.auth(s.handleDeleteRule))

	mux.HandleFunc("GET /api/v1/waf/rules", s.auth(s.handleListWAFRules))
	mux.HandleFunc("POST /api/v1/waf/rules", s.auth(s.handleCreateWAFRule))
	mux.HandleFunc("DELETE /api/v1/waf/rules/{id}", s.auth(s.handleDeleteWAFRule))

	mux.HandleFunc("GET /api/v1/ddos/status", s.auth(s.handleDDoSStatus))
	mux.HandleFunc("POST /api/v1/ddos/under-attack", s.auth(s.handleDDoSUnderAttack))
	mux.HandleFunc("POST /api/v1/ddos/unban", s.auth(s.handleDDoSUnban))

	mux.HandleFunc("GET /api/v1/audit", s.auth(s.handleListAudit))
	mux.HandleFunc("POST /api/v1/cache/purge", s.auth(s.handlePurgeCache))
	mux.HandleFunc("GET /api/v1/edge/snapshot", s.auth(s.handleEdgeSnapshot))

	sub, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))

	return mux
}

func (s *Server) Start(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	s.Logger.Info("control panel listening", "addr", s.ListenAddr)

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func (s *Server) reload(ctx context.Context) error {
	zones, err := s.Store.LoadSnapshotData(ctx)
	if err != nil {
		return err
	}
	return s.Snapshots.Swap(zones)
}

func (s *Server) reloadPolicies(ctx context.Context) error {
	if s.Policies == nil {
		return nil
	}
	rules, err := s.Store.ListRules(ctx)
	if err != nil {
		return err
	}
	return s.Policies.Swap(rules)
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.APIToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got != s.APIToken {
				writeErr(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) audit(ctx context.Context, action, target, detail string) {
	_ = s.Store.AppendAudit(ctx, store.AuditLog{
		Actor:  "admin",
		Action: action,
		Target: target,
		Detail: detail,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	var snapStats gfdns.StatsSnapshot
	if s.Stats != nil {
		snapStats = s.Stats.Snapshot()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_version": s.Snapshots.Load().Version(),
		"stats":            snapStats,
	})
}

func (s *Server) handleListZones(w http.ResponseWriter, r *http.Request) {
	zones, err := s.Store.ListZones(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if zones == nil {
		zones = []store.Zone{}
	}
	writeJSON(w, http.StatusOK, zones)
}

func (s *Server) handleCreateZone(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
		writeErr(w, http.StatusBadRequest, "zone name is required")
		return
	}

	z, err := s.Store.CreateZone(r.Context(), body.Name)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "zone already exists")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "reload snapshot: "+err.Error())
		return
	}
	s.audit(r.Context(), "create_zone", z.Name, "")
	writeJSON(w, http.StatusCreated, z)
}

func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	if err := s.Store.DeleteZone(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "zone not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "reload snapshot: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRecords(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	recs, err := s.Store.ListRecords(r.Context(), zoneID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if recs == nil {
		recs = []store.Record{}
	}
	writeJSON(w, http.StatusOK, recs)
}

func (s *Server) handleCreateRecord(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	var body struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Content  string `json:"content"`
		TTL      uint32 `json:"ttl"`
		Priority uint16 `json:"priority"`
		Proxied  bool   `json:"proxied"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.Type == "" || body.Content == "" {
		writeErr(w, http.StatusBadRequest, "type and content are required")
		return
	}

	rec, err := s.Store.CreateRecord(r.Context(), store.Record{
		ZoneID:   zoneID,
		Name:     body.Name,
		Type:     body.Type,
		Content:  body.Content,
		TTL:      body.TTL,
		Priority: body.Priority,
		Proxied:  body.Proxied,
	})
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "zone not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := s.reload(r.Context()); err != nil {
		// Roll back the invalid record so DB and live DNS state stay in sync.
		_ = s.Store.DeleteRecord(r.Context(), rec.ID)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	s.audit(r.Context(), "create_record", rec.Name, rec.Type+" -> "+rec.Content)
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleDeleteRecord(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid record id")
		return
	}
	if err := s.Store.DeleteRecord(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "record not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, "reload snapshot: "+err.Error())
		return
	}
	s.audit(r.Context(), "delete_record", strconv.FormatInt(id, 10), "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	revs, err := s.Store.ListZoneRevisions(r.Context(), zoneID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if revs == nil {
		revs = []store.ZoneRevision{}
	}
	writeJSON(w, http.StatusOK, revs)
}

func (s *Server) handleRollbackZone(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	var body struct {
		Revision int64 `json:"revision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Revision <= 0 {
		writeErr(w, http.StatusBadRequest, "valid revision is required")
		return
	}
	if err := s.Store.RollbackZone(r.Context(), zoneID, body.Revision); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "revision not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r.Context(), "rollback_zone", strconv.FormatInt(zoneID, 10), "to rev "+strconv.FormatInt(body.Revision, 10))
	writeJSON(w, http.StatusOK, map[string]string{"status": "rolled back"})
}

func (s *Server) handleExportBIND(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, err := s.Store.GetZone(r.Context(), zoneID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "zone not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	recs, err := s.Store.ListRecords(r.Context(), zoneID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	z.Records = recs
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(gfdns.ExportBIND(z)))
}

func (s *Server) handleImportBIND(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	z, err := s.Store.GetZone(r.Context(), zoneID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "zone not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var body struct {
		ZoneFile string `json:"zone_file"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.ZoneFile) == "" {
		writeErr(w, http.StatusBadRequest, "zone_file is required")
		return
	}

	recs, err := gfdns.ParseBIND(z.Name, body.ZoneFile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "parse bind zone: "+err.Error())
		return
	}
	if len(recs) == 0 {
		writeErr(w, http.StatusBadRequest, "no supported records found")
		return
	}

	created, err := s.Store.CreateRecordsBulk(r.Context(), zoneID, recs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r.Context(), "import_bind", z.Name, strconv.Itoa(len(created))+" records")
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []store.Rule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Priority  int    `json:"priority"`
		Name      string `json:"name"`
		MatchType string `json:"match_type"`
		Pattern   string `json:"pattern"`
		Action    string `json:"action"`
		Target    string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.Name == "" || body.Pattern == "" || body.MatchType == "" || body.Action == "" {
		writeErr(w, http.StatusBadRequest, "name, match_type, pattern, and action are required")
		return
	}

	rule, err := s.Store.CreateRule(r.Context(), store.Rule{
		Priority:  body.Priority,
		Name:      body.Name,
		MatchType: body.MatchType,
		Pattern:   body.Pattern,
		Action:    body.Action,
		Target:    body.Target,
		Enabled:   true,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reloadPolicies(r.Context()); err != nil {
		_ = s.Store.DeleteRule(r.Context(), rule.ID)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r.Context(), "create_rule", rule.Name, rule.Action+" "+rule.Pattern)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.Store.DeleteRule(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "rule not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reloadPolicies(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r.Context(), "delete_rule", strconv.FormatInt(id, 10), "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	logs, err := s.Store.ListAuditLogs(r.Context(), 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []store.AuditLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handlePurgeCache(w http.ResponseWriter, r *http.Request) {
	if s.Cache != nil {
		s.Cache.Purge()
	}
	s.audit(r.Context(), "purge_cache", "all", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "purged"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Store.ListZones(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "store not ready")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ready",
		"snapshot_version": s.Snapshots.Load().Version(),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var st gfdns.StatsSnapshot
	if s.Stats != nil {
		st = s.Stats.Snapshot()
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP greenflare_dns_queries_total Total DNS queries handled.\n")
	fmt.Fprintf(w, "# TYPE greenflare_dns_queries_total counter\n")
	fmt.Fprintf(w, "greenflare_dns_queries_total %d\n", st.Total)
	fmt.Fprintf(w, "# HELP greenflare_dns_queries_outcome_total DNS queries by outcome.\n")
	fmt.Fprintf(w, "# TYPE greenflare_dns_queries_outcome_total counter\n")
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"auth\"} %d\n", st.Auth)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"cache\"} %d\n", st.Cache)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"upstream\"} %d\n", st.Upstream)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"nxdomain\"} %d\n", st.NXDOMAIN)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"blocked\"} %d\n", st.Blocked)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"ratelimit\"} %d\n", st.RateLimited)
	fmt.Fprintf(w, "greenflare_dns_queries_outcome_total{outcome=\"error\"} %d\n", st.Errors)
	fmt.Fprintf(w, "# HELP greenflare_snapshot_version Current DNS zone snapshot version.\n")
	fmt.Fprintf(w, "# TYPE greenflare_snapshot_version gauge\n")
	fmt.Fprintf(w, "greenflare_snapshot_version %d\n", s.Snapshots.Load().Version())
	fmt.Fprintf(w, "# HELP greenflare_telemetry_dropped_total Telemetry events dropped due to full buffer.\n")
	fmt.Fprintf(w, "# TYPE greenflare_telemetry_dropped_total counter\n")
	fmt.Fprintf(w, "greenflare_telemetry_dropped_total %d\n", s.Collector.Dropped())
}

func (s *Server) handleTimeSeries(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeJSON(w, http.StatusOK, []analytics.Bucket{})
		return
	}
	mins, _ := strconv.Atoi(r.URL.Query().Get("minutes"))
	buckets, err := s.Collector.TimeSeries(r.Context(), mins)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if buckets == nil {
		buckets = []analytics.Bucket{}
	}
	writeJSON(w, http.StatusOK, buckets)
}

func (s *Server) handleTopDomains(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{}, "percentiles": analytics.Percentiles{}})
		return
	}
	domains, err := s.Collector.TopDomains(r.Context(), 10)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pct, err := s.Collector.LatencyPercentiles(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if domains == nil {
		domains = []analytics.DomainCount{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"domains":     domains,
		"percentiles": pct,
	})
}

func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	if s.Collector == nil {
		writeJSON(w, http.StatusOK, []analytics.Event{})
		return
	}
	qname := strings.TrimSpace(r.URL.Query().Get("qname"))
	outcome := strings.TrimSpace(r.URL.Query().Get("outcome"))
	logs, err := s.Collector.QueryLogs(r.Context(), qname, outcome, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []analytics.Event{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) reloadEmailRoutes(ctx context.Context) error {
	if s.EmailRoutes == nil {
		return nil
	}
	routes, err := s.Store.ListEmailRoutes(ctx)
	if err != nil {
		return err
	}
	s.EmailRoutes.Swap(routes)
	return nil
}

func (s *Server) handleSetupEmailDNS(w http.ResponseWriter, r *http.Request) {
	zoneID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid zone id")
		return
	}
	var body struct {
		MailHost string `json:"mail_host"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	recs, err := email.SetupEmailDNS(r.Context(), s.Store, zoneID, body.MailHost)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "zone not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reload(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r.Context(), "setup_email_dns", strconv.FormatInt(zoneID, 10), "MX+SPF+DMARC")
	writeJSON(w, http.StatusCreated, recs)
}

func (s *Server) handleListEmailRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := s.Store.ListEmailRoutes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if routes == nil {
		routes = []store.EmailRoute{}
	}
	writeJSON(w, http.StatusOK, routes)
}

func (s *Server) handleCreateEmailRoute(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ZoneID      int64  `json:"zone_id"`
		Source      string `json:"source"`
		Destination string `json:"destination"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.ZoneID <= 0 || body.Source == "" || body.Destination == "" {
		writeErr(w, http.StatusBadRequest, "zone_id, source, and destination are required")
		return
	}
	route, err := s.Store.CreateEmailRoute(r.Context(), store.EmailRoute{
		ZoneID:      body.ZoneID,
		Source:      body.Source,
		Destination: body.Destination,
		Enabled:     true,
	})
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "route already exists")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.reloadEmailRoutes(r.Context())
	s.audit(r.Context(), "create_email_route", route.Source, "-> "+route.Destination)
	writeJSON(w, http.StatusCreated, route)
}

func (s *Server) handleDeleteEmailRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid route id")
		return
	}
	if err := s.Store.DeleteEmailRoute(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "route not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.reloadEmailRoutes(r.Context())
	s.audit(r.Context(), "delete_email_route", strconv.FormatInt(id, 10), "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSendEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		From    string `json:"from"`
		To      string `json:"to"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.From == "" || body.To == "" {
		writeErr(w, http.StatusBadRequest, "from and to are required")
		return
	}
	sender := s.EmailSender
	if sender == nil {
		sender = email.NewSender("", s.Store)
	}
	if err := sender.Send(r.Context(), body.From, body.To, body.Subject, body.Body); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r.Context(), "send_email", body.To, body.Subject)
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) handleListEmailLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.Store.ListEmailLogs(r.Context(), 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if logs == nil {
		logs = []store.EmailLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) reloadWAF(ctx context.Context) error {
	if s.WAF == nil {
		return nil
	}
	rules, err := s.Store.ListHTTPRules(ctx)
	if err != nil {
		return err
	}
	return s.WAF.Swap(rules)
}

func (s *Server) handleListWAFRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListHTTPRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []store.HTTPRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateWAFRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Priority int    `json:"priority"`
		Name     string `json:"name"`
		Field    string `json:"field"`
		Operator string `json:"operator"`
		Pattern  string `json:"pattern"`
		Action   string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if body.Name == "" || body.Field == "" || body.Operator == "" || body.Pattern == "" || body.Action == "" {
		writeErr(w, http.StatusBadRequest, "name, field, operator, pattern, and action are required")
		return
	}
	rule, err := s.Store.CreateHTTPRule(r.Context(), store.HTTPRule{
		Priority: body.Priority,
		Name:     body.Name,
		Field:    body.Field,
		Operator: body.Operator,
		Pattern:  body.Pattern,
		Action:   body.Action,
		Enabled:  true,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reloadWAF(r.Context()); err != nil {
		_ = s.Store.DeleteHTTPRule(r.Context(), rule.ID)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r.Context(), "create_waf_rule", rule.Name, rule.Field+" "+rule.Operator+" "+rule.Pattern+" -> "+rule.Action)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteWAFRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.Store.DeleteHTTPRule(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "waf rule not found")
		return
	} else if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.reloadWAF(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r.Context(), "delete_waf_rule", strconv.FormatInt(id, 10), "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDDoSStatus(w http.ResponseWriter, r *http.Request) {
	if s.Shield == nil {
		writeJSON(w, http.StatusOK, proxy.DDoSStatus{})
		return
	}
	writeJSON(w, http.StatusOK, s.Shield.Status())
}

func (s *Server) handleDDoSUnderAttack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if s.Shield != nil {
		s.Shield.SetUnderAttack(body.Enabled)
	}
	s.audit(r.Context(), "ddos_under_attack", strconv.FormatBool(body.Enabled), "")
	writeJSON(w, http.StatusOK, map[string]bool{"under_attack": body.Enabled})
}

func (s *Server) handleDDoSUnban(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.IP) == "" {
		writeErr(w, http.StatusBadRequest, "ip is required")
		return
	}
	if s.Shield != nil {
		s.Shield.Unban(body.IP)
	}
	s.audit(r.Context(), "ddos_unban", body.IP, "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "unbanned"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
