package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/greenflare/greenflare/internal/analytics"
	"github.com/greenflare/greenflare/internal/control"
	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/email"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/proxy"
	"github.com/greenflare/greenflare/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "status":
		err = runStatus(os.Args[2:])
	case "zone":
		err = runZone(os.Args[2:])
	case "record":
		err = runRecord(os.Args[2:])
	case "rule":
		err = runRule(os.Args[2:])
	case "waf":
		err = runWAF(os.Args[2:])
	case "ddos":
		err = runDDoS(os.Args[2:])
	case "email":
		err = runEmail(os.Args[2:])
	case "cache":
		err = runCache(os.Args[2:])
	case "analytics":
		err = runAnalytics(os.Args[2:])
	case "audit":
		err = runAudit(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`greenflare - self-hosted Cloudflare alternative

Usage:
  greenflare serve     [--mode all|control|edge] [--listen :1053] [--http :8080] [--proxy :8081] [--doh :8443]
  greenflare status    [--server http://127.0.0.1:8080] [--token ...] [--json]
  greenflare zone      <create|list|delete|revisions|rollback|export|import> ...
  greenflare record    <add|list|delete> ...
  greenflare rule      <add|list|delete> ...
  greenflare waf       <add|list|delete> ...
  greenflare ddos      <status|under-attack|unban> ...
  greenflare email     <setup-dns|route|send|logs> ...
  greenflare cache     purge [--server ...] [--json]
  greenflare analytics <timeseries|top|logs> [--server ...] [--json]
  greenflare audit     list [--server ...] [--json]

Environment variables:
  GREENFLARE_URL    Default control plane URL (default: http://127.0.0.1:8080)
  GREENFLARE_TOKEN  Bearer token for authenticated control planes`)
}

func addCommonFlags(fs *flag.FlagSet) (server, token *string, jsonOut *bool) {
	server = fs.String("server", "", "Control plane URL (env GREENFLARE_URL)")
	token = fs.String("token", "", "API Bearer token (env GREENFLARE_TOKEN)")
	jsonOut = fs.Bool("json", false, "Output JSON")
	return
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	mode := fs.String("mode", "all", "Node mode: all, control, or edge")
	listen := fs.String("listen", ":1053", "DNS listen address")
	httpAddr := fs.String("http", ":8080", "Control panel HTTP listen address")
	proxyAddr := fs.String("proxy", ":8081", "Green-Cloud HTTP edge proxy address (empty disables)")
	proxyTLSAddr := fs.String("proxy-tls", "", "Green-Cloud HTTPS edge proxy address (e.g. :8444)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate path (self-signed if empty)")
	tlsKey := fs.String("tls-key", "", "TLS private key path (self-signed if empty)")
	originInsecure := fs.Bool("proxy-origin-insecure", false, "Skip TLS verification for HTTPS origins")
	httpRateLimit := fs.Int("http-rate-limit", 60, "Per-IP HTTP proxy rate limit (RPS, 0 disables)")
	httpRateBurst := fs.Int("http-rate-burst", 120, "Per-IP HTTP proxy burst")
	underAttack := fs.Bool("under-attack", false, "Enable Under-Attack JS challenge mode on HTTP proxy")
	dohAddr := fs.String("doh", "", "DNS-over-HTTPS HTTP listen address (e.g. :8443)")
	smtpAddr := fs.String("smtp", "", "Inbound SMTP email routing listen address (e.g. :2525)")
	smtpRelay := fs.String("smtp-relay", "", "Optional SMTP relay host:port for outbound/forwarded mail")
	controlURL := fs.String("control-url", "", "Control plane URL (required for --mode=edge)")
	dbPath := fs.String("db", "greenflare.db", "SQLite database path")
	analyticsDBPath := fs.String("analytics-db", "greenflare-analytics.db", "Analytics SQLite database path")
	upstreamsRaw := fs.String("upstream", "1.1.1.1:53,8.8.8.8:53", "Comma-separated upstream resolvers")
	rateLimit := fs.Int("rate-limit", 100, "Per-IP DNS query rate limit (QPS, 0 disables)")
	rateBurst := fs.Int("rate-burst", 200, "Per-IP DNS query burst")
	apiToken := fs.String("api-token", "", "Optional Bearer token for /api/v1/*")
	_ = fs.Parse(args)

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	snapshots := gfdns.NewSnapshotStore()
	policies := policy.NewPolicyStore()
	wafStore := proxy.NewWAFStore()
	shield := proxy.NewDDoSShield(3, 60*time.Second)
	shield.SetUnderAttack(*underAttack)
	emailRoutes := email.NewRouteStore()

	var st *store.SQLiteStore
	if *mode == "all" || *mode == "control" {
		var err error
		st, err = store.NewSQLiteStore(*dbPath)
		if err != nil {
			return err
		}
		defer st.Close()

		zones, err := st.LoadSnapshotData(context.Background())
		if err != nil {
			return err
		}
		if err := snapshots.Swap(zones); err != nil {
			return err
		}
		rules, err := st.ListRules(context.Background())
		if err != nil {
			return err
		}
		if err := policies.Swap(rules); err != nil {
			return err
		}
		wafRules, err := st.ListHTTPRules(context.Background())
		if err != nil {
			return err
		}
		if err := wafStore.Swap(wafRules); err != nil {
			return err
		}
		routes, err := st.ListEmailRoutes(context.Background())
		if err != nil {
			return err
		}
		emailRoutes.Swap(routes)
		logger.Info("loaded dns snapshot", "mode", *mode, "zones", len(zones), "rules", len(rules), "email_routes", len(routes))
	} else if *mode == "edge" {
		if *controlURL == "" {
			return fmt.Errorf("--control-url is required when --mode=edge")
		}
	} else {
		return fmt.Errorf("invalid --mode %q (expected all, control, or edge)", *mode)
	}

	var collector *analytics.Collector
	if *mode == "all" || *mode == "edge" {
		var err error
		collector, err = analytics.NewCollector(*analyticsDBPath, 4096)
		if err != nil {
			return err
		}
		defer collector.Close()
	}

	var upstreams []string
	for _, u := range strings.Split(*upstreamsRaw, ",") {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			upstreams = append(upstreams, trimmed)
		}
	}

	cache := gfdns.NewShardedCache(8192)
	dnsSrv := gfdns.NewServer(*listen, upstreams, snapshots, cache, logger)
	dnsSrv.Policies = policies
	dnsSrv.Limiter = policy.NewRateLimiter(*rateLimit, *rateBurst)
	dnsSrv.Collector = collector

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 4)
	var wg sync.WaitGroup

	if *mode == "all" || *mode == "edge" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := dnsSrv.Start(ctx); err != nil {
				errCh <- err
			}
		}()
		if *proxyAddr != "" || *proxyTLSAddr != "" {
			proxySrv := proxy.NewServer(*proxyAddr, snapshots, logger)
			proxySrv.TLSListenAddr = *proxyTLSAddr
			proxySrv.TLSCertFile = *tlsCert
			proxySrv.TLSKeyFile = *tlsKey
			proxySrv.OriginInsecure = *originInsecure
			proxySrv.WAF = wafStore
			proxySrv.Limiter = policy.NewRateLimiter(*httpRateLimit, *httpRateBurst)
			proxySrv.Shield = shield
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := proxySrv.Start(ctx); err != nil {
					errCh <- err
				}
			}()
		}
		if *dohAddr != "" {
			dohMux := http.NewServeMux()
			dohMux.Handle("/dns-query", dnsSrv.DoHHandler())
			dohSrv := &http.Server{Addr: *dohAddr, Handler: dohMux, ReadHeaderTimeout: 5 * time.Second}
			wg.Add(1)
			go func() {
				defer wg.Done()
				logger.Info("doh server listening", "addr", *dohAddr)
				if err := dohSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					errCh <- err
				}
			}()
			go func() {
				<-ctx.Done()
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = dohSrv.Shutdown(shutCtx)
			}()
		}
	}

	if *mode == "edge" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			control.SyncLoop(ctx, *controlURL, *apiToken, snapshots, policies, wafStore, 5*time.Second, logger)
		}()
	}

	if *mode == "all" || *mode == "control" {
		ctrlSrv := control.NewServer(*httpAddr, st, snapshots, policies, cache, dnsSrv.Stats, logger)
		ctrlSrv.APIToken = *apiToken
		ctrlSrv.Collector = collector
		ctrlSrv.WAF = wafStore
		ctrlSrv.Shield = shield
		ctrlSrv.EmailRoutes = emailRoutes
		ctrlSrv.EmailSender = email.NewSender(*smtpRelay, st)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := ctrlSrv.Start(ctx); err != nil {
				errCh <- err
			}
		}()
		if *smtpAddr != "" {
			smtpSrv := email.NewSMTPServer(*smtpAddr, *smtpRelay, emailRoutes, st, logger)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := smtpSrv.Start(ctx); err != nil {
					errCh <- err
				}
			}()
		}
	}

	select {
	case <-ctx.Done():
		wg.Wait()
		return nil
	case err := <-errCh:
		stop()
		wg.Wait()
		return err
	}
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	_ = fs.Parse(args)

	c := newAPIClient(*server, *token)
	var ready map[string]any
	if err := c.do(http.MethodGet, "/readyz", nil, &ready); err != nil {
		return err
	}
	var stats map[string]any
	if err := c.do(http.MethodGet, "/api/v1/stats", nil, &stats); err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(map[string]any{"ready": ready, "stats": stats})
	}
	fmt.Printf("status=%v snapshot_version=%v\n", ready["status"], stats["snapshot_version"])
	return nil
}

func findZoneByDomain(c *apiClient, domain string) (store.Zone, error) {
	var zones []store.Zone
	if err := c.do(http.MethodGet, "/api/v1/zones", nil, &zones); err != nil {
		return store.Zone{}, err
	}
	target := store.NormalizeFQDN(domain)
	for _, z := range zones {
		if z.Name == target {
			return z, nil
		}
	}
	return store.Zone{}, fmt.Errorf("zone %q not found", domain)
}

func runZone(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare zone <create|list|delete|revisions|rollback|export|import> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("zone", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	local := fs.Bool("local", false, "Operate directly on local SQLite DB instead of HTTP API")
	dbPath := fs.String("db", "greenflare.db", "SQLite database path (with --local)")
	fileFlag := fs.String("file", "", "BIND zone file path (for import)")
	_ = fs.Parse(args[1:])

	if *local {
		return runZoneLocal(sub, fs.Args(), *dbPath, *jsonOut)
	}

	c := newAPIClient(*server, *token)
	switch sub {
	case "create":
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		var z store.Zone
		if err := c.do(http.MethodPost, "/api/v1/zones", map[string]string{"name": fs.Arg(0)}, &z); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(z)
		}
		fmt.Printf("created zone %s (id=%d)\n", z.Name, z.ID)
	case "list":
		var zones []store.Zone
		if err := c.do(http.MethodGet, "/api/v1/zones", nil, &zones); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(zones)
		}
		for _, z := range zones {
			fmt.Printf("%d\t%s\trev=%d\n", z.ID, z.Name, z.Revision)
		}
	case "delete":
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		if err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/zones/%d", z.ID), nil, nil); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"deleted": z.Name})
		}
		fmt.Printf("deleted zone %s\n", z.Name)
	case "revisions":
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var revs []store.ZoneRevision
		if err := c.do(http.MethodGet, fmt.Sprintf("/api/v1/zones/%d/revisions", z.ID), nil, &revs); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(revs)
		}
		for _, rv := range revs {
			fmt.Printf("rev=%d\trecords=%d\tcreated=%s\n", rv.Revision, len(rv.Records), rv.CreatedAt.Format(time.RFC3339))
		}
	case "rollback":
		if fs.NArg() < 2 {
			return fmt.Errorf("usage: greenflare zone rollback <domain> <revision>")
		}
		rev, err := strconv.ParseInt(fs.Arg(1), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid revision %q", fs.Arg(1))
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		if err := c.do(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/rollback", z.ID), map[string]int64{"revision": rev}, nil); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"zone": z.Name, "rolled_back_to": rev})
		}
		fmt.Printf("rolled back %s to revision %d\n", z.Name, rev)
	case "export":
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var raw string
		if err := c.do(http.MethodGet, fmt.Sprintf("/api/v1/zones/%d/export", z.ID), nil, &raw); err != nil {
			return err
		}
		fmt.Print(raw)
	case "import":
		if fs.NArg() < 1 || *fileFlag == "" {
			return fmt.Errorf("usage: greenflare zone import --file <zone.txt> <domain>")
		}
		data, err := os.ReadFile(*fileFlag)
		if err != nil {
			return err
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var created []store.Record
		if err := c.do(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/import", z.ID), map[string]string{"zone_file": string(data)}, &created); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(created)
		}
		fmt.Printf("imported %d records into %s\n", len(created), z.Name)
	default:
		return fmt.Errorf("unknown zone subcommand %q", sub)
	}
	return nil
}

func runZoneLocal(sub string, args []string, dbPath string, jsonOut bool) error {
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()

	switch sub {
	case "create":
		if len(args) < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := st.CreateZone(ctx, args[0])
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(z)
		}
		fmt.Printf("created zone %s (id=%d)\n", z.Name, z.ID)
	case "list":
		zones, err := st.ListZones(ctx)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(zones)
		}
		for _, z := range zones {
			fmt.Printf("%d\t%s\trev=%d\n", z.ID, z.Name, z.Revision)
		}
	case "delete":
		if len(args) < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := st.GetZoneByName(ctx, args[0])
		if err != nil {
			return err
		}
		if err := st.DeleteZone(ctx, z.ID); err != nil {
			return err
		}
		fmt.Printf("deleted zone %s\n", z.Name)
	default:
		return fmt.Errorf("subcommand %q requires live HTTP API (omit --local)", sub)
	}
	return nil
}

func runRecord(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare record <add|list|delete> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	local := fs.Bool("local", false, "Operate directly on local SQLite DB instead of HTTP API")
	dbPath := fs.String("db", "greenflare.db", "SQLite database path (with --local)")
	ttl := fs.Uint("ttl", 300, "Record TTL")
	priority := fs.Uint("priority", 0, "Record priority (MX/SRV)")
	proxied := fs.Bool("proxied", false, "Enable Green-Cloud proxying")
	_ = fs.Parse(args[1:])

	if *local {
		return runRecordLocal(sub, fs.Args(), *dbPath, uint32(*ttl), uint16(*priority), *proxied, *jsonOut)
	}

	c := newAPIClient(*server, *token)
	switch sub {
	case "add":
		if fs.NArg() < 4 {
			return fmt.Errorf("usage: greenflare record add <domain> <name> <type> <content>")
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var rec store.Record
		err = c.do(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/records", z.ID), map[string]any{
			"name":     fs.Arg(1),
			"type":     fs.Arg(2),
			"content":  fs.Arg(3),
			"ttl":      uint32(*ttl),
			"priority": uint16(*priority),
			"proxied":  *proxied,
		}, &rec)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(rec)
		}
		fmt.Printf("added %s %s -> %s (id=%d, ttl=%d, proxied=%v)\n", rec.Name, rec.Type, rec.Content, rec.ID, rec.TTL, rec.Proxied)
	case "list":
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var recs []store.Record
		if err := c.do(http.MethodGet, fmt.Sprintf("/api/v1/zones/%d/records", z.ID), nil, &recs); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(recs)
		}
		for _, r := range recs {
			fmt.Printf("%d\t%s\t%d\t%s\t%s\tproxied=%v\n", r.ID, r.Name, r.TTL, r.Type, r.Content, r.Proxied)
		}
	case "delete":
		if fs.NArg() < 1 {
			return fmt.Errorf("record id is required")
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid record id %q", fs.Arg(0))
		}
		if err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/records/%d", id), nil, nil); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"deleted_id": id})
		}
		fmt.Printf("deleted record %d\n", id)
	default:
		return fmt.Errorf("unknown record subcommand %q", sub)
	}
	return nil
}

func runRecordLocal(sub string, args []string, dbPath string, ttl uint32, priority uint16, proxied, jsonOut bool) error {
	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()

	switch sub {
	case "add":
		if len(args) < 4 {
			return fmt.Errorf("usage: greenflare record add <domain> <name> <type> <content>")
		}
		z, err := st.GetZoneByName(ctx, args[0])
		if err != nil {
			return err
		}
		rec, err := st.CreateRecord(ctx, store.Record{
			ZoneID:   z.ID,
			Name:     args[1],
			Type:     args[2],
			Content:  args[3],
			TTL:      ttl,
			Priority: priority,
			Proxied:  proxied,
		})
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(rec)
		}
		fmt.Printf("added %s %s -> %s (id=%d, ttl=%d)\n", rec.Name, rec.Type, rec.Content, rec.ID, rec.TTL)
	case "list":
		if len(args) < 1 {
			return fmt.Errorf("domain is required")
		}
		z, err := st.GetZoneByName(ctx, args[0])
		if err != nil {
			return err
		}
		recs, err := st.ListRecords(ctx, z.ID)
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(recs)
		}
		for _, r := range recs {
			fmt.Printf("%d\t%s\t%d\t%s\t%s\tproxied=%v\n", r.ID, r.Name, r.TTL, r.Type, r.Content, r.Proxied)
		}
	case "delete":
		if len(args) < 1 {
			return fmt.Errorf("record id is required")
		}
		var id int64
		if _, err := fmt.Sscanf(args[0], "%d", &id); err != nil {
			return fmt.Errorf("invalid record id %q", args[0])
		}
		if err := st.DeleteRecord(ctx, id); err != nil {
			return err
		}
		fmt.Printf("deleted record %d\n", id)
	default:
		return fmt.Errorf("unknown record subcommand %q", sub)
	}
	return nil
}

func runRule(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare rule <add|list|delete> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("rule", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	prio := fs.Int("priority", 100, "Rule priority (lower runs first)")
	target := fs.String("target", "", "Sinkhole IP (for action=sinkhole)")
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	switch sub {
	case "add":
		if fs.NArg() < 4 {
			return fmt.Errorf("usage: greenflare rule add <name> <exact|suffix|cidr> <pattern> <block|sinkhole|allow>")
		}
		var rule store.Rule
		err := c.do(http.MethodPost, "/api/v1/rules", map[string]any{
			"priority":   *prio,
			"name":       fs.Arg(0),
			"match_type": fs.Arg(1),
			"pattern":    fs.Arg(2),
			"action":     fs.Arg(3),
			"target":     *target,
		}, &rule)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(rule)
		}
		fmt.Printf("created rule %d: %s (%s %s -> %s)\n", rule.ID, rule.Name, rule.MatchType, rule.Pattern, rule.Action)
	case "list":
		var rules []store.Rule
		if err := c.do(http.MethodGet, "/api/v1/rules", nil, &rules); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(rules)
		}
		for _, r := range rules {
			fmt.Printf("%d\tprio=%d\t%s\t%s:%s\t%s\t%s\n", r.ID, r.Priority, r.Name, r.MatchType, r.Pattern, r.Action, r.Target)
		}
	case "delete":
		if fs.NArg() < 1 {
			return fmt.Errorf("rule id is required")
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid rule id %q", fs.Arg(0))
		}
		if err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/rules/%d", id), nil, nil); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"deleted_id": id})
		}
		fmt.Printf("deleted rule %d\n", id)
	default:
		return fmt.Errorf("unknown rule subcommand %q", sub)
	}
	return nil
}

func runCache(args []string) error {
	if len(args) < 1 || args[0] != "purge" {
		return fmt.Errorf("usage: greenflare cache purge [--server ...] [--json]")
	}
	fs := flag.NewFlagSet("cache", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	var res map[string]string
	if err := c.do(http.MethodPost, "/api/v1/cache/purge", nil, &res); err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(res)
	}
	fmt.Println("cache purged")
	return nil
}

func runAnalytics(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare analytics <timeseries|top|logs> [--server ...] [--json]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("analytics", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	mins := fs.Int("minutes", 30, "Lookback window in minutes (timeseries)")
	qname := fs.String("qname", "", "Filter by domain substring (logs)")
	outcome := fs.String("outcome", "", "Filter by outcome (logs)")
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	switch sub {
	case "timeseries":
		var out []analytics.Bucket
		if err := c.do(http.MethodGet, fmt.Sprintf("/api/v1/analytics/timeseries?minutes=%d", *mins), nil, &out); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(out)
		}
		for _, b := range out {
			fmt.Printf("%s\ttotal=%d\tauth=%d\tcache=%d\tblocked=%d\tavg=%dus\n",
				time.Unix(b.BucketTs, 0).Format(time.RFC3339), b.Total, b.Auth, b.Cache, b.Blocked, b.AvgLatencyUs)
		}
	case "top":
		var out map[string]any
		if err := c.do(http.MethodGet, "/api/v1/analytics/top", nil, &out); err != nil {
			return err
		}
		return printJSON(out)
	case "logs":
		q := url.Values{}
		if *qname != "" {
			q.Set("qname", *qname)
		}
		if *outcome != "" {
			q.Set("outcome", *outcome)
		}
		var out []analytics.Event
		if err := c.do(http.MethodGet, "/api/v1/analytics/logs?"+q.Encode(), nil, &out); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(out)
		}
		for _, ev := range out {
			fmt.Printf("%s\t%s\t%s\t%s\t%s\t%dus\n",
				ev.Time.Format(time.RFC3339), ev.Client, ev.QName, ev.QType, ev.Outcome, ev.LatencyUs)
		}
	default:
		return fmt.Errorf("unknown analytics subcommand %q", sub)
	}
	return nil
}

func runAudit(args []string) error {
	if len(args) < 1 || args[0] != "list" {
		return fmt.Errorf("usage: greenflare audit list [--server ...] [--json]")
	}
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	var logs []store.AuditLog
	if err := c.do(http.MethodGet, "/api/v1/audit", nil, &logs); err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(logs)
	}
	for _, l := range logs {
		fmt.Printf("%s\t%s\t%s\t%s\t%s\n", l.CreatedAt.Format(time.RFC3339), l.Actor, l.Action, l.Target, l.Detail)
	}
	return nil
}

func runEmail(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare email <setup-dns|route|send|logs> ...")
	}
	sub := args[0]

	switch sub {
	case "setup-dns":
		fs := flag.NewFlagSet("email setup-dns", flag.ExitOnError)
		server, token, jsonOut := addCommonFlags(fs)
		mailHost := fs.String("mail-host", "", "Mail host for MX record (defaults to mail.<domain>)")
		_ = fs.Parse(args[1:])
		if fs.NArg() < 1 {
			return fmt.Errorf("domain is required")
		}
		c := newAPIClient(*server, *token)
		z, err := findZoneByDomain(c, fs.Arg(0))
		if err != nil {
			return err
		}
		var recs []store.Record
		if err := c.do(http.MethodPost, fmt.Sprintf("/api/v1/zones/%d/email-dns", z.ID), map[string]string{"mail_host": *mailHost}, &recs); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(recs)
		}
		fmt.Printf("created %d email DNS records (MX, SPF, DMARC) for %s\n", len(recs), z.Name)
	case "route":
		if len(args) < 2 {
			return fmt.Errorf("usage: greenflare email route <add|list|delete> ...")
		}
		rsub := args[1]
		fs := flag.NewFlagSet("email route", flag.ExitOnError)
		server, token, jsonOut := addCommonFlags(fs)
		_ = fs.Parse(args[2:])
		c := newAPIClient(*server, *token)
		switch rsub {
		case "add":
			if fs.NArg() < 3 {
				return fmt.Errorf("usage: greenflare email route add <domain> <source-addr> <dest-addr>")
			}
			z, err := findZoneByDomain(c, fs.Arg(0))
			if err != nil {
				return err
			}
			var route store.EmailRoute
			err = c.do(http.MethodPost, "/api/v1/email/routes", map[string]any{
				"zone_id":     z.ID,
				"source":      fs.Arg(1),
				"destination": fs.Arg(2),
			}, &route)
			if err != nil {
				return err
			}
			if *jsonOut {
				return printJSON(route)
			}
			fmt.Printf("created route %d: %s -> %s\n", route.ID, route.Source, route.Destination)
		case "list":
			var routes []store.EmailRoute
			if err := c.do(http.MethodGet, "/api/v1/email/routes", nil, &routes); err != nil {
				return err
			}
			if *jsonOut {
				return printJSON(routes)
			}
			for _, r := range routes {
				fmt.Printf("%d\t%s\t->\t%s\n", r.ID, r.Source, r.Destination)
			}
		case "delete":
			if fs.NArg() < 1 {
				return fmt.Errorf("route id is required")
			}
			id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
			if err != nil {
				return fmt.Errorf("invalid route id %q", fs.Arg(0))
			}
			if err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/email/routes/%d", id), nil, nil); err != nil {
				return err
			}
			if *jsonOut {
				return printJSON(map[string]any{"deleted_id": id})
			}
			fmt.Printf("deleted route %d\n", id)
		default:
			return fmt.Errorf("unknown email route subcommand %q", rsub)
		}
	case "send":
		fs := flag.NewFlagSet("email send", flag.ExitOnError)
		server, token, jsonOut := addCommonFlags(fs)
		from := fs.String("from", "", "Sender address")
		to := fs.String("to", "", "Recipient address")
		subject := fs.String("subject", "", "Email subject")
		body := fs.String("body", "", "Email body")
		_ = fs.Parse(args[1:])
		if *from == "" || *to == "" {
			return fmt.Errorf("--from and --to are required")
		}
		c := newAPIClient(*server, *token)
		var res map[string]string
		if err := c.do(http.MethodPost, "/api/v1/email/send", map[string]string{
			"from":    *from,
			"to":      *to,
			"subject": *subject,
			"body":    *body,
		}, &res); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(res)
		}
		fmt.Println("email sent")
	case "logs":
		fs := flag.NewFlagSet("email logs", flag.ExitOnError)
		server, token, jsonOut := addCommonFlags(fs)
		_ = fs.Parse(args[1:])
		c := newAPIClient(*server, *token)
		var logs []store.EmailLog
		if err := c.do(http.MethodGet, "/api/v1/email/logs", nil, &logs); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(logs)
		}
		for _, l := range logs {
			fmt.Printf("%s\t%s\t%s\t->\t%s\t%s\t%s\n",
				l.CreatedAt.Format(time.RFC3339), l.Direction, l.Sender, l.Recipient, l.Status, l.Subject)
		}
	default:
		return fmt.Errorf("unknown email subcommand %q", sub)
	}
	return nil
}

func runWAF(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare waf <add|list|delete> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("waf", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	prio := fs.Int("priority", 100, "Rule priority (lower runs first)")
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	switch sub {
	case "add":
		if fs.NArg() < 5 {
			return fmt.Errorf("usage: greenflare waf add <name> <ip|path|method|ua|header> <exact|prefix|contains|cidr> <pattern> <block|allow>")
		}
		var rule store.HTTPRule
		err := c.do(http.MethodPost, "/api/v1/waf/rules", map[string]any{
			"priority": *prio,
			"name":     fs.Arg(0),
			"field":    fs.Arg(1),
			"operator": fs.Arg(2),
			"pattern":  fs.Arg(3),
			"action":   fs.Arg(4),
		}, &rule)
		if err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(rule)
		}
		fmt.Printf("created waf rule %d: %s (%s %s %s -> %s)\n", rule.ID, rule.Name, rule.Field, rule.Operator, rule.Pattern, rule.Action)
	case "list":
		var rules []store.HTTPRule
		if err := c.do(http.MethodGet, "/api/v1/waf/rules", nil, &rules); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(rules)
		}
		for _, r := range rules {
			fmt.Printf("%d\tprio=%d\t%s\t%s:%s:%s\t%s\n", r.ID, r.Priority, r.Name, r.Field, r.Operator, r.Pattern, r.Action)
		}
	case "delete":
		if fs.NArg() < 1 {
			return fmt.Errorf("waf rule id is required")
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid waf rule id %q", fs.Arg(0))
		}
		if err := c.do(http.MethodDelete, fmt.Sprintf("/api/v1/waf/rules/%d", id), nil, nil); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(map[string]any{"deleted_id": id})
		}
		fmt.Printf("deleted waf rule %d\n", id)
	default:
		return fmt.Errorf("unknown waf subcommand %q", sub)
	}
	return nil
}

func runDDoS(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: greenflare ddos <status|under-attack|unban> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("ddos", flag.ExitOnError)
	server, token, jsonOut := addCommonFlags(fs)
	_ = fs.Parse(args[1:])

	c := newAPIClient(*server, *token)
	switch sub {
	case "status":
		var st proxy.DDoSStatus
		if err := c.do(http.MethodGet, "/api/v1/ddos/status", nil, &st); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(st)
		}
		fmt.Printf("under_attack=%v mitigated=%d active_bans=%d\n", st.UnderAttack, st.MitigatedTotal, len(st.ActiveBans))
	case "under-attack":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: greenflare ddos under-attack <on|off>")
		}
		enabled := strings.ToLower(fs.Arg(0)) == "on" || fs.Arg(0) == "true"
		var res map[string]bool
		if err := c.do(http.MethodPost, "/api/v1/ddos/under-attack", map[string]bool{"enabled": enabled}, &res); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(res)
		}
		fmt.Printf("under_attack=%v\n", res["under_attack"])
	case "unban":
		if fs.NArg() < 1 {
			return fmt.Errorf("ip is required")
		}
		var res map[string]string
		if err := c.do(http.MethodPost, "/api/v1/ddos/unban", map[string]string{"ip": fs.Arg(0)}, &res); err != nil {
			return err
		}
		if *jsonOut {
			return printJSON(res)
		}
		fmt.Printf("unbanned %s\n", fs.Arg(0))
	default:
		return fmt.Errorf("unknown ddos subcommand %q", sub)
	}
	return nil
}
