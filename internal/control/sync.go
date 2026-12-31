package control

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/greenflare/greenflare/internal/proxy"
	"github.com/greenflare/greenflare/internal/store"
)

type EdgeSnapshotPayload struct {
	Version  uint64           `json:"version"`
	Zones    []store.Zone     `json:"zones"`
	Rules    []store.Rule     `json:"rules"`
	WAFRules []store.HTTPRule `json:"waf_rules"`
}

func (s *Server) handleEdgeSnapshot(w http.ResponseWriter, r *http.Request) {
	ver := s.Snapshots.Load().Version()
	etag := fmt.Sprintf(`"v%d"`, ver)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	zones, err := s.Store.LoadSnapshotData(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rules, err := s.Store.ListRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	wafRules, err := s.Store.ListHTTPRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set("ETag", etag)
	writeJSON(w, http.StatusOK, EdgeSnapshotPayload{
		Version:  ver,
		Zones:    zones,
		Rules:    rules,
		WAFRules: wafRules,
	})
}

func SyncLoop(
	ctx context.Context,
	controlURL string,
	apiToken string,
	snapshots *gfdns.SnapshotStore,
	policies *policy.PolicyStore,
	waf *proxy.WAFStore,
	interval time.Duration,
	logger *slog.Logger,
) {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}

	client := &http.Client{Timeout: 5 * time.Second}
	endpoint := strings.TrimRight(controlURL, "/") + "/api/v1/edge/snapshot"
	var lastETag string

	pull := func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return
		}
		if apiToken != "" {
			req.Header.Set("Authorization", "Bearer "+apiToken)
		}
		if lastETag != "" {
			req.Header.Set("If-None-Match", lastETag)
		}

		resp, err := client.Do(req)
		if err != nil {
			logger.Warn("edge sync failed, keeping last-known-good snapshot", "err", err)
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusNotModified {
			return
		}
		if resp.StatusCode != http.StatusOK {
			logger.Warn("edge sync unexpected status", "status", resp.StatusCode)
			return
		}

		var payload EdgeSnapshotPayload
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			logger.Warn("edge sync decode failed", "err", err)
			return
		}
		if err := snapshots.Swap(payload.Zones); err != nil {
			logger.Warn("edge snapshot swap failed", "err", err)
			return
		}
		if policies != nil {
			if err := policies.Swap(payload.Rules); err != nil {
				logger.Warn("edge policy swap failed", "err", err)
				return
			}
		}
		if waf != nil {
			if err := waf.Swap(payload.WAFRules); err != nil {
				logger.Warn("edge waf swap failed", "err", err)
				return
			}
		}
		if etag := resp.Header.Get("ETag"); etag != "" {
			lastETag = etag
		}
		logger.Info("edge synced snapshot", "version", payload.Version, "zones", len(payload.Zones), "rules", len(payload.Rules))
	}

	pull()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pull()
		}
	}
}
