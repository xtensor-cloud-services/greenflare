package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	gfdns "github.com/greenflare/greenflare/internal/dns"
	"github.com/greenflare/greenflare/internal/policy"
)

type cachedResp struct {
	status    int
	headers   http.Header
	body      []byte
	expiresAt time.Time
}

type Server struct {
	ListenAddr     string
	TLSListenAddr  string
	TLSCertFile    string
	TLSKeyFile     string
	OriginInsecure bool
	MaxBodyBytes   int64
	Snapshots      *gfdns.SnapshotStore
	WAF            *WAFStore
	Limiter        *policy.RateLimiter
	Shield         *DDoSShield
	Logger         *slog.Logger

	mu    sync.RWMutex
	cache map[string]cachedResp
}

func NewServer(listenAddr string, snapshots *gfdns.SnapshotStore, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		ListenAddr: listenAddr,
		Snapshots:  snapshots,
		Logger:     logger,
		cache:      make(map[string]cachedResp),
	}
}

func (s *Server) Start(ctx context.Context) error {
	h := s.Handler()
	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	if s.ListenAddr != "" {
		srv := &http.Server{
			Addr:              s.ListenAddr,
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Logger.Info("edge proxy listening", "addr", s.ListenAddr, "tls", false)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
	}

	if s.TLSListenAddr != "" {
		cert, err := loadOrGenerateTLS(s.TLSCertFile, s.TLSKeyFile)
		if err != nil {
			return err
		}
		tlsSrv := &http.Server{
			Addr:              s.TLSListenAddr,
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 << 10,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			},
		}
		ln, err := tls.Listen("tcp", s.TLSListenAddr, tlsSrv.TLSConfig)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Logger.Info("edge proxy listening", "addr", s.TLSListenAddr, "tls", true, "self_signed", s.TLSCertFile == "")
			if err := tlsSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = tlsSrv.Shutdown(shutCtx)
		}()
	}

	select {
	case <-ctx.Done():
		wg.Wait()
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ray := newRayID()
		w.Header().Set("GF-Ray", ray)
		w.Header().Set("X-Powered-By", "Greenflare")

		clientIP := parseRemoteIP(r.RemoteAddr)
		if s.Shield != nil && s.Shield.IsBanned(clientIP) {
			s.Shield.RecordMitigation()
			w.Header().Set("GF-DDoS-Action", "jail")
			http.Error(w, "ip temporarily banned", http.StatusTooManyRequests)
			return
		}

		if s.Limiter != nil && (!s.Limiter.Allow(clientIP) || !s.Limiter.AllowSubnet(clientIP)) {
			if s.Shield != nil {
				s.Shield.RecordMitigation()
				s.Shield.RecordViolation(clientIP)
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		if s.WAF != nil {
			if action, ruleName := s.WAF.Load().Evaluate(r, clientIP); action == WAFBlock {
				if s.Shield != nil {
					s.Shield.RecordMitigation()
				}
				w.Header().Set("GF-WAF-Action", "block")
				w.Header().Set("GF-WAF-Rule", ruleName)
				http.Error(w, "blocked by greenflare waf", http.StatusForbidden)
				return
			}
		}

		if s.Shield != nil && s.Shield.UnderAttack() && !s.Shield.CheckClearance(r, clientIP) {
			s.Shield.ServeChallenge(w, r, clientIP)
			return
		}

		maxBody := s.MaxBodyBytes
		if maxBody <= 0 {
			maxBody = 10 << 20
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}

		originHost, ok := s.Snapshots.Load().ProxiedOrigin(host)
		if !ok {
			http.Error(w, "host not proxied by greenflare", http.StatusNotFound)
			return
		}

		cacheKey := host + "|" + r.URL.RequestURI()
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if c, hit := s.getCache(cacheKey); hit {
				for k, vals := range c.headers {
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
				w.Header().Set("GF-Cache-Status", "HIT")
				w.WriteHeader(c.status)
				if r.Method == http.MethodGet {
					_, _ = w.Write(c.body)
				}
				return
			}
		}

		targetURL := &url.URL{
			Scheme: "http",
			Host:   originHost,
		}
		if strings.HasPrefix(originHost, "http://") || strings.HasPrefix(originHost, "https://") {
			if parsed, err := url.Parse(originHost); err == nil {
				targetURL = parsed
			}
		}

		rp := httputil.NewSingleHostReverseProxy(targetURL)
		if s.OriginInsecure {
			rp.Transport = &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			}
		}
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origDirector(req)
			req.Host = r.Host
			req.Header.Set("X-Forwarded-Host", r.Host)
			if r.TLS != nil {
				req.Header.Set("X-Forwarded-Proto", "https")
			} else {
				req.Header.Set("X-Forwarded-Proto", "http")
			}
		}
		rp.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, err error) {
			http.Error(rw, "bad gateway: "+err.Error(), http.StatusBadGateway)
		}
		rp.ModifyResponse = func(resp *http.Response) error {
			resp.Header.Set("GF-Cache-Status", "MISS")
			if r.Method != http.MethodGet || resp.StatusCode != http.StatusOK {
				return nil
			}
			ttl := parseMaxAge(resp.Header.Get("Cache-Control"))
			if ttl <= 0 {
				return nil
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(body))
			s.setCache(cacheKey, cachedResp{
				status:    resp.StatusCode,
				headers:   resp.Header.Clone(),
				body:      body,
				expiresAt: time.Now().Add(ttl),
			})
			return nil
		}

		rp.ServeHTTP(w, r)
	})
}

func (s *Server) getCache(key string) (cachedResp, bool) {
	s.mu.RLock()
	c, ok := s.cache[key]
	s.mu.RUnlock()
	if !ok || time.Now().After(c.expiresAt) {
		return cachedResp{}, false
	}
	return c, true
}

func (s *Server) setCache(key string, c cachedResp) {
	s.mu.Lock()
	if len(s.cache) > 1024 {
		now := time.Now()
		for k, v := range s.cache {
			if now.After(v.expiresAt) {
				delete(s.cache, k)
			}
		}
	}
	s.cache[key] = c
	s.mu.Unlock()
}

func parseMaxAge(cc string) time.Duration {
	for _, part := range strings.Split(cc, ",") {
		p := strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(p, "max-age=") {
			secs, err := strconv.Atoi(strings.TrimPrefix(p, "max-age="))
			if err == nil && secs > 0 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	return 0
}

func parseRemoteIP(addr string) net.IP {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return net.ParseIP(host)
}

func newRayID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
