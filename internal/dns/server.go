package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/greenflare/greenflare/internal/analytics"
	"github.com/greenflare/greenflare/internal/policy"
	"github.com/miekg/dns"
)

type Server struct {
	ListenAddr string
	Upstreams  []string
	Snapshots  *SnapshotStore
	Cache      *ShardedCache
	Policies   *policy.PolicyStore
	Limiter    *policy.RateLimiter
	Stats      *Stats
	Collector  *analytics.Collector
	Logger     *slog.Logger

	client *dns.Client
}

func NewServer(listenAddr string, upstreams []string, snapshots *SnapshotStore, cache *ShardedCache, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return &Server{
		ListenAddr: listenAddr,
		Upstreams:  upstreams,
		Snapshots:  snapshots,
		Cache:      cache,
		Stats:      NewStats(),
		Logger:     logger,
		client: &dns.Client{
			Timeout: 3 * time.Second,
		},
	}
}

func (s *Server) Start(ctx context.Context) error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.ServeDNS)

	udpSrv := &dns.Server{Addr: s.ListenAddr, Net: "udp", Handler: mux}
	tcpSrv := &dns.Server{Addr: s.ListenAddr, Net: "tcp", Handler: mux}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	for _, srv := range []*dns.Server{udpSrv, tcpSrv} {
		srv := srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.ListenAndServe(); err != nil {
				errCh <- err
			}
		}()
	}

	s.Logger.Info("dns server listening", "addr", s.ListenAddr, "upstreams", s.Upstreams)

	select {
	case <-ctx.Done():
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
		wg.Wait()
		return nil
	case err := <-errCh:
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
		return err
	}
}

func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) == 0 {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}

	start := time.Now()
	q := r.Question[0]
	clientAddr := ""
	var clientIP net.IP
	if w.RemoteAddr() != nil {
		clientAddr = w.RemoteAddr().String()
		if host, _, err := net.SplitHostPort(clientAddr); err == nil {
			clientIP = net.ParseIP(host)
		} else {
			clientIP = net.ParseIP(clientAddr)
		}
	}
	logEntry := func(outcome string) {
		lat := time.Since(start).Microseconds()
		if s.Stats != nil {
			s.Stats.Record(QueryLog{
				Time:      start,
				Client:    clientAddr,
				QName:     q.Name,
				QType:     dns.TypeToString[q.Qtype],
				Outcome:   outcome,
				LatencyUs: lat,
			})
		}
		if s.Collector != nil {
			s.Collector.Record(analytics.Event{
				Time:      start,
				Client:    clientAddr,
				QName:     q.Name,
				QType:     dns.TypeToString[q.Qtype],
				Outcome:   outcome,
				LatencyUs: lat,
			})
		}
	}

	if s.Limiter != nil && (!s.Limiter.Allow(clientIP) || !s.Limiter.AllowSubnet(clientIP)) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(m)
		logEntry("ratelimit")
		return
	}

	// Mitigate UDP ANY amplification (RFC 8482 style): force TCP retry via TC=1.
	if q.Qtype == dns.TypeANY && w.RemoteAddr() != nil && w.RemoteAddr().Network() == "udp" {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Truncated = true
		_ = w.WriteMsg(m)
		logEntry("blocked")
		return
	}

	if s.Policies != nil {
		action, targetIP := s.Policies.Load().Evaluate(q.Name, clientIP)
		switch action {
		case policy.ActionBlock:
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeNameError)
			_ = w.WriteMsg(m)
			logEntry("blocked")
			return
		case policy.ActionSinkhole:
			m := new(dns.Msg)
			m.SetReply(r)
			if q.Qtype == dns.TypeA && targetIP.To4() != nil {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   targetIP.To4(),
				})
			} else if q.Qtype == dns.TypeAAAA && targetIP.To4() == nil {
				m.Answer = append(m.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
					AAAA: targetIP.To16(),
				})
			}
			_ = w.WriteMsg(m)
			logEntry("sinkhole")
			return
		}
	}

	snap := s.Snapshots.Load()
	res := snap.Lookup(q.Name, q.Qtype)

	if res.Authoritative {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if len(res.Answers) > 0 {
			m.Answer = res.Answers
			writeDNSResp(w, m)
			logEntry("auth")
			return
		}
		if !res.FoundName {
			m.Rcode = dns.RcodeNameError
			writeDNSResp(w, m)
			logEntry("nxdomain")
			return
		}
		writeDNSResp(w, m)
		logEntry("auth")
		return
	}

	if cached, stale, ok := s.Cache.Get(q.Name, q.Qtype, q.Qclass); ok {
		cached.SetReply(r)
		cached.Authoritative = false
		_ = w.WriteMsg(cached)
		if stale {
			logEntry("cache-stale")
			go s.refreshUpstream(r.Copy())
		} else {
			logEntry("cache")
		}
		return
	}

	resp, err := s.forwardUpstream(r)
	if err != nil {
		s.Logger.Warn("upstream forward failed", "qname", q.Name, "err", err)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		logEntry("error")
		return
	}

	s.Cache.Set(q.Name, q.Qtype, q.Qclass, resp)
	resp.Id = r.Id
	_ = w.WriteMsg(resp)
	logEntry("upstream")
}

func writeDNSResp(w dns.ResponseWriter, m *dns.Msg) {
	if w.RemoteAddr() != nil && w.RemoteAddr().Network() == "udp" {
		if m.Len() > 1232 {
			m.Truncated = true
			m.Answer = nil
			m.Ns = nil
			m.Extra = nil
		}
	}
	_ = w.WriteMsg(m)
}

func (s *Server) refreshUpstream(r *dns.Msg) {
	if len(r.Question) == 0 {
		return
	}
	resp, err := s.forwardUpstream(r)
	if err != nil {
		return
	}
	q := r.Question[0]
	s.Cache.Set(q.Name, q.Qtype, q.Qclass, resp)
}

func (s *Server) forwardUpstream(r *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, up := range s.Upstreams {
		resp, _, err := s.client.Exchange(r, up)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstreams configured")
	}
	return nil, lastErr
}

// DoHHandler serves RFC 8484 DNS-over-HTTPS queries on /dns-query.
func (s *Server) DoHHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wire []byte
		var err error

		switch r.Method {
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
				return
			}
			wire, err = io.ReadAll(io.LimitReader(r.Body, 65535))
		case http.MethodGet:
			raw := r.URL.Query().Get("dns")
			if raw == "" {
				http.Error(w, "missing dns parameter", http.StatusBadRequest)
				return
			}
			wire, err = base64.RawURLEncoding.DecodeString(raw)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			http.Error(w, "invalid dns query", http.StatusBadRequest)
			return
		}

		req := new(dns.Msg)
		if err := req.Unpack(wire); err != nil {
			http.Error(w, "malformed dns packet", http.StatusBadRequest)
			return
		}

		rw := &dohResponseWriter{remoteAddr: r.RemoteAddr}
		s.ServeDNS(rw, req)
		if rw.msg == nil {
			http.Error(w, "no dns response", http.StatusInternalServerError)
			return
		}

		out, err := rw.msg.Pack()
		if err != nil {
			http.Error(w, "pack dns response", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	})
}

type dohResponseWriter struct {
	remoteAddr string
	msg        *dns.Msg
}

func (d *dohResponseWriter) LocalAddr() net.Addr { return &net.TCPAddr{} }
func (d *dohResponseWriter) RemoteAddr() net.Addr {
	host, _, err := net.SplitHostPort(d.remoteAddr)
	if err != nil {
		host = d.remoteAddr
	}
	return &net.TCPAddr{IP: net.ParseIP(host)}
}
func (d *dohResponseWriter) WriteMsg(m *dns.Msg) error { d.msg = m; return nil }
func (d *dohResponseWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	d.msg = m
	return len(b), nil
}
func (d *dohResponseWriter) Close() error        { return nil }
func (d *dohResponseWriter) TsigStatus() error   { return nil }
func (d *dohResponseWriter) TsigTimersOnly(bool) {}
func (d *dohResponseWriter) Hijack()             {}
