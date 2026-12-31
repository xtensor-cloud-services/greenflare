package email

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/greenflare/greenflare/internal/store"
)

type RouteStore struct {
	ptr atomic.Pointer[map[string]string]
}

func NewRouteStore() *RouteStore {
	rs := &RouteStore{}
	m := make(map[string]string)
	rs.ptr.Store(&m)
	return rs
}

func (rs *RouteStore) Swap(routes []store.EmailRoute) {
	m := make(map[string]string, len(routes))
	for _, r := range routes {
		if r.Enabled {
			m[strings.ToLower(r.Source)] = r.Destination
		}
	}
	rs.ptr.Store(&m)
}

func (rs *RouteStore) Resolve(recipient string) (string, bool) {
	m := *rs.ptr.Load()
	addr := strings.ToLower(strings.TrimSpace(recipient))
	if dest, ok := m[addr]; ok {
		return dest, true
	}
	if _, domain, ok := strings.Cut(addr, "@"); ok {
		if dest, ok := m["*@"+domain]; ok {
			return dest, true
		}
	}
	return "", false
}

type DeliverFunc func(addr, from string, to []string, msg []byte) error

type SMTPServer struct {
	ListenAddr string
	RelayAddr  string
	Routes     *RouteStore
	Store      store.Store
	Logger     *slog.Logger
	Deliver    DeliverFunc
}

func NewSMTPServer(listenAddr, relayAddr string, routes *RouteStore, st store.Store, logger *slog.Logger) *SMTPServer {
	if logger == nil {
		logger = slog.Default()
	}
	return &SMTPServer{
		ListenAddr: listenAddr,
		RelayAddr:  relayAddr,
		Routes:     routes,
		Store:      st,
		Logger:     logger,
		Deliver: func(addr, from string, to []string, msg []byte) error {
			return smtp.SendMail(addr, nil, from, to, msg)
		},
	}
}

func (s *SMTPServer) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return err
	}
	s.Logger.Info("smtp router listening", "addr", s.ListenAddr)

	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *SMTPServer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 greenflare ESMTP ready")

	var from string
	var rcpts []string

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			writeLine("250-greenflare")
			writeLine("250 SIZE 10485760")
		case strings.HasPrefix(upper, "NOOP"):
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RSET"):
			from = ""
			rcpts = nil
			writeLine("250 OK")
		case strings.HasPrefix(upper, "QUIT"):
			writeLine("221 Bye")
			return
		case strings.HasPrefix(upper, "MAIL FROM:"):
			from = extractAddr(line[len("MAIL FROM:"):])
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			rcpt := extractAddr(line[len("RCPT TO:"):])
			if _, ok := s.Routes.Resolve(rcpt); !ok {
				writeLine("550 5.1.1 No route for recipient")
				continue
			}
			rcpts = append(rcpts, rcpt)
			writeLine("250 OK")
		case upper == "DATA":
			if len(rcpts) == 0 {
				writeLine("503 Bad sequence of commands")
				continue
			}
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var body bytes.Buffer
			for {
				dl, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				trimmed := strings.TrimRight(dl, "\r\n")
				if trimmed == "." {
					break
				}
				if strings.HasPrefix(trimmed, "..") {
					trimmed = trimmed[1:]
				}
				body.WriteString(trimmed)
				body.WriteString("\r\n")
			}

			if err := s.forwardAll(ctx, from, rcpts, body.Bytes()); err != nil {
				writeLine("451 Temporary forward error")
			} else {
				writeLine("250 OK queued")
			}
			from = ""
			rcpts = nil
		default:
			writeLine("502 Command not implemented")
		}
	}
}

func (s *SMTPServer) forwardAll(ctx context.Context, from string, rcpts []string, raw []byte) error {
	subj := extractSubject(raw)
	for _, rcpt := range rcpts {
		dest, ok := s.Routes.Resolve(rcpt)
		if !ok {
			continue
		}
		err := s.deliverTo(from, dest, raw)
		status := "forwarded"
		detail := "to " + dest
		if err != nil {
			status = "failed"
			detail = err.Error()
		}
		if s.Store != nil {
			_ = s.Store.AppendEmailLog(ctx, store.EmailLog{
				Direction: "inbound",
				Sender:    from,
				Recipient: rcpt,
				Subject:   subj,
				Status:    status,
				Detail:    detail,
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *SMTPServer) deliverTo(from, dest string, raw []byte) error {
	targetAddr := s.RelayAddr
	if targetAddr == "" {
		_, domain, ok := strings.Cut(dest, "@")
		if !ok {
			return errors.New("invalid destination address")
		}
		mxs, err := net.LookupMX(domain)
		if err != nil || len(mxs) == 0 {
			return fmt.Errorf("mx lookup %s: %w", domain, err)
		}
		targetAddr = strings.TrimSuffix(mxs[0].Host, ".") + ":25"
	}
	return s.Deliver(targetAddr, from, []string{dest}, raw)
}

type Sender struct {
	RelayAddr string
	Store     store.Store
	Deliver   DeliverFunc
}

func NewSender(relayAddr string, st store.Store) *Sender {
	return &Sender{
		RelayAddr: relayAddr,
		Store:     st,
		Deliver: func(addr, from string, to []string, msg []byte) error {
			return smtp.SendMail(addr, nil, from, to, msg)
		},
	}
}

func (s *Sender) Send(ctx context.Context, from, to, subject, body string) error {
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		from, to, subject, time.Now().UTC().Format(time.RFC1123Z), body)

	targetAddr := s.RelayAddr
	if targetAddr == "" {
		_, domain, ok := strings.Cut(to, "@")
		if !ok {
			return errors.New("invalid recipient address")
		}
		mxs, err := net.LookupMX(domain)
		if err != nil || len(mxs) == 0 {
			errMsg := "no mx records"
			if err != nil {
				errMsg = err.Error()
			}
			if s.Store != nil {
				_ = s.Store.AppendEmailLog(ctx, store.EmailLog{
					Direction: "outbound",
					Sender:    from,
					Recipient: to,
					Subject:   subject,
					Status:    "failed",
					Detail:    errMsg,
				})
			}
			return fmt.Errorf("mx lookup %s: %s", domain, errMsg)
		}
		targetAddr = strings.TrimSuffix(mxs[0].Host, ".") + ":25"
	}

	err := s.Deliver(targetAddr, from, []string{to}, []byte(msg))
	status := "sent"
	detail := targetAddr
	if err != nil {
		status = "failed"
		detail = err.Error()
	}
	if s.Store != nil {
		_ = s.Store.AppendEmailLog(ctx, store.EmailLog{
			Direction: "outbound",
			Sender:    from,
			Recipient: to,
			Subject:   subject,
			Status:    status,
			Detail:    detail,
		})
	}
	return err
}

func extractAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if start := strings.IndexByte(s, '<'); start != -1 {
		if end := strings.IndexByte(s[start+1:], '>'); end != -1 {
			return strings.ToLower(strings.TrimSpace(s[start+1 : start+1+end]))
		}
	}
	return strings.ToLower(s)
}

func extractSubject(raw []byte) string {
	for _, line := range strings.Split(string(raw), "\n") {
		l := strings.TrimRight(line, "\r")
		if l == "" {
			break
		}
		if len(l) > 8 && strings.EqualFold(l[:8], "Subject:") {
			return strings.TrimSpace(l[8:])
		}
	}
	return ""
}
