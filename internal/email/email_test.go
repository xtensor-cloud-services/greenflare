package email

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/greenflare/greenflare/internal/store"
)

func TestSetupEmailDNSAndRouting(t *testing.T) {
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "email.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	z, err := st.CreateZone(ctx, "mailtest.local")
	if err != nil {
		t.Fatalf("create zone: %v", err)
	}

	recs, err := SetupEmailDNS(ctx, st, z.ID, "")
	if err != nil {
		t.Fatalf("setup email dns: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 DNS records (MX, SPF, DMARC), got %d", len(recs))
	}

	rs := NewRouteStore()
	rs.Swap([]store.EmailRoute{
		{Source: "hello@mailtest.local", Destination: "me@gmail.com", Enabled: true},
		{Source: "*@mailtest.local", Destination: "catchall@gmail.com", Enabled: true},
	})

	if dest, ok := rs.Resolve("hello@mailtest.local"); !ok || dest != "me@gmail.com" {
		t.Fatalf("expected exact route, got %q %v", dest, ok)
	}
	if dest, ok := rs.Resolve("anything@mailtest.local"); !ok || dest != "catchall@gmail.com" {
		t.Fatalf("expected catch-all route, got %q %v", dest, ok)
	}
	if _, ok := rs.Resolve("other@unknown.local"); ok {
		t.Fatal("expected unrouted domain to fail")
	}
}

func TestSMTPInboundForwardAndOutboundSend(t *testing.T) {
	st, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "smtp.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rs := NewRouteStore()
	rs.Swap([]store.EmailRoute{
		{Source: "hi@demo.local", Destination: "inbox@dest.local", Enabled: true},
	})

	var forwardedTo string
	srv := NewSMTPServer("127.0.0.1:0", "127.0.0.1:2525", rs, st, nil)
	srv.Deliver = func(addr, from string, to []string, msg []byte) error {
		forwardedTo = to[0]
		return nil
	}

	c1, c2 := net.Pipe()
	go srv.handleConn(ctx, c2)

	rw := bufio.NewReadWriter(bufio.NewReader(c1), bufio.NewWriter(c1))
	readResp := func() string {
		line, _ := rw.ReadString('\n')
		return line
	}
	sendLine := func(s string) {
		_, _ = rw.WriteString(s + "\r\n")
		_ = rw.Flush()
	}

	if !strings.HasPrefix(readResp(), "220") {
		t.Fatal("expected 220 banner")
	}
	sendLine("HELO test")
	readResp()
	readResp()
	sendLine("MAIL FROM:<alice@sender.com>")
	readResp()
	sendLine("RCPT TO:<hi@demo.local>")
	if r := readResp(); !strings.HasPrefix(r, "250") {
		t.Fatalf("expected 250 on valid rcpt, got %q", r)
	}
	sendLine("DATA")
	readResp()
	sendLine("Subject: Hello\r\n\r\nBody\r\n.")
	if r := readResp(); !strings.HasPrefix(r, "250") {
		t.Fatalf("expected 250 on DATA, got %q", r)
	}
	sendLine("QUIT")
	c1.Close()

	if forwardedTo != "inbox@dest.local" {
		t.Fatalf("expected forwarded to inbox@dest.local, got %q", forwardedTo)
	}

	sender := NewSender("127.0.0.1:2525", st)
	sender.Deliver = func(addr, from string, to []string, msg []byte) error { return nil }
	if err := sender.Send(ctx, "noreply@demo.local", "user@example.com", "Test", "Hi"); err != nil {
		t.Fatalf("outbound send: %v", err)
	}

	logs, err := st.ListEmailLogs(ctx, 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("expected 2 email logs, got %+v (err=%v)", logs, err)
	}
}
