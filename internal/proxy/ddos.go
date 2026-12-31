package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	clearanceCookieName = "gf_clearance"
	clearanceTTL        = 30 * time.Minute
	challengePath       = "/__gf_challenge"
)

type strikeInfo struct {
	count     int
	windowEnd time.Time
}

type BannedIP struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
}

type DDoSStatus struct {
	UnderAttack    bool       `json:"under_attack"`
	MitigatedTotal uint64     `json:"mitigated_total"`
	ActiveBans     []BannedIP `json:"active_bans"`
}

type DDoSShield struct {
	underAttack  atomic.Bool
	mitigated    atomic.Uint64
	banThreshold int
	banDuration  time.Duration
	secret       []byte

	mu      sync.RWMutex
	strikes map[string]strikeInfo
	banned  map[string]time.Time
}

func NewDDoSShield(banThreshold int, banDuration time.Duration) *DDoSShield {
	if banThreshold <= 0 {
		banThreshold = 3
	}
	if banDuration <= 0 {
		banDuration = 60 * time.Second
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return &DDoSShield{
		banThreshold: banThreshold,
		banDuration:  banDuration,
		secret:       secret,
		strikes:      make(map[string]strikeInfo),
		banned:       make(map[string]time.Time),
	}
}

func (d *DDoSShield) SetUnderAttack(enabled bool) {
	if d != nil {
		d.underAttack.Store(enabled)
	}
}

func (d *DDoSShield) UnderAttack() bool {
	return d != nil && d.underAttack.Load()
}

func (d *DDoSShield) RecordMitigation() {
	if d != nil {
		d.mitigated.Add(1)
	}
}

func (d *DDoSShield) IsBanned(ip net.IP) bool {
	if d == nil || ip == nil {
		return false
	}
	key := ip.String()
	now := time.Now()

	d.mu.RLock()
	exp, ok := d.banned[key]
	d.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(exp) {
		d.mu.Lock()
		delete(d.banned, key)
		d.mu.Unlock()
		return false
	}
	return true
}

func (d *DDoSShield) RecordViolation(ip net.IP) bool {
	if d == nil || ip == nil {
		return false
	}
	key := ip.String()
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	st := d.strikes[key]
	if now.After(st.windowEnd) {
		st = strikeInfo{count: 1, windowEnd: now.Add(10 * time.Second)}
	} else {
		st.count++
	}
	d.strikes[key] = st

	if st.count >= d.banThreshold {
		d.banned[key] = now.Add(d.banDuration)
		delete(d.strikes, key)
		return true
	}
	return false
}

func (d *DDoSShield) Unban(ip string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	delete(d.banned, strings.TrimSpace(ip))
	delete(d.strikes, strings.TrimSpace(ip))
	d.mu.Unlock()
}

func (d *DDoSShield) Status() DDoSStatus {
	if d == nil {
		return DDoSStatus{}
	}
	now := time.Now()
	d.mu.Lock()
	bans := make([]BannedIP, 0, len(d.banned))
	for ip, exp := range d.banned {
		if now.After(exp) {
			delete(d.banned, ip)
			continue
		}
		bans = append(bans, BannedIP{IP: ip, ExpiresAt: exp})
	}
	d.mu.Unlock()

	return DDoSStatus{
		UnderAttack:    d.underAttack.Load(),
		MitigatedTotal: d.mitigated.Load(),
		ActiveBans:     bans,
	}
}

func (d *DDoSShield) signClearance(ip string, exp int64) string {
	mac := hmac.New(sha256.New, d.secret)
	_, _ = fmt.Fprintf(mac, "%s|%d", ip, exp)
	return fmt.Sprintf("%d.%s", exp, hex.EncodeToString(mac.Sum(nil)))
}

func (d *DDoSShield) CheckClearance(r *http.Request, ip net.IP) bool {
	if d == nil || ip == nil {
		return true
	}
	c, err := r.Cookie(clearanceCookieName)
	if err != nil {
		return false
	}
	expStr, sigHex, ok := strings.Cut(c.Value, ".")
	if !ok {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	expected := d.signClearance(ip.String(), exp)
	return hmac.Equal([]byte(c.Value), []byte(expected)) && sigHex != ""
}

func (d *DDoSShield) ServeChallenge(w http.ResponseWriter, r *http.Request, ip net.IP) {
	ipStr := ""
	if ip != nil {
		ipStr = ip.String()
	}

	if r.URL.Path == challengePath && r.Method == http.MethodPost {
		exp := time.Now().Add(clearanceTTL).Unix()
		http.SetCookie(w, &http.Cookie{
			Name:     clearanceCookieName,
			Value:    d.signClearance(ipStr, exp),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(clearanceTTL.Seconds()),
		})
		redirect := r.URL.Query().Get("next")
		if redirect == "" || !strings.HasPrefix(redirect, "/") {
			redirect = "/"
		}
		http.Redirect(w, r, redirect, http.StatusFound)
		return
	}

	d.RecordMitigation()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Greenflare DDoS Protection</title>
<style>body{font-family:system-ui,sans-serif;background:#09090b;color:#fafafa;display:grid;place-items:center;height:100vh;margin:0}
.box{border:1px solid #27272a;background:#0f0f12;padding:28px 32px;border-radius:10px;text-align:center;max-width:420px}
p{color:#a1a1aa;font-size:14px}</style></head>
<body><div class="box"><h3>Checking your browser...</h3><p>Greenflare DDoS protection is verifying your request.</p>
<form id="f" method="POST" action="%s?next=%s"></form>
<script>setTimeout(()=>document.getElementById('f').submit(), 400);</script></div></body></html>`,
		challengePath, r.URL.RequestURI())
}
