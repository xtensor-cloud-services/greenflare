package proxy

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/greenflare/greenflare/internal/store"
)

type WAFAction string

const (
	WAFNone  WAFAction = ""
	WAFAllow WAFAction = "allow"
	WAFBlock WAFAction = "block"
)

type compiledWAFRule struct {
	name     string
	field    string
	operator string
	pattern  string
	hdrName  string
	cidr     *net.IPNet
	action   WAFAction
}

type CompiledWAF struct {
	rules []compiledWAFRule
}

type WAFStore struct {
	ptr atomic.Pointer[CompiledWAF]
}

func NewWAFStore() *WAFStore {
	ws := &WAFStore{}
	ws.ptr.Store(&CompiledWAF{})
	return ws
}

func (ws *WAFStore) Load() *CompiledWAF {
	return ws.ptr.Load()
}

func (ws *WAFStore) Swap(rules []store.HTTPRule) error {
	compiled := make([]compiledWAFRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledWAFRule{
			name:     r.Name,
			field:    strings.ToLower(strings.TrimSpace(r.Field)),
			operator: strings.ToLower(strings.TrimSpace(r.Operator)),
			pattern:  r.Pattern,
			action:   WAFAction(strings.ToLower(strings.TrimSpace(r.Action))),
		}
		switch cr.action {
		case WAFAllow, WAFBlock:
		default:
			return fmt.Errorf("unknown WAF action %q", r.Action)
		}
		switch cr.field {
		case "ip", "path", "method", "ua", "header":
		default:
			return fmt.Errorf("unknown WAF field %q", r.Field)
		}
		switch cr.operator {
		case "exact", "prefix", "contains":
		case "cidr":
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(r.Pattern))
			if err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", r.Pattern, err)
			}
			cr.cidr = ipNet
		default:
			return fmt.Errorf("unknown WAF operator %q", r.Operator)
		}
		if cr.field == "header" {
			name, val, ok := strings.Cut(r.Pattern, ":")
			if ok {
				cr.hdrName = strings.TrimSpace(name)
				cr.pattern = strings.TrimSpace(val)
			} else {
				cr.hdrName = r.Pattern
				cr.pattern = ""
			}
		}
		compiled = append(compiled, cr)
	}
	ws.ptr.Store(&CompiledWAF{rules: compiled})
	return nil
}

func (cw *CompiledWAF) Evaluate(r *http.Request, clientIP net.IP) (WAFAction, string) {
	if cw == nil || len(cw.rules) == 0 {
		return WAFNone, ""
	}
	for _, rule := range cw.rules {
		if matchWAFRule(rule, r, clientIP) {
			return rule.action, rule.name
		}
	}
	return WAFNone, ""
}

func matchWAFRule(rule compiledWAFRule, r *http.Request, clientIP net.IP) bool {
	if rule.operator == "cidr" {
		return clientIP != nil && rule.cidr.Contains(clientIP)
	}

	var val string
	switch rule.field {
	case "ip":
		if clientIP != nil {
			val = clientIP.String()
		}
	case "path":
		val = r.URL.Path
	case "method":
		val = r.Method
	case "ua":
		val = r.UserAgent()
	case "header":
		val = r.Header.Get(rule.hdrName)
	}

	switch rule.operator {
	case "exact":
		return strings.EqualFold(val, rule.pattern)
	case "prefix":
		return strings.HasPrefix(strings.ToLower(val), strings.ToLower(rule.pattern))
	case "contains":
		return strings.Contains(strings.ToLower(val), strings.ToLower(rule.pattern))
	}
	return false
}
