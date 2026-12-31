package policy

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

type Action string

const (
	ActionNone     Action = ""
	ActionAllow    Action = "allow"
	ActionBlock    Action = "block"
	ActionSinkhole Action = "sinkhole"
)

type compiledRule struct {
	matchType string
	pattern   string
	cidr      *net.IPNet
	action    Action
	targetIP  net.IP
}

type CompiledSet struct {
	rules []compiledRule
}

type PolicyStore struct {
	ptr atomic.Pointer[CompiledSet]
}

func NewPolicyStore() *PolicyStore {
	ps := &PolicyStore{}
	ps.ptr.Store(&CompiledSet{})
	return ps
}

func (ps *PolicyStore) Load() *CompiledSet {
	return ps.ptr.Load()
}

func (ps *PolicyStore) Swap(rules []store.Rule) error {
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{
			matchType: strings.ToLower(r.MatchType),
			action:    Action(strings.ToLower(r.Action)),
		}
		switch cr.action {
		case ActionAllow, ActionBlock, ActionSinkhole:
		default:
			return fmt.Errorf("unknown rule action %q", r.Action)
		}

		if cr.action == ActionSinkhole {
			target := strings.TrimSpace(r.Target)
			if target == "" {
				target = "0.0.0.0"
			}
			ip := net.ParseIP(target)
			if ip == nil {
				return fmt.Errorf("invalid sinkhole IP %q", target)
			}
			cr.targetIP = ip
		}

		switch cr.matchType {
		case "exact", "suffix":
			cr.pattern = strings.ToLower(dns.Fqdn(strings.TrimSpace(r.Pattern)))
		case "cidr":
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(r.Pattern))
			if err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", r.Pattern, err)
			}
			cr.cidr = ipNet
		default:
			return fmt.Errorf("unknown match type %q", r.MatchType)
		}
		compiled = append(compiled, cr)
	}
	ps.ptr.Store(&CompiledSet{rules: compiled})
	return nil
}

func (cs *CompiledSet) Evaluate(qname string, clientIP net.IP) (Action, net.IP) {
	if cs == nil || len(cs.rules) == 0 {
		return ActionNone, nil
	}
	fqdn := strings.ToLower(dns.Fqdn(qname))

	for _, r := range cs.rules {
		matched := false
		switch r.matchType {
		case "exact":
			matched = fqdn == r.pattern
		case "suffix":
			matched = fqdn == r.pattern || strings.HasSuffix(fqdn, "."+r.pattern)
		case "cidr":
			matched = clientIP != nil && r.cidr.Contains(clientIP)
		}
		if matched {
			return r.action, r.targetIP
		}
	}
	return ActionNone, nil
}
