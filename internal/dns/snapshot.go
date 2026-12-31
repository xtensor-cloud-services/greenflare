package dns

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

type trieNode struct {
	children map[string]*trieNode
	zoneName string
	rrsets   map[uint16][]dns.RR
}

type Snapshot struct {
	root           *trieNode
	version        uint64
	proxiedOrigins map[string]string
}

type LookupResult struct {
	Authoritative bool
	Answers       []dns.RR
	FoundName     bool
}

type SnapshotStore struct {
	ptr atomic.Pointer[Snapshot]
	seq atomic.Uint64
}

func NewSnapshotStore() *SnapshotStore {
	s := &SnapshotStore{}
	s.ptr.Store(&Snapshot{root: &trieNode{}})
	return s
}

func (s *SnapshotStore) Load() *Snapshot {
	return s.ptr.Load()
}

func (snap *Snapshot) Version() uint64 {
	return snap.version
}

func (snap *Snapshot) ProxiedOrigin(host string) (string, bool) {
	if snap == nil || len(snap.proxiedOrigins) == 0 {
		return "", false
	}
	orig, ok := snap.proxiedOrigins[strings.ToLower(strings.TrimSuffix(host, "."))]
	return orig, ok
}

func (s *SnapshotStore) Swap(zones []store.Zone) error {
	next, err := BuildSnapshot(zones, s.seq.Add(1))
	if err != nil {
		return err
	}
	s.ptr.Store(next)
	return nil
}

func BuildSnapshot(zones []store.Zone, version uint64) (*Snapshot, error) {
	root := &trieNode{children: make(map[string]*trieNode)}
	proxied := make(map[string]string)

	for _, z := range zones {
		zLabels := splitLabels(z.Name)
		zNode := insertNode(root, zLabels)
		zNode.zoneName = z.Name

		for _, rec := range z.Records {
			rr, err := recordToRR(rec)
			if err != nil {
				return nil, fmt.Errorf("zone %s record %s (%s): %w", z.Name, rec.Name, rec.Type, err)
			}
			rNode := insertNode(root, splitLabels(rec.Name))
			if rNode.rrsets == nil {
				rNode.rrsets = make(map[uint16][]dns.RR)
			}
			qtype := rr.Header().Rrtype
			rNode.rrsets[qtype] = append(rNode.rrsets[qtype], rr)

			if rec.Proxied && (qtype == dns.TypeA || qtype == dns.TypeAAAA || qtype == dns.TypeCNAME) {
				host := strings.ToLower(strings.TrimSuffix(store.NormalizeFQDN(rec.Name), "."))
				if _, exists := proxied[host]; !exists {
					proxied[host] = strings.TrimSuffix(rec.Content, ".")
				}
			}
		}
	}

	return &Snapshot{root: root, version: version, proxiedOrigins: proxied}, nil
}

func (snap *Snapshot) Lookup(qname string, qtype uint16) LookupResult {
	labels := splitLabels(qname)
	if len(labels) == 0 {
		return LookupResult{}
	}

	curr := snap.root
	inAuthZone := false
	var wildcardNode *trieNode

	for i := 0; i < len(labels); i++ {
		if curr.zoneName != "" {
			inAuthZone = true
		}
		if wc, ok := curr.children["*"]; ok {
			wildcardNode = wc
		}
		next, ok := curr.children[labels[i]]
		if !ok {
			if wildcardNode != nil && inAuthZone {
				return matchNode(wildcardNode, qtype, qname)
			}
			return LookupResult{Authoritative: inAuthZone}
		}
		curr = next
	}

	if curr.zoneName != "" {
		inAuthZone = true
	}
	if len(curr.rrsets) > 0 {
		return matchNode(curr, qtype, qname)
	}
	if wildcardNode != nil && inAuthZone {
		return matchNode(wildcardNode, qtype, qname)
	}
	return LookupResult{Authoritative: inAuthZone}
}

func matchNode(n *trieNode, qtype uint16, qname string) LookupResult {
	if rrs, ok := n.rrsets[qtype]; ok {
		return LookupResult{
			Authoritative: true,
			FoundName:     true,
			Answers:       cloneForName(rrs, qname),
		}
	}
	if qtype != dns.TypeCNAME {
		if cnames, ok := n.rrsets[dns.TypeCNAME]; ok {
			return LookupResult{
				Authoritative: true,
				FoundName:     true,
				Answers:       cloneForName(cnames, qname),
			}
		}
	}
	// Name exists in the zone, just not for this qtype (NODATA).
	return LookupResult{Authoritative: true, FoundName: true}
}

func cloneForName(rrs []dns.RR, qname string) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		cp := dns.Copy(rr)
		cp.Header().Name = qname
		out[i] = cp
	}
	return out
}

func insertNode(root *trieNode, labels []string) *trieNode {
	curr := root
	for _, lbl := range labels {
		if curr.children == nil {
			curr.children = make(map[string]*trieNode)
		}
		next, ok := curr.children[lbl]
		if !ok {
			next = &trieNode{}
			curr.children[lbl] = next
		}
		curr = next
	}
	return curr
}

// splitLabels returns reversed lowercase labels so "a.example.com." becomes ["com", "example", "a"].
func splitLabels(fqdn string) []string {
	trimmed := strings.TrimSuffix(strings.ToLower(dns.Fqdn(fqdn)), ".")
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return parts
}

func recordToRR(rec store.Record) (dns.RR, error) {
	fqdn := store.NormalizeFQDN(rec.Name)
	hdr := dns.RR_Header{
		Name:   fqdn,
		Class:  dns.ClassINET,
		Ttl:    rec.TTL,
	}

	switch strings.ToUpper(rec.Type) {
	case "A":
		ip := net.ParseIP(rec.Content).To4()
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv4 address %q", rec.Content)
		}
		hdr.Rrtype = dns.TypeA
		return &dns.A{Hdr: hdr, A: ip}, nil
	case "AAAA":
		ip := net.ParseIP(rec.Content).To16()
		if ip == nil || ip.To4() != nil {
			return nil, fmt.Errorf("invalid IPv6 address %q", rec.Content)
		}
		hdr.Rrtype = dns.TypeAAAA
		return &dns.AAAA{Hdr: hdr, AAAA: ip}, nil
	case "CNAME":
		hdr.Rrtype = dns.TypeCNAME
		return &dns.CNAME{Hdr: hdr, Target: store.NormalizeFQDN(rec.Content)}, nil
	case "NS":
		hdr.Rrtype = dns.TypeNS
		return &dns.NS{Hdr: hdr, Ns: store.NormalizeFQDN(rec.Content)}, nil
	case "PTR":
		hdr.Rrtype = dns.TypePTR
		return &dns.PTR{Hdr: hdr, Ptr: store.NormalizeFQDN(rec.Content)}, nil
	case "MX":
		hdr.Rrtype = dns.TypeMX
		return &dns.MX{Hdr: hdr, Preference: rec.Priority, Mx: store.NormalizeFQDN(rec.Content)}, nil
	case "TXT":
		hdr.Rrtype = dns.TypeTXT
		return &dns.TXT{Hdr: hdr, Txt: []string{rec.Content}}, nil
	default:
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", fqdn, rec.TTL, rec.Type, rec.Content))
		if err != nil {
			return nil, err
		}
		return rr, nil
	}
}
