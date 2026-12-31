package dns

import (
	"fmt"
	"strings"

	"github.com/greenflare/greenflare/internal/store"
	"github.com/miekg/dns"
)

func ExportBIND(zone store.Zone) string {
	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN %s\n", zone.Name)
	for _, r := range zone.Records {
		rr, err := recordToRR(r)
		if err != nil {
			continue
		}
		b.WriteString(rr.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func ParseBIND(origin, content string) ([]store.Record, error) {
	zp := dns.NewZoneParser(strings.NewReader(content), store.NormalizeFQDN(origin), "")
	var out []store.Record

	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		hdr := rr.Header()
		rec := store.Record{
			Name: hdr.Name,
			Type: dns.TypeToString[hdr.Rrtype],
			TTL:  hdr.Ttl,
		}
		switch v := rr.(type) {
		case *dns.A:
			rec.Content = v.A.String()
		case *dns.AAAA:
			rec.Content = v.AAAA.String()
		case *dns.CNAME:
			rec.Content = v.Target
		case *dns.NS:
			rec.Content = v.Ns
		case *dns.PTR:
			rec.Content = v.Ptr
		case *dns.MX:
			rec.Priority = v.Preference
			rec.Content = v.Mx
		case *dns.TXT:
			rec.Content = strings.Join(v.Txt, " ")
		default:
			continue
		}
		out = append(out, rec)
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
