package email

import (
	"context"
	"fmt"
	"strings"

	"github.com/greenflare/greenflare/internal/store"
)

func SetupEmailDNS(ctx context.Context, st store.Store, zoneID int64, mailHost string) ([]store.Record, error) {
	z, err := st.GetZone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	domain := strings.TrimSuffix(z.Name, ".")
	if strings.TrimSpace(mailHost) == "" {
		mailHost = "mail." + domain
	}
	mailHost = store.NormalizeFQDN(mailHost)

	recs := []store.Record{
		{
			Name:     "@",
			Type:     "MX",
			Content:  mailHost,
			Priority: 10,
			TTL:      300,
		},
		{
			Name:    "@",
			Type:    "TXT",
			Content: "v=spf1 mx ~all",
			TTL:     300,
		},
		{
			Name:    "_dmarc",
			Type:    "TXT",
			Content: fmt.Sprintf("v=DMARC1; p=quarantine; rua=mailto:postmaster@%s", domain),
			TTL:     300,
		},
	}
	return st.CreateRecordsBulk(ctx, zoneID, recs)
}
