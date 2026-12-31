# Greenflare

Self-hosted DNS server, HTTP edge proxy, and email router written in Go. Runs as a single binary with SQLite storage and an embedded web UI.

## What's in it

- **Authoritative & forwarding DNS**: Serves your zones over UDP/TCP (and optional DoH at `/dns-query`), forwards everything else upstream, and caches responses in memory.
- **DNS filtering**: Exact, suffix, and CIDR rules to block, allow, or sinkhole queries, plus per-IP rate limiting.
- **HTTP reverse proxy**: Proxies requests for records marked `proxied` and caches `GET` responses with `Cache-Control: max-age`.
- **Zone versioning & BIND support**: Keeps zone revisions for rollback and imports/exports RFC 1035 zone files.
- **Email routing & sending**: Provisions MX/SPF/DMARC records, forwards inbound SMTP mail by alias or catch-all, and sends outbound mail via MX or an SMTP relay.
- **Control plane & edge sync**: Run everything in one process, or split `--mode control` and `--mode edge` nodes that sync snapshots over HTTP.

## Build & Run

```bash
go build -o greenflare ./cmd/greenflare
./greenflare serve
```

Default ports:
- `:1053` — DNS (UDP/TCP)
- `:8080` — Web dashboard & HTTP API
- `:8081` — HTTP reverse proxy (pass `--proxy ""` to disable)

Optional listeners:
- `--proxy-tls :8444` — HTTPS reverse proxy (`--tls-cert` / `--tls-key`, or self-signed cert if omitted)
- `--doh :8443` — DNS-over-HTTPS (`/dns-query`)
- `--smtp :2525` — Inbound SMTP forwarder (`--smtp-relay host:port` to relay through an upstream SMTP server)

Web dashboard: `http://localhost:8080`

## CLI

Commands talk to the running HTTP API (`http://127.0.0.1:8080` by default). Set `GREENFLARE_URL` / `GREENFLARE_TOKEN` or pass `--server` / `--token`. Add `--json` to any command for JSON output.

```bash
# Check server status
./greenflare status --json

# Zones
./greenflare zone create example.com
./greenflare zone list
./greenflare zone revisions example.com
./greenflare zone rollback example.com 2
./greenflare zone export example.com > example.com.zone
./greenflare zone import --file example.com.zone example.com

# Records
./greenflare record add example.com @ A 192.0.2.10 --ttl 300
./greenflare record add example.com api A 127.0.0.1:9000 --proxied
./greenflare record list example.com

# DNS rules
./greenflare rule add block-ads suffix ads.example.com block --priority 10
./greenflare rule add sinkhole-bad exact bad.example.com sinkhole --target 127.0.0.1
./greenflare rule list

# HTTP WAF rules
./greenflare waf add block-admin path prefix /admin block --priority 10
./greenflare waf list

# DDoS protection
./greenflare ddos status --json
./greenflare ddos under-attack on
./greenflare ddos unban 203.0.113.50

# Email
./greenflare email setup-dns example.com
./greenflare email route add example.com hello@example.com you@gmail.com
./greenflare email route add example.com '*@example.com' catchall@gmail.com
./greenflare email send --from noreply@example.com --to user@dest.com --subject "Test" --body "Hello"
./greenflare email logs

# Analytics, audit log, cache
./greenflare analytics timeseries --minutes 30 --json
./greenflare analytics top --json
./greenflare analytics logs --qname example.com --json
./greenflare audit list
./greenflare cache purge
```

Use `--local --db greenflare.db` with `zone` or `record` to edit the SQLite file when the server isn't running.

## Control / Edge Split

```bash
# Control plane
./greenflare serve --mode control --http :8080 --api-token secret

# Edge node
./greenflare serve --mode edge \
  --control-url http://127.0.0.1:8080 \
  --api-token secret \
  --listen :1053 \
  --proxy :8081
```

Edge nodes poll `/api/v1/edge/snapshot` with `If-None-Match` and keep serving their last snapshot if the control plane goes down.

## Endpoints

- `GET /healthz`, `GET /readyz`, `GET /metrics` (Prometheus)
- `GET/POST /api/v1/zones`, `DELETE /api/v1/zones/{id}`
- `GET/POST /api/v1/zones/{id}/records`, `DELETE /api/v1/records/{id}`
- `GET /api/v1/zones/{id}/revisions`, `POST /api/v1/zones/{id}/rollback`
- `GET /api/v1/zones/{id}/export`, `POST /api/v1/zones/{id}/import`, `POST /api/v1/zones/{id}/email-dns`
- `GET/POST /api/v1/rules`, `DELETE /api/v1/rules/{id}`
- `GET/POST /api/v1/waf/rules`, `DELETE /api/v1/waf/rules/{id}`
- `GET /api/v1/ddos/status`, `POST /api/v1/ddos/under-attack`, `POST /api/v1/ddos/unban`
- `GET/POST /api/v1/email/routes`, `DELETE /api/v1/email/routes/{id}`
- `POST /api/v1/email/send`, `GET /api/v1/email/logs`
- `GET /api/v1/stats`, `/api/v1/analytics/timeseries`, `/api/v1/analytics/top`, `/api/v1/analytics/logs`
- `GET /api/v1/audit`, `POST /api/v1/cache/purge`, `GET /api/v1/edge/snapshot`
