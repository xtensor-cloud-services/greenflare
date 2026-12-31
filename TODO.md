# Greenflare Roadmap / TODO

- [x] **1. HTTPS & TLS Termination on Edge Proxy**
  - [x] Serve HTTPS on `--proxy-tls` with `--tls-cert` / `--tls-key` (or auto-generated self-signed dev cert)
  - [x] Support `https://` origin targets and `X-Forwarded-Proto: https`
  - [ ] Optional ACME / Let's Encrypt (`autocert`) for automated public certificates

- [x] **2. HTTP Rate Limiting & Basic WAF**
  - [x] Per-IP HTTP rate limiting (`429 Too Many Requests`)
  - [x] Lock-free HTTP WAF rules (`ip`/`cidr`, `path`, `method`, `ua`, `header`) with `allow`/`block` (`403`)
  - [x] REST API, Edge sync, Dashboard UI, and `greenflare waf` CLI commands

- [ ] **3. Outbound Tunnels (`greenflare tunnel`)**
  - Persistent outbound WebSocket/QUIC tunnel from private hosts behind NAT to Greenflare edge nodes

- [ ] **4. DKIM Signing & Inbound Email Verification**
  - RSA DKIM key generation, DNS `TXT` provisioning, outbound signing, and inbound SPF/DKIM checks

- [ ] **5. DNS-over-TLS (`:853`) & DNSSEC**
  - `tcp-tls` DNS listener on `:853` and optional zone DNSSEC signing

- [ ] **6. Edge Functions (JS / Wasm)**
  - Programmable request/response middleware on proxied HTTP routes

- [ ] **7. Packaging & CI**
  - GitHub Actions (`go test` + release binaries), `Dockerfile`, and `systemd` unit
